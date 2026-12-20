package claudeconnectors

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/textproto"

	"github.com/MoeForge/moego/base64"
	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
	claudeauth "github.com/router-for-me/CLIProxyAPI/v8/internal/auth/claude"
)

const (
	cloudPolicyURL            = "https://api.anthropic.com/api/claude_code/policy_limits"
	cloudFilesURL             = "https://api.anthropic.com/v1/files"
	cloudBundleFilename       = "_source_seed.bundle"
	maxInlineCloudBundleBytes = 512 << 10
	maxCloudBundleBytes       = 100_000_000 - 1
	cloudBundleCapability     = "claude.cloud.sessions.create_from_bundle"
)

var cloudBundleLaunchSchema = json.RawMessage(
	`{"type":"object","additionalProperties":false,"required":["environment_id","title","text","bundle_base64"],"properties":{"environment_id":{"type":"string"},"title":{"type":"string","minLength":1,"maxLength":256},"text":{"type":"string","minLength":1,"maxLength":262144},"model":{"type":"string","maxLength":128},"bundle_base64":{"type":"string","maxLength":699052,"description":"Base64 for an explicitly supplied Git bundle up to 512 KiB. Its committed repository contents will be uploaded to Anthropic."}}}`)

func decodeCloudBundle(raw json.RawMessage) ([]byte, error) {
	var encoded string
	if json.Unmarshal(raw, &encoded) != nil || len(encoded) > base64.StdEncoding.EncodedLen(maxInlineCloudBundleBytes) {
		return nil, fmt.Errorf("Claude cloud requires a base64 Git bundle of up to 512 KiB")
	}
	bundle, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(bundle) > maxInlineCloudBundleBytes || !hasCloudBundleHeader(bundle) {
		return nil, fmt.Errorf("Claude cloud requires a v2 or v3 Git bundle of up to 512 KiB")
	}
	return bundle, nil
}

func hasCloudBundleHeader(header []byte) bool {
	return bytes.HasPrefix(header, []byte("# v2 git bundle\n")) || bytes.HasPrefix(header, []byte("# v3 git bundle\n"))
}

func stageCloudBundle(ctx context.Context, client *http.Client, token string, profile claudeauth.OAuthProfile, environment string, bundle io.Reader, size int64, stillAuthorized func() bool) (string, error) {
	// Claude Code checks organization compliance before uploading repository data.
	raw, err := fetchSubscriptionJSON(ctx, client, token, cloudPolicyURL)
	if err != nil {
		return "", fmt.Errorf("could not verify Claude organization policy for repository uploads: %w", err)
	}
	policy := ojson.ParseBytes(raw)
	if taints := policy.Get("compliance_taints"); !policy.Get("restrictions").IsObject() || !taints.IsArray() || len(taints.Array()) != 0 {
		return "", fmt.Errorf("Claude organization policy does not confirm repository uploads are allowed")
	}
	if remote := policy.Get("restrictions.allow_remote_sessions"); remote.Exists() && remote.Get("allowed").Type != ojson.True {
		return "", fmt.Errorf("Claude organization policy restricts remote sessions")
	}
	if !stillAuthorized() {
		return "", fmt.Errorf("Claude cloud access was revoked")
	}
	detail, err := fetchCloudJSON(ctx, client, cloudEnvironmentDetail, http.MethodGet, cloudEnvironmentsURL+"/"+environment, token, profile.Organization.UUID, nil)
	if err != nil {
		return "", err
	}
	if detail.Get("id").String() != environment || detail.Get("scope").String() != "account" ||
		detail.Get("config.type").String() != "cloud" || !cloudEnvironmentOwnerMatches(detail, profile.Account.UUID) {
		return "", fmt.Errorf("Claude did not confirm a cloud environment private to the selected account")
	}
	if !stillAuthorized() {
		return "", fmt.Errorf("Claude cloud access was revoked")
	}
	return uploadCloudBundle(ctx, client, token, profile.Organization.UUID, bundle, size)
}

func uploadCloudBundle(ctx context.Context, client *http.Client, token, organization string, bundle io.Reader, size int64) (string, error) {
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	headers := make(textproto.MIMEHeader)
	headers.Set("Content-Disposition", fmt.Sprintf("form-data; name=%q; filename=%q", "file", cloudBundleFilename))
	headers.Set("Content-Type", "application/octet-stream")
	if _, err := form.CreatePart(headers); err != nil {
		return "", err
	}
	prefix := append([]byte(nil), body.Bytes()...)
	body.Reset()
	if err := form.WriteField("purpose", "user_data"); err != nil {
		return "", err
	}
	// The worker loads the bundle asynchronously. Expiry also covers ambiguous launch failures.
	if err := form.WriteField("expires_in_seconds", "3600"); err != nil {
		return "", err
	}
	if err := form.Close(); err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cloudFilesURL, io.MultiReader(bytes.NewReader(prefix), bundle, &body))
	if err != nil {
		return "", err
	}
	req.ContentLength = int64(len(prefix)+body.Len()) + size
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", form.FormDataContentType())
	req.Header.Set("Anthropic-Version", "2023-06-01")
	req.Header.Set("Anthropic-Beta", "files-api-2025-04-14,oauth-2025-04-20")
	req.Header.Set("X-Organization-UUID", organization)
	response, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("Claude Git bundle upload failed")
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK && response.StatusCode != http.StatusCreated {
		return "", fmt.Errorf("Claude Git bundle upload failed with HTTP %d", response.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, maxResponseBytes+1))
	if err != nil || len(raw) > maxResponseBytes || !json.Valid(raw) {
		return "", fmt.Errorf("invalid Claude Git bundle upload response")
	}
	doc := ojson.ParseBytes(raw)
	id := doc.Get("id").String()
	if !validCloudResourceID(id, "file_") || doc.Get("filename").String() != cloudBundleFilename ||
		doc.Get("mime_type").String() != "application/octet-stream" || doc.Get("size_bytes").Int() != size ||
		doc.Get("expires_at").String() == "" {
		return "", fmt.Errorf("Claude did not confirm the uploaded Git bundle")
	}
	return id, nil
}
