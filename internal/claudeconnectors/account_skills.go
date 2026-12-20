package claudeconnectors

import (
	"archive/zip"
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"strings"
	"unicode/utf8"

	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

const (
	claudeSkillsListGrant = "claude.account.skills.list"
	claudeSkillsReadGrant = "claude.account.skills.read"
	claudeOrganizationURL = "https://api.anthropic.com/api/oauth/organizations/"
	maxSkillArchiveBytes  = 32 << 20
	maxSkillManifestBytes = 128 << 10
)

var skillReadSchema = json.RawMessage(`{"type":"object","additionalProperties":false,"required":["skill_id"],"properties":{"skill_id":{"type":"string","minLength":1,"maxLength":160,"description":"Exact skill ID from the selected account's skill inventory"}}}`)

func invokeAccountSkills(ctx context.Context, client *http.Client, auth *coreauth.Auth, token, grant string, args map[string]json.RawMessage, stillAuthorized func() bool) (json.RawMessage, error) {
	var id string
	if grant == claudeSkillsReadGrant {
		if len(args) != 1 || json.Unmarshal(args["skill_id"], &id) != nil || !validAccountSkillID(id) {
			return nil, fmt.Errorf("a valid Claude account skill ID is required")
		}
	} else if len(args) != 0 {
		return nil, fmt.Errorf("Claude account skill inventory does not accept arguments")
	}
	profile, err := verifySubscriptionProfile(ctx, client, auth, token)
	if err != nil {
		return nil, err
	}
	if !stillAuthorized() {
		return nil, fmt.Errorf("Claude skill access was revoked")
	}
	policyRaw, err := fetchSubscriptionJSON(ctx, client, token, cloudPolicyURL)
	if err != nil {
		return nil, err
	}
	policy := ojson.ParseBytes(policyRaw)
	permission := policy.Get("restrictions.allow_account_skills_sync")
	taints := policy.Get("compliance_taints")
	if !policy.Get("restrictions").IsObject() || !taints.IsArray() || len(taints.Array()) != 0 ||
		(permission.Exists() && permission.Get("allowed").Type != ojson.True) {
		return nil, fmt.Errorf("Claude organization policy does not permit account skill access")
	}
	if !stillAuthorized() {
		return nil, fmt.Errorf("Claude skill access was revoked")
	}
	endpoint := claudeOrganizationURL + url.PathEscape(profile.Organization.UUID) + "/skills/"
	raw, err := fetchSubscriptionJSON(ctx, client, token, endpoint+"list-skills?include_wiggle_skills=true")
	if err != nil {
		return nil, err
	}
	skills := ojson.ParseBytes(raw).Get("skills")
	if !skills.IsArray() {
		return nil, fmt.Errorf("invalid Claude account skill inventory")
	}
	if grant == claudeSkillsListGrant {
		rows := make([]map[string]json.RawMessage, 0)
		for _, row := range skills.Array() {
			if validAccountSkillID(row.Get("id").String()) {
				rows = append(rows, accountSkillFields(row))
			}
		}
		return accountToolResult(map[string]any{"skills": rows})
	}
	var selected ojson.Result
	for _, row := range skills.Array() {
		if row.Get("id").String() == id {
			if selected.Exists() {
				return nil, fmt.Errorf("Claude account skill ID is ambiguous")
			}
			selected = row
		}
	}
	if selected.Get("enabled").Type != ojson.True || selected.Get("disable_model_invocation").Type == ojson.True {
		return nil, fmt.Errorf("Claude skill is unavailable for model use on the selected account")
	}
	if !stillAuthorized() {
		return nil, fmt.Errorf("Claude skill access was revoked")
	}
	manifest, err := downloadAccountSkillManifest(ctx, client, token, endpoint+url.PathEscape(id)+"/download")
	if err != nil {
		return nil, err
	}
	return accountToolResult(map[string]any{"skill": accountSkillFields(selected), "manifest": manifest})
}

func validAccountSkillID(id string) bool {
	const characters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.-"
	return id != "" && id != "." && id != ".." && len(id) <= 160 && strings.Trim(id, characters) == ""
}

func accountSkillFields(row ojson.Result) map[string]json.RawMessage {
	fields := make(map[string]json.RawMessage)
	for _, key := range []string{"id", "name", "display_name", "description", "creator_type", "created_at", "updated_at"} {
		value := row.Get(key)
		if value.Type == ojson.String && len(value.String()) <= 2048 {
			fields[key] = json.RawMessage(value.Raw)
		}
	}
	for _, key := range []string{"enabled", "is_shared", "is_public_provisioned", "disable_model_invocation", "user_invocable"} {
		value := row.Get(key)
		if value.Type == ojson.True || value.Type == ojson.False {
			fields[key] = json.RawMessage(value.Raw)
		}
	}
	return fields
}

func downloadAccountSkillManifest(ctx context.Context, client *http.Client, token, endpoint string) (string, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "", fmt.Errorf("invalid Claude skill download request")
	}
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Anthropic-Beta", "oauth-2025-04-20")
	request.Header.Set("Accept", "application/zip")
	response, err := client.Do(request)
	if err != nil {
		return "", fmt.Errorf("Claude skill download failed")
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return "", fmt.Errorf("Claude skill download failed with HTTP %d", response.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, maxSkillArchiveBytes+1))
	if err != nil || len(raw) > maxSkillArchiveBytes {
		return "", fmt.Errorf("invalid Claude skill archive size")
	}
	return accountSkillManifest(raw)
}

func accountSkillManifest(raw []byte) (string, error) {
	archive, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		return "", fmt.Errorf("invalid Claude skill archive")
	}
	var manifest *zip.File
	for _, file := range archive.File {
		name := file.Name
		if !file.Mode().IsRegular() || path.Clean(name) != name || strings.HasPrefix(name, "../") ||
			strings.ContainsAny(name, "\\:") || strings.HasPrefix(name, "/") || strings.Count(name, "/") > 1 ||
			path.Base(name) != "SKILL.md" || strings.HasPrefix(name, "__MACOSX/") {
			continue
		}
		if manifest != nil {
			return "", fmt.Errorf("Claude skill archive has multiple root manifests")
		}
		manifest = file
	}
	if manifest == nil || manifest.UncompressedSize64 > maxSkillManifestBytes {
		return "", fmt.Errorf("Claude skill archive has no supported root manifest")
	}
	reader, err := manifest.Open()
	if err != nil {
		return "", fmt.Errorf("could not read Claude skill manifest")
	}
	defer func() { _ = reader.Close() }()
	data, err := io.ReadAll(io.LimitReader(reader, maxSkillManifestBytes+1))
	if err != nil || len(data) > maxSkillManifestBytes || !utf8.Valid(data) || bytes.ContainsRune(data, 0) {
		return "", fmt.Errorf("invalid Claude skill manifest")
	}
	return string(data), nil
}
