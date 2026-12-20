package claudeconnectors

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strings"

	"github.com/MoeForge/moego/base64"
	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
)

const (
	artifactAssetImportTool       = "copy_assets_from_account"
	artifactAssetImportCapability = "claude.artifacts.assets.import"
	artifactAssetReadTool         = "read_asset"
	artifactAssetReadGrant        = artifactInspectCapability + "/" + artifactAssetReadTool
	artifactAssetImportSchema     = `{"type":"object","additionalProperties":false,"required":["from_account","from_slug","slug","assets"],"properties":{"from_account":{"type":"string","description":"Granted source account alias"},"from_slug":{"type":"string","description":"Private source Artifact slug"},"slug":{"type":"string","description":"Private destination Artifact slug"},"assets":{"type":"array","minItems":1,"maxItems":25,"description":"Asset IDs and destination filenames, with at most 4 MiB of total decoded data","items":{"type":"object","additionalProperties":false,"required":["id","name"],"properties":{"id":{"type":"string","description":"Opaque source asset ID"},"name":{"type":"string","description":"Destination asset filename"}}}}}}`
)

type artifactAssetImportArgs struct {
	fromAccount, fromSlug, slug string
	assets                      []artifactAssetImportEntry
}

type artifactAssetImportEntry struct {
	id, name string
}

func parseArtifactAssetImport(input map[string]json.RawMessage) (artifactAssetImportArgs, error) {
	var args artifactAssetImportArgs
	if len(input) != 4 {
		return args, fmt.Errorf("Artifact asset import requires a source account, source and destination slugs, and assets")
	}
	for key, destination := range map[string]*string{"from_account": &args.fromAccount, "from_slug": &args.fromSlug, "slug": &args.slug} {
		value, err := artifactStringArgument(key, input[key])
		if err != nil || len(value) > 256 {
			return args, fmt.Errorf("invalid Artifact asset import argument %q", key)
		}
		*destination = value
	}
	var entries []map[string]json.RawMessage
	if err := json.Unmarshal(input["assets"], &entries); err != nil || len(entries) < 1 || len(entries) > 25 {
		return args, fmt.Errorf("Artifact asset import requires 1 to 25 assets")
	}
	ids, names := make(map[string]bool), make(map[string]bool)
	for _, entry := range entries {
		id, errID := artifactStringArgument("id", entry["id"])
		name, errName := artifactStringArgument("name", entry["name"])
		if len(entry) != 2 || errID != nil || len(id) > 256 || errName != nil ||
			!validArtifactPath(name) || path.Base(name) != name || ids[id] || names[name] {
			return args, fmt.Errorf("Artifact asset import requires unique IDs and valid destination filenames")
		}
		ids[id], names[name] = true, true
		args.assets = append(args.assets, artifactAssetImportEntry{id: id, name: name})
	}
	return args, nil
}

func decodeArtifactAssetImportRead(result ojson.Result, slug, id string, remaining int) (artifactFile, error) {
	meta := artifactToolMetadata(result)
	size := meta.Get("size_bytes")
	digest := meta.Get("sha256").String()
	content := result.Get("content").Array()
	if meta.Get("opaque_id").String() != id || len(digest) != 64 || size.Type != ojson.Number ||
		size.Int() < 0 || size.Int() > int64(remaining) || size.Float() != float64(size.Int()) || len(content) != 2 {
		return artifactFile{}, fmt.Errorf("Artifact asset import could not verify the source identity or size")
	}
	var data []byte
	switch item := content[1]; item.Get("type").String() {
	case "resource":
		resource := item.Get("resource")
		uri, err := url.Parse(resource.Get("uri").String())
		if err != nil || uri.Scheme != "artifact-asset" || uri.Host != slug || uri.Path != "/"+id ||
			uri.User != nil || uri.RawQuery != "" || uri.ForceQuery || uri.Fragment != "" {
			return artifactFile{}, fmt.Errorf("Artifact asset resource did not match the source slug and ID")
		}
		blob := resource.Get("blob")
		if blob.Type != ojson.String || len(blob.String()) > base64.StdEncoding.EncodedLen(remaining) {
			return artifactFile{}, fmt.Errorf("Artifact asset import received invalid binary content")
		}
		data, err = base64.StdEncoding.DecodeString(blob.String())
		if err != nil {
			return artifactFile{}, fmt.Errorf("Artifact asset import received invalid base64")
		}
	case "text":
		text := item.Get("text").String()
		// The provider encloses text assets in one matched untrusted-content delimiter.
		tag, body, opened := strings.Cut(strings.TrimPrefix(text, "<"), ">")
		payload, closed := strings.CutSuffix(body, "</"+tag+">")
		if !strings.HasPrefix(text, "<") || !opened || !closed || !strings.HasPrefix(tag, "untrusted-") ||
			len(tag) > 80 || strings.Trim(tag, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-") != "" ||
			len(payload) > remaining {
			return artifactFile{}, fmt.Errorf("Artifact asset import received invalid text content")
		}
		data = []byte(payload)
	default:
		return artifactFile{}, fmt.Errorf("Artifact asset import received unsupported content")
	}
	actual := fmt.Sprintf("%x", sha256.Sum256(data))
	if len(data) != int(size.Int()) || actual != digest {
		return artifactFile{}, fmt.Errorf("Artifact asset import bytes did not match the source digest and size")
	}
	return artifactFile{data: data, digest: actual}, nil
}

func verifyArtifactAssetUpload(result ojson.Result, files []artifactFile) ([]string, error) {
	assets := artifactToolMetadata(result).Get("assets").Array()
	if len(assets) != len(files) {
		return nil, fmt.Errorf("Artifact asset import could not confirm the destination uploads")
	}
	type assetBytes struct {
		digest string
		size   int64
	}
	expected := make(map[assetBytes]int, len(files))
	for _, file := range files {
		expected[assetBytes{file.digest, int64(len(file.data))}]++
	}
	ids := make([]string, 0, len(assets))
	for _, asset := range assets {
		id := asset.Get("opaque_id").String()
		size := asset.Get("size_bytes")
		content := assetBytes{asset.Get("sha256").String(), size.Int()}
		if id == "" || size.Type != ojson.Number || size.Float() != float64(size.Int()) || expected[content] == 0 ||
			asset.Get("owned").Type != ojson.True || asset.Get("public").Type != ojson.False {
			return nil, fmt.Errorf("Artifact asset import could not confirm the private destination bytes")
		}
		expected[content]--
		ids = append(ids, id)
	}
	return ids, nil
}

func (g *Gateway) importArtifactAssets(ctx context.Context, principal string, destination target, input map[string]json.RawMessage) (json.RawMessage, error) {
	args, err := parseArtifactAssetImport(input)
	if err != nil {
		return nil, err
	}
	accounts, err := g.artifactImportAccounts(principal, args.fromAccount, artifactAssetReadTool, destination)
	if err != nil {
		return nil, err
	}
	sourceClient := g.clientFor(ctx, accounts.source)
	destClient := g.clientFor(ctx, accounts.destination)
	sourceSession, destSession := session{endpoint: artifactsURL}, session{endpoint: artifactsURL}
	if err := verifyArtifactAssetImportTarget(ctx, &destSession, destClient, accounts.destToken, args.slug, accounts.stillAuthorized); err != nil {
		return nil, err
	}
	if err := verifyArtifactAssetImportTarget(ctx, &sourceSession, sourceClient, accounts.sourceToken, args.fromSlug, accounts.stillAuthorized); err != nil {
		return nil, err
	}
	if !accounts.stillAuthorized() {
		return nil, fmt.Errorf("Artifact asset import access was revoked")
	}
	current, err := sourceSession.listTools(ctx, sourceClient, accounts.sourceToken)
	if err != nil || !slices.ContainsFunc(current, func(candidate tool) bool {
		return candidate.Name == artifactAssetReadTool && artifactInspectTool(candidate)
	}) {
		return nil, fmt.Errorf("Artifact asset import source has no read-only asset reader")
	}
	remaining := maxArtifactFileBytes
	files := make([]artifactFile, 0, len(args.assets))
	for _, asset := range args.assets {
		if !accounts.stillAuthorized() {
			return nil, fmt.Errorf("Artifact asset import access was revoked")
		}
		if remaining == 0 {
			return nil, fmt.Errorf("Artifact asset import exceeds the 4 MiB decoded limit")
		}
		raw, _, err := sourceSession.request(ctx, sourceClient, accounts.sourceToken, "tools/call", map[string]any{
			"name": artifactAssetReadTool, "arguments": map[string]any{"slug": args.fromSlug, "id": asset.id, "max_bytes": remaining},
		})
		if err != nil {
			return nil, fmt.Errorf("Artifact asset import could not read the source asset")
		}
		file, err := decodeArtifactAssetImportRead(ojson.ParseBytes(raw), args.fromSlug, asset.id, remaining)
		if err != nil {
			return nil, err
		}
		file.path = asset.name
		files = append(files, file)
		remaining -= len(file.data)
	}
	result, err := publishStagedArtifactFiles(ctx, destClient, accounts.destToken, artifactUploadAssetsTool,
		map[string]any{"slug": args.slug}, files, accounts.stillAuthorized)
	if err != nil {
		return nil, err
	}
	ids, err := verifyArtifactAssetUpload(ojson.ParseBytes(result), files)
	if err != nil {
		return nil, err
	}
	return accountToolResult(map[string]any{"slug": args.slug, "asset_ids": ids})
}

func verifyArtifactAssetImportTarget(ctx context.Context, s *session, client *http.Client, token, slug string, stillAuthorized func() bool) error {
	if !stillAuthorized() {
		return fmt.Errorf("Artifact asset import access was revoked")
	}
	if err := s.initialize(ctx, client, token); err != nil || !stillAuthorized() {
		return fmt.Errorf("Artifact asset import account is unavailable")
	}
	raw, _, err := s.request(ctx, client, token, "tools/call", map[string]any{
		"name": "get_artifact", "arguments": map[string]string{"slug": slug},
	})
	metadata := artifactToolMetadata(ojson.ParseBytes(raw))
	if err != nil || metadata.Get("slug").String() != slug || !isPrivateArtifactImportTarget(metadata) {
		return fmt.Errorf("Artifact asset import requires private source and destination Artifacts")
	}
	return nil
}
