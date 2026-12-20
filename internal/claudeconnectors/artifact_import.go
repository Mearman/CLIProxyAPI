package claudeconnectors

import (
	"context"
	"crypto/sha256"
	"fmt"
	"strings"

	"github.com/MoeForge/moego/base64"
	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/oauthcapabilities"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

const (
	artifactImportCapability = "claude.artifacts.files.import"
	artifactImportTool       = "copy_files_from_account"
	maxArtifactImportFiles   = 32
	artifactImportSchema     = `{"type":"object","additionalProperties":false,"required":["from_account","from_slug","from_version","slug","base_version","files"],"properties":{"from_account":{"type":"string","description":"Granted source account alias"},"from_slug":{"type":"string"},"from_version":{"type":"string"},"slug":{"type":"string","description":"Private destination Artifact slug"},"base_version":{"type":"string","description":"Exact destination version before applying the patch"},"files":{"type":"array","minItems":1,"maxItems":32,"description":"Up to 4 MiB of combined file data","items":{"type":"object","additionalProperties":false,"required":["from_path","as"],"properties":{"from_path":{"type":"string"},"as":{"type":"string"}}}}}}`
)

type artifactImportArgs struct {
	fromAccount, fromSlug, fromVersion string
	slug, baseVersion                  string
	paths                              []string
	destinations                       map[string]string
}

func parseArtifactImport(input map[string]json.RawMessage) (artifactImportArgs, error) {
	var args artifactImportArgs
	required := map[string]*string{
		"from_account": &args.fromAccount, "from_slug": &args.fromSlug, "from_version": &args.fromVersion,
		"slug": &args.slug, "base_version": &args.baseVersion,
	}
	if len(input) != len(required)+1 {
		return args, fmt.Errorf("Artifact import requires both account-bound versions and a file list")
	}
	for key, destination := range required {
		value, err := artifactStringArgument(key, input[key])
		if err != nil || len(value) > 256 {
			return args, fmt.Errorf("invalid Artifact import argument %q", key)
		}
		*destination = value
	}
	var pairs []map[string]json.RawMessage
	if err := json.Unmarshal(input["files"], &pairs); err != nil || len(pairs) == 0 || len(pairs) > maxArtifactImportFiles {
		return args, fmt.Errorf("Artifact import requires 1 to %d file pairs", maxArtifactImportFiles)
	}
	args.paths = make([]string, 0, len(pairs))
	args.destinations = make(map[string]string, len(pairs))
	destinationPaths := make(map[string]bool, len(pairs))
	for _, pair := range pairs {
		var from, to string
		if len(pair) != 2 || json.Unmarshal(pair["from_path"], &from) != nil || json.Unmarshal(pair["as"], &to) != nil ||
			!validArtifactPath(from) || !validArtifactPath(to) || args.destinations[from] != "" || destinationPaths[to] {
			return args, fmt.Errorf("Artifact import requires unique valid source and destination paths")
		}
		args.paths = append(args.paths, from)
		args.destinations[from] = to
		destinationPaths[to] = true
	}
	return args, nil
}

func artifactToolMetadata(result ojson.Result) ojson.Result {
	first := result.Get("content.0")
	if !result.Get("isError").Bool() && first.Get("type").String() == "text" {
		return ojson.Parse(first.Get("text").String())
	}
	return ojson.Result{}
}

func artifactImportFiles(result ojson.Result, args artifactImportArgs) ([]artifactFile, error) {
	meta := artifactToolMetadata(result)
	descriptors := meta.Get("files").Array()
	items := result.Get("content").Array()
	if meta.Get("slug").String() != args.fromSlug || meta.Get("version").String() != args.fromVersion ||
		meta.Get("owned_by_user").Type != ojson.True || len(descriptors) != len(args.paths) || len(items) != len(descriptors)+1 {
		return nil, fmt.Errorf("Artifact import source did not match the selected owned version and files")
	}
	resources := make(map[string]ojson.Result, len(descriptors))
	for _, item := range items[1:] {
		resource := item.Get("resource")
		uri := resource.Get("uri").String()
		if item.Get("type").String() != "resource" || uri == "" || resources[uri].Exists() {
			return nil, fmt.Errorf("Artifact import source returned an invalid file resource")
		}
		resources[uri] = resource
	}
	byPath := make(map[string]artifactFile, len(descriptors))
	total := 0
	for _, descriptor := range descriptors {
		path := descriptor.Get("path").String()
		uri := descriptor.Get("uri").String()
		resource := resources[uri]
		if args.destinations[path] == "" || byPath[path].path != "" || !resource.Exists() ||
			!strings.HasPrefix(uri, "artifact://"+args.fromSlug+"/") {
			return nil, fmt.Errorf("Artifact import source resource did not match its manifest")
		}
		file, err := decodeArtifactImportResource(resource, descriptor, maxArtifactFileBytes-total)
		if err != nil {
			return nil, err
		}
		file.path = args.destinations[path]
		byPath[path] = file
		delete(resources, uri)
		total += len(file.data)
	}
	files := make([]artifactFile, 0, len(args.paths))
	for _, path := range args.paths {
		files = append(files, byPath[path])
	}
	return files, nil
}

func decodeArtifactImportResource(resource, descriptor ojson.Result, remaining int) (artifactFile, error) {
	size := descriptor.Get("size")
	text, blob := resource.Get("text"), resource.Get("blob")
	if size.Type != ojson.Number || size.Int() < 0 || size.Int() > int64(remaining) ||
		size.Float() != float64(size.Int()) || text.Exists() == blob.Exists() {
		return artifactFile{}, fmt.Errorf("Artifact import source size or encoding is invalid")
	}
	var data []byte
	switch {
	case text.Type == ojson.String && len(text.String()) <= remaining:
		data = []byte(text.String())
	case blob.Type == ojson.String && len(blob.String()) <= base64.StdEncoding.EncodedLen(remaining):
		var err error
		data, err = base64.StdEncoding.DecodeString(blob.String())
		if err != nil {
			return artifactFile{}, fmt.Errorf("Artifact import source contains invalid base64")
		}
	default:
		return artifactFile{}, fmt.Errorf("Artifact import source exceeds the 4 MiB decoded limit")
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(data))
	// Artifacts published by publish_version may omit the source checksum.
	checksum := descriptor.Get("sha256")
	if len(data) != int(size.Int()) || (checksum.Exists() && digest != checksum.String()) {
		return artifactFile{}, fmt.Errorf("Artifact import source bytes did not match their manifest")
	}
	return artifactFile{data: data, digest: digest}, nil
}

func (g *Gateway) importArtifactFiles(ctx context.Context, principal string, destination target, input map[string]json.RawMessage) (json.RawMessage, error) {
	args, err := parseArtifactImport(input)
	if err != nil {
		return nil, err
	}
	accounts, err := g.artifactImportAccounts(principal, args.fromAccount, "read_file", destination)
	if err != nil {
		return nil, err
	}
	if !accounts.stillAuthorized() {
		return nil, fmt.Errorf("Artifact import access was revoked")
	}

	destinationClient := g.clientFor(ctx, accounts.destination)
	destSession := session{endpoint: artifactsURL}
	if err := destSession.initialize(ctx, destinationClient, accounts.destToken); err != nil || !accounts.stillAuthorized() {
		return nil, fmt.Errorf("Artifact import destination is unavailable")
	}
	detail, _, err := destSession.request(ctx, destinationClient, accounts.destToken, "tools/call", map[string]any{
		"name": "get_artifact", "arguments": map[string]string{"slug": args.slug},
	})
	current := artifactToolMetadata(ojson.ParseBytes(detail))
	if err != nil || current.Get("slug").String() != args.slug ||
		current.Get("version").String() != args.baseVersion || !isPrivateArtifactImportTarget(current) {
		return nil, fmt.Errorf("Artifact import requires a private destination at the selected base version")
	}

	sourceClient := g.clientFor(ctx, accounts.source)
	sourceSession := session{endpoint: artifactsURL}
	if !accounts.stillAuthorized() {
		return nil, fmt.Errorf("Artifact import access was revoked")
	}
	if err := sourceSession.initialize(ctx, sourceClient, accounts.sourceToken); err != nil || !accounts.stillAuthorized() {
		return nil, fmt.Errorf("Artifact import source is unavailable")
	}
	raw, _, err := sourceSession.request(ctx, sourceClient, accounts.sourceToken, "tools/call", map[string]any{
		"name": "read_file", "arguments": map[string]any{"slug": args.fromSlug, "paths": args.paths},
	})
	if err != nil {
		return nil, fmt.Errorf("Artifact import could not read the source files")
	}
	files, err := artifactImportFiles(ojson.ParseBytes(raw), args)
	if err != nil {
		return nil, err
	}
	result, err := publishStagedArtifactFiles(ctx, destinationClient, accounts.destToken, artifactPublishFilesTool,
		map[string]any{"slug": args.slug, "base_version": args.baseVersion, "mode": "patch"}, files, accounts.stillAuthorized)
	if err != nil {
		return nil, err
	}
	receipt := artifactToolMetadata(ojson.ParseBytes(result))
	version := receipt.Get("version").String()
	if receipt.Get("slug").String() != args.slug || !isPrivateArtifactImportTarget(receipt) ||
		receipt.Get("appliedOver").String() != args.baseVersion || version == "" || version == args.baseVersion {
		return nil, fmt.Errorf("Artifact import could not confirm the destination version")
	}
	return accountToolResult(map[string]any{"slug": args.slug, "version": version, "copied_files": len(files)})
}

func artifactImportSourceCapability(name string) string {
	switch name {
	case artifactImportTool:
		return "claude.artifacts.read"
	case artifactAssetImportTool:
		return artifactAssetReadGrant
	default:
		return ""
	}
}

type artifactImportSelection struct {
	source, destination    *coreauth.Auth
	sourceToken, destToken string
	stillAuthorized        func() bool
}

func (g *Gateway) artifactImportAccounts(principal, sourceAlias, sourceTool string, destination target) (artifactImportSelection, error) {
	policy := capabilityPolicy(g.config(), principal)
	if policy == nil || policy.legacy {
		return artifactImportSelection{}, fmt.Errorf("Artifact import requires explicit account grants")
	}
	account := policy.aliases[sourceAlias]
	auth, found := g.manager.GetByID(account.CredentialID)
	if !found || !oauthcapabilities.Matches(account, auth) {
		return artifactImportSelection{}, fmt.Errorf("Artifact import source account is unavailable or not granted")
	}
	source := namedTarget(auth, "", "Claude Artifacts", tool{Name: sourceTool}, true).forAlias(sourceAlias)
	sourceAuth, sourceToken := g.authorizedTargetAccount(principal, source)
	destAuth, destToken := g.authorizedTarget(principal, destination)
	if sourceToken == "" || destToken == "" || source.accountLogin == destination.accountLogin {
		return artifactImportSelection{}, fmt.Errorf("Artifact import requires grants on two distinct accounts")
	}
	stillAuthorized := func() bool {
		_, currentSource := g.authorizedTargetAccount(principal, source)
		_, currentDest := g.authorizedTarget(principal, destination)
		return currentSource == sourceToken && currentDest == destToken
	}
	return artifactImportSelection{
		source: sourceAuth, destination: destAuth,
		sourceToken: sourceToken, destToken: destToken, stillAuthorized: stillAuthorized,
	}, nil
}

func isPrivateArtifactImportTarget(metadata ojson.Result) bool {
	return metadata.Get("read").String() == "owner" && metadata.Get("folder_audience").String() == "owner"
}
