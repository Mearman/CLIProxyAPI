package claudeconnectors

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"path"
	"strings"
	"unicode"

	"github.com/MoeForge/moego/base64"
	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
)

const (
	artifactFilesCreateCapability  = "claude.artifacts.files.create"
	artifactFilesUpdateCapability  = "claude.artifacts.files.update"
	artifactAssetsUploadCapability = "claude.artifacts.assets.upload"
	artifactUploadAssetsTool       = "upload_asset"
	artifactCreateFilesTool        = "create_from_files"
	artifactPublishFilesTool       = "publish_files"
	artifactUploadPath             = "/api/artifacts/mcp/upload/"
	maxArtifactFiles               = 256
	maxArtifactFileBytes           = 4 << 20
)

const artifactFilesSchema = `{"type":"array","maxItems":256,"description":"Files to publish, with up to 4 MiB of total decoded content.","items":{"type":"object","additionalProperties":false,"required":["path"],"properties":{"path":{"type":"string","description":"Relative path served by the Artifact"},"text":{"type":"string","description":"UTF-8 file content"},"base64":{"type":"string","description":"Base64-encoded file bytes"}},"oneOf":[{"required":["text"]},{"required":["base64"]}]}}`

func artifactFileTool(entry tool) tool {
	var schema string
	switch entry.Name {
	case artifactCreateFilesTool:
		entry.Description = "Create a private Artifact from the supplied files."
		schema = `{"type":"object","additionalProperties":false,"required":["title","files"],"properties":{"title":{"type":"string"},"icon":{"type":"string"},"contract":{"type":"string"},"label":{"type":"string"},"files":` + artifactFilesSchema + `}}`
	case artifactPublishFilesTool:
		entry.Description = "Publish changes to an existing Artifact's files from an exact base version."
		schema = `{"type":"object","additionalProperties":false,"required":["slug","base_version","files"],"properties":{"slug":{"type":"string"},"base_version":{"type":"string"},"mode":{"enum":["patch","replace"]},"remove":{"type":"array","maxItems":256,"items":{"type":"string"}},"shared_live":{"enum":["users","org","public"]},"artifact_title":{"type":"string"},"contract":{"type":"string"},"label":{"type":"string"},"files":` + artifactFilesSchema + `}}`
	case artifactUploadAssetsTool:
		entry.Description = "Upload supplied assets to an Artifact where the assets capability is declared."
		schema = `{"type":"object","additionalProperties":false,"required":["slug","files"],"properties":{"slug":{"type":"string"},"shared_live":{"enum":["users","org","public"]},"artifact_title":{"type":"string"},"files":{"type":"array","minItems":1,"maxItems":25,"items":{"type":"object","additionalProperties":false,"required":["name"],"properties":{"name":{"type":"string"},"text":{"type":"string"},"base64":{"type":"string"},"origin":{"enum":["person"]}},"oneOf":[{"required":["text"]},{"required":["base64"]}]}}}}`
	default:
		return entry
	}
	entry.InputSchema = json.RawMessage(schema)
	return entry
}

type artifactFile struct {
	path   string
	data   []byte
	disk   *multipart.FileHeader
	digest string
	origin string
}

func (f artifactFile) size() int64 {
	if f.disk != nil {
		return f.disk.Size
	}
	return int64(len(f.data))
}

func validArtifactPath(name string) bool {
	return name != "" && len(name) <= 512 && name != "." && name != ".." &&
		!strings.HasPrefix(name, "/") && !strings.HasPrefix(name, "../") &&
		!strings.ContainsRune(name, '\\') && strings.IndexFunc(name, unicode.IsControl) < 0 && path.Clean(name) == name
}

func decodeArtifactFiles(raw json.RawMessage, assets bool) ([]artifactFile, error) {
	nameKey, limit := "path", maxArtifactFiles
	if assets {
		nameKey, limit = "name", 25
	}
	var inputs []map[string]json.RawMessage
	if err := json.Unmarshal(raw, &inputs); err != nil || inputs == nil || len(inputs) > limit {
		return nil, fmt.Errorf("provide a files array with at most %d entries", limit)
	}
	files := make([]artifactFile, 0, len(inputs))
	paths := make(map[string]bool, len(inputs))
	total := 0
	for _, input := range inputs {
		var name string
		if err := json.Unmarshal(input[nameKey], &name); err != nil || !validArtifactPath(name) || paths[name] || (assets && path.Base(name) != name) {
			return nil, fmt.Errorf("each Artifact file requires a unique relative path")
		}
		paths[name] = true
		encoded, isBinary := input["base64"]
		text, isText := input["text"]
		var origin string
		expectedFields := 2
		if assets && input["origin"] != nil {
			if err := json.Unmarshal(input["origin"], &origin); err != nil || origin != "person" {
				return nil, fmt.Errorf("invalid Artifact asset origin")
			}
			expectedFields++
		}
		if len(input) != expectedFields || isBinary == isText {
			return nil, fmt.Errorf("each Artifact file requires either text or base64")
		}
		rawContent := text
		if isBinary {
			rawContent = encoded
		}
		var content *string
		if err := json.Unmarshal(rawContent, &content); err != nil || content == nil {
			return nil, fmt.Errorf("Artifact file content must be a string")
		}
		data := []byte(*content)
		if isBinary {
			var err error
			data, err = base64.StdEncoding.DecodeString(*content)
			if err != nil {
				return nil, fmt.Errorf("invalid Artifact file base64")
			}
		}
		total += len(data)
		if total > maxArtifactFileBytes {
			return nil, fmt.Errorf("Artifact files exceed the 4 MiB decoded limit")
		}
		files = append(files, artifactFile{path: name, data: data, digest: fmt.Sprintf("%x", sha256.Sum256(data)), origin: origin})
	}
	return files, nil
}

func artifactFilePublishArgs(name string, input map[string]json.RawMessage) (map[string]any, []artifactFile, error) {
	params, err := artifactFilePublishParams(name, input)
	if err != nil {
		return nil, nil, err
	}
	files, err := decodeArtifactFiles(input["files"], false)
	if err != nil {
		return nil, nil, err
	}
	if err := requireArtifactFileChanges(params, files); err != nil {
		return nil, nil, err
	}
	return params, files, nil
}

func artifactFilePublishParams(name string, input map[string]json.RawMessage) (map[string]any, error) {
	create := name == artifactCreateFilesTool
	params := make(map[string]any)
	for key, raw := range input {
		switch key {
		case "files":
			continue
		case "remove":
			var paths []string
			if create || json.Unmarshal(raw, &paths) != nil || paths == nil || len(paths) > maxArtifactFiles {
				return nil, fmt.Errorf("invalid Artifact file removal list")
			}
			for _, name := range paths {
				if !validArtifactPath(name) {
					return nil, fmt.Errorf("invalid Artifact file removal path")
				}
			}
			params[key] = paths
			continue
		case "title", "icon":
			if !create {
				return nil, fmt.Errorf("Artifact file updates cannot set %s", key)
			}
		case "slug", "base_version", "mode", "shared_live", "artifact_title":
			if create {
				return nil, fmt.Errorf("Artifact file creation cannot set %s", key)
			}
		case "contract", "label":
		default:
			return nil, fmt.Errorf("unsupported Artifact file argument %q", key)
		}
		value, err := artifactStringArgument(key, raw)
		if err != nil {
			return nil, err
		}
		if key == "mode" && value != "patch" && value != "replace" {
			return nil, fmt.Errorf("invalid Artifact file publish mode")
		}
		params[key] = value
	}
	if create {
		if params["title"] == nil {
			return nil, fmt.Errorf("Artifact file creation requires a title")
		}
		if params["icon"] == nil {
			params["icon"] = "page"
		}
	}
	if !create && (params["slug"] == nil || params["base_version"] == nil) {
		return nil, fmt.Errorf("Artifact file updates require a slug and base version")
	}
	return params, nil
}

func requireArtifactFileChanges(params map[string]any, files []artifactFile) error {
	remove, _ := params["remove"].([]string)
	if len(files)+len(remove) == 0 {
		return fmt.Errorf("provide at least one Artifact file or removal")
	}
	return nil
}

type artifactUpload struct {
	url   string
	token string
	uri   string
}

func parseArtifactUpload(entry ojson.Result, file artifactFile, slug string) (artifactUpload, error) {
	uri := entry.Get("uri").String()
	resource, err := url.Parse(uri)
	if err != nil || resource.Scheme != "artifact-file" || resource.Host != slug || resource.User != nil ||
		entry.Get("sha256").String() != file.digest {
		return artifactUpload{}, fmt.Errorf("Claude Artifact upload authorization does not match the file")
	}
	upload := entry.Get("upload")
	if !upload.Exists() {
		// Anthropic omits the ticket when these bytes already exist in the Artifact.
		return artifactUpload{uri: uri}, nil
	}
	address := upload.Get("url").String()
	token := upload.Get("headers.X-Upload-Token").String()
	endpoint, err := url.Parse(address)
	if err != nil || endpoint.Scheme != "https" || endpoint.Host != "api.anthropic.com" || endpoint.User != nil ||
		endpoint.RawQuery != "" || endpoint.ForceQuery || endpoint.Fragment != "" || endpoint.RawPath != "" {
		return artifactUpload{}, fmt.Errorf("invalid Claude Artifact upload endpoint")
	}
	ticket, ok := strings.CutPrefix(endpoint.Path, artifactUploadPath)
	if !ok || ticket == "" || len(ticket) > 128 || strings.Trim(ticket, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-") != "" {
		return artifactUpload{}, fmt.Errorf("invalid Claude Artifact upload ticket path")
	}
	if upload.Get("method").String() != http.MethodPut || token == "" {
		return artifactUpload{}, fmt.Errorf("invalid Claude Artifact upload authorization")
	}
	return artifactUpload{url: address, token: token, uri: uri}, nil
}

func uploadArtifactFile(ctx context.Context, client *http.Client, upload artifactUpload, file artifactFile) error {
	var body io.Reader = bytes.NewReader(file.data)
	if file.disk != nil {
		stream, err := file.disk.Open()
		if err != nil {
			return fmt.Errorf("could not open the Artifact file for upload")
		}
		defer func() { _ = stream.Close() }()
		body = stream
	}
	if file.size() == 0 {
		body = http.NoBody
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, upload.url, body)
	if err != nil {
		return fmt.Errorf("could not prepare the Claude Artifact upload")
	}
	req.ContentLength = file.size()
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("X-Upload-Token", upload.token)
	response, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("Claude Artifact file upload failed")
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return fmt.Errorf("Claude Artifact file upload returned HTTP %d", response.StatusCode)
	}
	return nil
}

func (g *Gateway) publishArtifactFiles(ctx context.Context, client *http.Client, principal string, entry target, token string, input map[string]json.RawMessage) (json.RawMessage, error) {
	publishTool := artifactPublishFilesTool
	var params map[string]any
	var files []artifactFile
	var err error
	if entry.upstreamName == artifactUploadAssetsTool {
		publishTool = artifactUploadAssetsTool
		params, files, err = artifactAssetUploadArgs(input)
	} else {
		params, files, err = artifactFilePublishArgs(entry.upstreamName, input)
	}
	if err != nil {
		return nil, err
	}
	stillAuthorized := func() bool {
		_, current := g.authorizedTarget(principal, entry)
		return current == token
	}
	return publishStagedArtifactFiles(ctx, client, token, publishTool, params, files, stillAuthorized)
}

func publishStagedArtifactFiles(ctx context.Context, client *http.Client, token, publishTool string, params map[string]any, files []artifactFile, stillAuthorized func() bool) (json.RawMessage, error) {
	nameField := "as"
	if publishTool == artifactUploadAssetsTool {
		nameField = "name"
	}
	if !stillAuthorized() {
		return nil, fmt.Errorf("Claude Artifact file access was revoked")
	}
	session := session{endpoint: artifactsURL}
	if err := session.initialize(ctx, client, token); err != nil {
		return nil, fmt.Errorf("Claude Artifact file service unavailable")
	}
	publishedFiles := make([]map[string]string, 0, len(files))
	if len(files) != 0 {
		manifest := make([]map[string]any, len(files))
		for i, file := range files {
			manifest[i] = map[string]any{"name": file.path, "size": file.size(), "sha256": file.digest}
		}
		authorization := map[string]any{"for_tool": publishTool, "files": manifest}
		if slug, ok := params["slug"]; ok {
			authorization["slug"] = slug
		}
		if !stillAuthorized() {
			return nil, fmt.Errorf("Claude Artifact file access was revoked")
		}
		raw, _, err := session.request(ctx, client, token, "tools/call", map[string]any{
			"name": "authorize_upload", "arguments": authorization,
		})
		if err != nil || ojson.GetBytes(raw, "isError").Bool() {
			return nil, fmt.Errorf("Claude Artifact file authorization failed")
		}
		response := ojson.GetBytes(raw, "structuredContent")
		slug := response.Get("arguments.slug").String()
		if slug == "" || (params["slug"] != nil && params["slug"] != slug) {
			return nil, fmt.Errorf("Claude Artifact upload authorization selected a different Artifact")
		}
		params["slug"] = slug
		descriptors := response.Get("files").Array()
		if len(descriptors) != len(files) {
			return nil, fmt.Errorf("Claude Artifact upload authorization did not match the file manifest")
		}
		uploads := make([]artifactUpload, len(files))
		for i, file := range files {
			uploads[i], err = parseArtifactUpload(descriptors[i], file, slug)
			if err != nil {
				return nil, err
			}
		}
		for i, file := range files {
			if !stillAuthorized() {
				return nil, fmt.Errorf("Claude Artifact file access was revoked")
			}
			if uploads[i].url != "" {
				if err := uploadArtifactFile(ctx, client, uploads[i], file); err != nil {
					return nil, err
				}
			}
			published := map[string]string{nameField: file.path, "uri": uploads[i].uri}
			if file.origin != "" {
				published["origin"] = file.origin
			}
			publishedFiles = append(publishedFiles, published)
		}
	}
	if !stillAuthorized() {
		return nil, fmt.Errorf("Claude Artifact file access was revoked")
	}
	params["files"] = publishedFiles
	result, _, err := session.request(ctx, client, token, "tools/call", map[string]any{"name": publishTool, "arguments": params})
	if err != nil {
		return nil, fmt.Errorf("Claude Artifact file publish failed")
	}
	return result, nil
}
