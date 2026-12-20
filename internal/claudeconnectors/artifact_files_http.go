package claudeconnectors

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"path"
	"slices"
	"strings"

	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
)

const (
	ArtifactMultipartPath         = "/v1/claude/artifacts/upload"
	maxArtifactMultipartFileBytes = 32 << 20
	maxArtifactMultipartBody      = maxArtifactMultipartFileBytes + (1 << 20)
	maxArtifactMultipartMetadata  = 128 << 10
)

type artifactMultipartOperation struct {
	capability string
	tool       string
	assets     bool
}

func artifactUploadOperation(route string) (artifactMultipartOperation, bool) {
	switch route {
	case ArtifactMultipartPath + "/create":
		return artifactMultipartOperation{capability: artifactFilesCreateCapability, tool: artifactPublishFilesTool}, true
	case ArtifactMultipartPath + "/publish":
		return artifactMultipartOperation{capability: artifactFilesUpdateCapability, tool: artifactPublishFilesTool}, true
	case ArtifactMultipartPath + "/assets":
		return artifactMultipartOperation{capability: artifactAssetsUploadCapability, tool: artifactUploadAssetsTool, assets: true}, true
	default:
		return artifactMultipartOperation{}, false
	}
}

// ServeArtifactMultipart publishes caller-supplied files using the selected account's OAuth grant.
func (g *Gateway) ServeArtifactMultipart(w http.ResponseWriter, r *http.Request, principal string) {
	operation, ok := artifactUploadOperation(r.URL.Path)
	if !ok {
		http.NotFound(w, r)
		return
	}
	deny := func() {
		http.Error(w, "Claude Artifact account is unavailable or not granted", http.StatusForbidden)
	}
	if len(r.Header.Values("X-CLIProxy-Account")) > 1 || !accountOriginAllowed(r) {
		deny()
		return
	}
	entry, ok := g.accountTarget(principal, strings.TrimSpace(r.Header.Get("X-CLIProxy-Account")), operation.capability)
	if !ok {
		deny()
		return
	}
	auth, token := g.authorizedTarget(principal, entry)
	if token == "" {
		deny()
		return
	}
	stillAuthorized := func() bool {
		_, current := g.authorizedTarget(principal, entry)
		return current == token
	}
	if r.URL.RawQuery != "" {
		http.Error(w, "Use the artifact form field for publication parameters", http.StatusBadRequest)
		return
	}
	if r.ContentLength > maxArtifactMultipartBody {
		http.Error(w, "Artifact upload exceeds the multipart size limit", http.StatusRequestEntityTooLarge)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxArtifactMultipartBody)
	if err := r.ParseMultipartForm(256 << 10); err != nil {
		var limit *http.MaxBytesError
		if errors.As(err, &limit) || errors.Is(err, multipart.ErrMessageTooLarge) {
			http.Error(w, "Artifact upload exceeds the multipart size limit", http.StatusRequestEntityTooLarge)
		} else {
			http.Error(w, "Expected multipart Artifact files", http.StatusBadRequest)
		}
		return
	}
	form := r.MultipartForm
	defer func() { _ = form.RemoveAll() }()
	params, err := artifactMultipartParams(form, operation)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	files, err := artifactMultipartFiles(form, operation.assets)
	if err != nil {
		var limit *http.MaxBytesError
		status := http.StatusBadRequest
		if errors.As(err, &limit) {
			status = http.StatusRequestEntityTooLarge
		}
		http.Error(w, err.Error(), status)
		return
	}
	if err := requireArtifactFileChanges(params, files); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	ctx := r.Context()
	client := g.clientFor(ctx, auth)
	if !stillAuthorized() {
		deny()
		return
	}
	if _, err := verifySubscriptionProfile(ctx, client, auth, token); err != nil {
		deny()
		return
	}
	result, err := publishStagedArtifactFiles(ctx, client, token, operation.tool, params, files, stillAuthorized)
	if !stillAuthorized() {
		deny()
		return
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	status := http.StatusOK
	if ojson.GetBytes(result, "isError").Bool() {
		status = http.StatusBadGateway
	} else if operation.capability == artifactFilesCreateCapability {
		status = http.StatusCreated
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(result)
}

func artifactMultipartParams(form *multipart.Form, operation artifactMultipartOperation) (map[string]any, error) {
	metadata := form.Value["artifact"]
	if len(form.Value) != 1 || len(metadata) != 1 || len(metadata[0]) > maxArtifactMultipartMetadata {
		return nil, fmt.Errorf("expected one artifact JSON form field")
	}
	var input map[string]json.RawMessage
	if err := json.Unmarshal([]byte(metadata[0]), &input); err != nil || input == nil || input["files"] != nil {
		return nil, fmt.Errorf("invalid Artifact publication metadata")
	}
	if operation.assets {
		return artifactAssetUploadParams(input)
	}
	tool := artifactPublishFilesTool
	if operation.capability == artifactFilesCreateCapability {
		tool = artifactCreateFilesTool
	}
	return artifactFilePublishParams(tool, input)
}

func artifactMultipartFiles(form *multipart.Form, assets bool) ([]artifactFile, error) {
	maxFiles := maxArtifactFiles
	if assets {
		maxFiles = 25
	}
	if len(form.File) > maxFiles || (assets && len(form.File) == 0) {
		return nil, fmt.Errorf("invalid number of Artifact files")
	}
	files := make([]artifactFile, 0, len(form.File))
	var total int64
	for key, parts := range form.File {
		name, ok := strings.CutPrefix(key, "file.")
		if !ok || len(parts) != 1 || !validArtifactPath(name) || (assets && path.Base(name) != name) {
			return nil, fmt.Errorf("each Artifact file requires a unique file.<relative path> part")
		}
		total += parts[0].Size
		if total > maxArtifactMultipartFileBytes {
			return nil, &http.MaxBytesError{Limit: maxArtifactMultipartFileBytes}
		}
		files = append(files, artifactFile{path: name, disk: parts[0]})
	}
	slices.SortFunc(files, func(a, b artifactFile) int { return strings.Compare(a.path, b.path) })
	for i := range files {
		digest, err := artifactMultipartDigest(files[i].disk)
		if err != nil {
			return nil, err
		}
		files[i].digest = digest
	}
	return files, nil
}

func artifactMultipartDigest(file *multipart.FileHeader) (string, error) {
	stream, err := file.Open()
	if err != nil {
		return "", fmt.Errorf("could not open supplied Artifact file")
	}
	defer func() { _ = stream.Close() }()
	digest := sha256.New()
	count, err := io.Copy(digest, stream)
	if err != nil || count != file.Size {
		return "", fmt.Errorf("could not read supplied Artifact file")
	}
	return fmt.Sprintf("%x", digest.Sum(nil)), nil
}
