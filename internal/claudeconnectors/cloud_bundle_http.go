package claudeconnectors

import (
	"errors"
	"io"
	"mime/multipart"
	"net/http"
	"strings"

	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
)

const (
	CloudBundlePath        = "/v1/claude/cloud/sessions/from-bundle"
	maxCloudLaunchMetadata = 2 << 20
	maxCloudLaunchRequest  = maxCloudBundleBytes + maxCloudLaunchMetadata + (64 << 10)
)

// ServeCloudBundle launches a private cloud session from an authenticated multipart upload.
func (g *Gateway) ServeCloudBundle(w http.ResponseWriter, r *http.Request, principal string) {
	deny := func() {
		http.Error(w, "Claude cloud account is unavailable or not granted", http.StatusForbidden)
	}
	if len(r.Header.Values("X-CLIProxy-Account")) > 1 || !accountOriginAllowed(r) {
		deny()
		return
	}
	entry, ok := g.accountTarget(principal, strings.TrimSpace(r.Header.Get("X-CLIProxy-Account")), cloudBundleCapability)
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
		http.Error(w, "Use the launch form field for session parameters", http.StatusBadRequest)
		return
	}
	if r.ContentLength > maxCloudLaunchRequest {
		http.Error(w, "Claude cloud bundle request is too large", http.StatusRequestEntityTooLarge)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxCloudLaunchRequest)
	if err := r.ParseMultipartForm(256 << 10); err != nil {
		var limit *http.MaxBytesError
		if errors.As(err, &limit) || errors.Is(err, multipart.ErrMessageTooLarge) {
			http.Error(w, "Claude cloud bundle request is too large", http.StatusRequestEntityTooLarge)
		} else {
			http.Error(w, "Expected a multipart launch and bundle", http.StatusBadRequest)
		}
		return
	}
	form := r.MultipartForm
	defer func() { _ = form.RemoveAll() }()
	metadata := form.Value["launch"]
	files := form.File["bundle"]
	if len(form.Value) != 1 || len(form.File) != 1 || len(metadata) != 1 || len(files) != 1 ||
		len(metadata[0]) > maxCloudLaunchMetadata {
		http.Error(w, "Expected exactly one launch field and one bundle file", http.StatusBadRequest)
		return
	}
	file := files[0]
	if file.Size > maxCloudBundleBytes {
		http.Error(w, "Claude cloud bundles must be under 100 MB", http.StatusRequestEntityTooLarge)
		return
	}
	var args map[string]json.RawMessage
	if err := json.Unmarshal([]byte(metadata[0]), &args); err != nil || args["bundle_base64"] != nil {
		http.Error(w, "Invalid Claude cloud launch metadata", http.StatusBadRequest)
		return
	}
	launch, err := buildCloudLaunch(cloudSessionCreateFromBundle, args)
	if err != nil {
		http.Error(w, "Invalid Claude cloud launch metadata", http.StatusBadRequest)
		return
	}
	data, err := file.Open()
	if err != nil {
		http.Error(w, "Could not open the supplied bundle", http.StatusInternalServerError)
		return
	}
	defer func() { _ = data.Close() }()
	header := make([]byte, len("# v2 git bundle\n"))
	if _, errRead := io.ReadFull(data, header); errRead != nil || !hasCloudBundleHeader(header) {
		http.Error(w, "Expected a v2 or v3 Git bundle", http.StatusBadRequest)
		return
	}
	if _, errSeek := data.Seek(0, io.SeekStart); errSeek != nil {
		http.Error(w, "Could not read the supplied bundle", http.StatusInternalServerError)
		return
	}
	if !stillAuthorized() {
		deny()
		return
	}
	ctx := r.Context()
	reply, err := sendCloudLaunch(ctx, g.clientFor(ctx, auth), auth, token, cloudSessionCreateFromBundle, launch, data, file.Size, stillAuthorized)
	if !stillAuthorized() {
		deny()
		return
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_, _ = io.WriteString(w, ojson.GetBytes(reply, "structuredContent").Raw)
}
