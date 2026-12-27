// Package replicatest serves the part of a Cascade node's HTTP API the replicated store uses, from memory, for tests.
package replicatest

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/MoeForge/moego/json"
)

// Node is one in-memory node.
type Node struct {
	Server *httptest.Server

	mu    sync.Mutex
	files map[string][]byte
	down  bool
}

// New starts a node that stops with the test.
func New(t *testing.T) *Node {
	n := &Node{files: map[string][]byte{}}
	n.Server = httptest.NewServer(n)
	t.Cleanup(n.Server.Close)
	return n
}

// SetDown makes the node drop every connection, as a lost machine does, or answer again.
func (n *Node) SetDown(down bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.down = down
}

// File returns what the node holds at key.
func (n *Node) File(key string) ([]byte, bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	data, ok := n.files[key]
	return slices.Clone(data), ok
}

func tag(data []byte) string {
	sum := sha256.Sum256(data)
	return `"` + hex.EncodeToString(sum[:]) + `"`
}

// ServeHTTP implements http.Handler.
func (n *Node) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.down {
		panic(http.ErrAbortHandler)
	}
	if r.Header.Get("Authorization") == "" || r.Header.Get("X-Cascade-Bearer-Device") == "" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	var input struct {
		Path   string `json:"path"`
		Cursor string `json:"cursor"`
	}
	switch {
	case strings.HasSuffix(r.URL.Path, "/content"):
		_ = json.Unmarshal([]byte(r.URL.Query().Get("input")), &input)
		current, exists := n.files[input.Path]
		if r.Method == http.MethodGet {
			if !exists {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("ETag", tag(current))
			_, _ = w.Write(current)
			return
		}
		ifMatch := r.Header.Get("If-Match")
		if (r.Header.Get("If-None-Match") == "*" && exists) || (ifMatch != "" && (!exists || ifMatch != tag(current))) {
			w.WriteHeader(http.StatusPreconditionFailed)
			return
		}
		n.files[input.Path] = body
		w.Header().Set("ETag", tag(body))
	case strings.Contains(r.URL.Path, "folder.children"), strings.Contains(r.URL.Path, "file.remove"):
		var request struct {
			Input        json.RawMessage `json:"input"`
			Confirmation string          `json:"confirmation"`
		}
		_ = json.Unmarshal(body, &request)
		_ = json.Unmarshal(request.Input, &input)
		if strings.Contains(r.URL.Path, "file.remove") {
			// Removing asks for confirmation first, as a real node does.
			if request.Confirmation != "challenge-"+input.Path {
				w.WriteHeader(http.StatusPreconditionRequired)
				_, _ = io.WriteString(w, `{"error":{"code":"confirmation_required","detail":{"challenge":"challenge-`+input.Path+`"}}}`)
				return
			}
			delete(n.files, input.Path)
			_, _ = io.WriteString(w, `{"outcome":{"Success":{}}}`)
			return
		}
		n.children(w, input.Path, input.Cursor)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

// children lists one directory two entries a page, so that a caller has to follow the cursor.
func (n *Node) children(w http.ResponseWriter, directory, cursor string) {
	prefix := ""
	if directory != "" {
		prefix = directory + "/"
	}
	kinds := map[string]string{}
	for key := range n.files {
		rest, found := strings.CutPrefix(key, prefix)
		if !found {
			continue
		}
		if name, _, nested := strings.Cut(rest, "/"); nested {
			kinds[prefix+name] = "dir"
		} else {
			kinds[key] = "file"
		}
	}
	if directory != "" && len(kinds) == 0 {
		_, _ = io.WriteString(w, `{"failed":true,"outcome":{"Error":{"code":"store","message":"could not list directory: not found: `+directory+`"}}}`)
		return
	}
	paths := make([]string, 0, len(kinds))
	for path := range kinds {
		paths = append(paths, path)
	}
	slices.Sort(paths)
	offset, _ := strconv.Atoi(cursor)
	end := min(offset+2, len(paths))
	entries := []map[string]string{}
	for _, path := range paths[offset:end] {
		entries = append(entries, map[string]string{"path": path, "kind": kinds[path]})
	}
	value := map[string]any{"entries": entries}
	if end < len(paths) {
		value["next_cursor"] = strconv.Itoa(end)
	}
	data, _ := json.Marshal(map[string]any{"outcome": map[string]any{"Success": value}})
	_, _ = w.Write(data)
}
