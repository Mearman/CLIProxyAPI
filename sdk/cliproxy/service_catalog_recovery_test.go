package cliproxy

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/config"
)

// A process that boots before its network is up must route models it learns of later without being restarted.
func TestCatalogRecoveryReachesAlreadyRegisteredClients(t *testing.T) {
	const newModel = "claude-recovered-regression"
	read := func(name string) (string, []byte) {
		t.Helper()
		path, errAbs := filepath.Abs(filepath.Join("..", "..", "internal", "registry", "models", name))
		if errAbs != nil {
			t.Fatal(errAbs)
		}
		data, errRead := os.ReadFile(path)
		if errRead != nil {
			t.Fatal(errRead)
		}
		return path, data
	}
	_, original := read("models.json")
	codexPath, _ := read("codex_client_models.json")
	devinPath, _ := read("devin_models.json")
	updated := bytes.Replace(original, []byte(`"claude": [`), []byte(`"claude": [{"id":"`+newModel+`","object":"model","type":"claude","owned_by":"anthropic"},`), 1)
	if bytes.Equal(updated, original) {
		t.Fatal("fixture has no claude section to extend")
	}

	var served atomic.Pointer[[]byte]
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		data := served.Load()
		if data == nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write(*data)
	}))
	defer server.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := &Service{cfg: &config.Config{}, coreManager: coreauth.NewManager(nil, nil, nil)}
	s.registerModelRefreshCallback()
	defer registry.SetModelRefreshCallback(nil)
	sources := config.ModelCatalogs{Catalog: server.URL, CodexCatalog: codexPath, DevinCatalog: devinPath}
	registry.StartModelCatalogUpdaters(ctx, sources, false)

	auth, errRegister := s.coreManager.Register(coreauth.WithSkipPersist(ctx), &coreauth.Auth{ID: "catalog-recovery-claude", Provider: "claude", Status: coreauth.StatusActive})
	if errRegister != nil {
		t.Fatal(errRegister)
	}
	models := registry.GetGlobalRegistry()
	defer models.UnregisterClient(auth.ID)
	s.refreshModelRegistrationForAuth(auth)
	if models.ClientSupportsModel(auth.ID, newModel) {
		t.Fatal("model was registered while its catalog was unreachable")
	}

	// Only the background retry runs from here: nothing restarts the service or asks for a refresh.
	served.Store(&updated)
	deadline := time.After(30 * time.Second)
	poll := time.NewTicker(10 * time.Millisecond)
	defer poll.Stop()
	for !models.ClientSupportsModel(auth.ID, newModel) {
		select {
		case <-poll.C:
		case <-deadline:
			t.Fatal("registered client did not gain the recovered model")
		}
	}

	// Leave the process-wide catalog as other tests expect it.
	served.Store(&original)
	if _, errRefresh := registry.RefreshModelCatalogs(ctx); errRefresh != nil {
		t.Fatal(errRefresh)
	}
}
