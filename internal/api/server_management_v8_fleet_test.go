package api

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/api/handlers/management"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
)

func TestManagementV8FleetRoutesRequireTheSecretKey(t *testing.T) {
	gin.SetMode(gin.TestMode)
	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(cfgPath, []byte("port: 8317\nremote-management: {secret-key: test-password}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.LoadConfig(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	h := management.NewHandler(cfg, cfgPath, nil)
	h.SetLocalPassword("test-password")
	s := &Server{cfg: cfg, engine: gin.New(), mgmt: h}
	s.managementRoutesEnabled.Store(true)
	s.registerManagementRoutes()

	for _, path := range []string{"instances", "activity", "logs"} {
		for key, want := range map[string]int{"": http.StatusUnauthorized, "test-password": http.StatusOK} {
			req := httptest.NewRequest(http.MethodGet, "/v8/management/fleet/"+path, nil)
			req.RemoteAddr = "127.0.0.1:1234"
			if key != "" {
				req.Header.Set("Authorization", "Bearer "+key)
			}
			recorder := httptest.NewRecorder()
			s.engine.ServeHTTP(recorder, req)
			if recorder.Code != want {
				t.Errorf("%s with key %q = %d, want %d: %s", path, key, recorder.Code, want, recorder.Body)
			}
		}
	}
}
