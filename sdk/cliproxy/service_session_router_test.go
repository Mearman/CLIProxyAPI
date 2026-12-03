package cliproxy

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	sdkAuth "github.com/router-for-me/CLIProxyAPI/v8/sdk/auth"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

type sessionRouterTokenStore struct {
	cooldownProviderTokenStore
	router *coreauth.SessionRouter
}

func (s *sessionRouterTokenStore) SessionRouter() *coreauth.SessionRouter { return s.router }

func TestBuildGivesTheManagerTheTokenStoresSessionRouter(t *testing.T) {
	originalStore := sdkAuth.GetTokenStore()
	t.Cleanup(func() { sdkAuth.RegisterTokenStore(originalStore) })

	router := coreauth.NewSessionRouter(time.Now)
	sdkAuth.RegisterTokenStore(&sessionRouterTokenStore{router: router})
	service, errBuild := NewBuilder().
		WithConfig(&config.Config{AuthDir: t.TempDir()}).
		WithConfigPath(filepath.Join(t.TempDir(), "config.yaml")).
		Build()
	if errBuild != nil {
		t.Fatalf("Build() error = %v", errBuild)
	}
	if got := service.coreManager.SessionRouter(); got != router {
		t.Fatalf("manager session router = %p, want the token store's %p", got, router)
	}
}
