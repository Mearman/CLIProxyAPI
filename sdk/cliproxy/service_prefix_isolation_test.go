package cliproxy

import (
	"context"
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/util"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/config"
)

// With force-model-prefix, a prefixed login serves only requests that name its prefix, and logins without one are unaffected.
func TestForceModelPrefixIsolatesPrefixedLogin(t *testing.T) {
	const model = "claude-sonnet-4-6"
	ctx := context.Background()
	s := &Service{cfg: &config.Config{SDKConfig: config.SDKConfig{ForceModelPrefix: true}}, coreManager: coreauth.NewManager(nil, nil, nil)}
	models := registry.GetGlobalRegistry()
	add := func(id, prefix string) *coreauth.Auth {
		t.Helper()
		auth, err := s.coreManager.Register(coreauth.WithSkipPersist(ctx), &coreauth.Auth{ID: id, Provider: "claude", Prefix: prefix, Status: coreauth.StatusActive})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { models.UnregisterClient(id) })
		s.refreshModelRegistrationForAuth(auth)
		return auth
	}
	isolated := add("isolation-novus", "novus")

	for _, info := range models.GetModelsForClient(isolated.ID) {
		if info.ID[:len("novus/")] != "novus/" {
			t.Fatalf("prefixed login registered the unprefixed model %q", info.ID)
		}
	}
	pick := func(requested string) (string, error) {
		auth, err := s.coreManager.SelectAuth(ctx, "claude", requested, cliproxyexecutor.Options{})
		if err != nil {
			return "", err
		}
		return auth.ID, nil
	}
	// The prefixed login is the only one there is, so any way past the prefix would find it.
	if id, err := pick(model); err == nil {
		t.Fatalf("unprefixed request was served by %s", id)
	}
	if resolved := util.ResolveAutoModel("auto"); resolved != "auto" {
		t.Fatalf("auto resolved to %q with only a prefixed login available", resolved)
	}
	if id, err := pick("novus/" + model); err != nil || id != isolated.ID {
		t.Fatalf("prefixed request = %q, %v", id, err)
	}

	plain := add("isolation-plain", "")
	if !models.ClientSupportsModel(plain.ID, model) {
		t.Fatal("login without a prefix lost its unprefixed models")
	}
	for range 4 {
		if id, err := pick(model); err != nil || id != plain.ID {
			t.Fatalf("unprefixed request = %q, %v, want the login without a prefix", id, err)
		}
	}
	if resolved := util.ResolveAutoModel("auto"); resolved == "auto" || (len(resolved) > 6 && resolved[:6] == "novus/") {
		t.Fatalf("auto resolved to %q", resolved)
	}
}
