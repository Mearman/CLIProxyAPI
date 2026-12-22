package cliproxy

import (
	"context"
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	coreusage "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/usage"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/config"
)

func TestRestrictedPrefixServesOnlyItsClientKeys(t *testing.T) {
	const model = "claude-sonnet-4-6"
	for _, forced := range []bool{true, false} {
		cfg := &config.Config{SDKConfig: config.SDKConfig{ForceModelPrefix: forced, PrefixClientKeys: map[string][]string{" novus/": {"novus-key"}}}}
		s := &Service{cfg: cfg, coreManager: coreauth.NewManager(nil, nil, nil)}
		s.coreManager.SetConfig(cfg)
		auth, err := s.coreManager.Register(coreauth.WithSkipPersist(context.Background()), &coreauth.Auth{ID: "client-keys-novus", Provider: "claude", Prefix: "novus", Status: coreauth.StatusActive})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { registry.GetGlobalRegistry().UnregisterClient(auth.ID) })
		s.refreshModelRegistrationForAuth(auth)

		requested := []string{"novus/" + model}
		if !forced {
			requested = append(requested, model)
		}
		for _, name := range requested {
			for key, allowed := range map[string]bool{"novus-key": true, "other-key": false, "": false} {
				ctx := coreusage.WithAPIKey(context.Background(), key)
				_, errSelect := s.coreManager.SelectAuth(ctx, "claude", name, cliproxyexecutor.Options{})
				if (errSelect == nil) != allowed {
					t.Fatalf("forced=%t model=%s key=%q: error = %v, want allowed=%t", forced, name, key, errSelect, allowed)
				}
			}
		}
		other := coreusage.WithAPIKey(context.Background(), "other-key")
		if s.coreManager.ClientMayUseModel(other, "novus/"+model) || !s.coreManager.ClientMayUseModel(other, model) {
			t.Fatal("ClientMayUseModel disagrees with selection")
		}
		// Lifting the restriction takes effect without registering anything again.
		open := *cfg
		open.PrefixClientKeys = nil
		s.coreManager.SetConfig(&open)
		if _, errSelect := s.coreManager.SelectAuth(other, "claude", "novus/"+model, cliproxyexecutor.Options{}); errSelect != nil {
			t.Fatalf("unrestricted prefix refused: %v", errSelect)
		}
		registry.GetGlobalRegistry().UnregisterClient(auth.ID)
	}
}
