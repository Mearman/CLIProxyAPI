package auth

import (
	"testing"
	"time"

	internalconfig "github.com/router-for-me/CLIProxyAPI/v8/internal/config"
)

func TestClientProviderKeys(t *testing.T) {
	cfg := &internalconfig.Config{}
	cfg.ClientKeyProviders = map[string][]string{"scoped": {"Route"}, "none": {}}
	if _, restricted := ClientProviderKeys(cfg, "full"); restricted {
		t.Fatal("an unlisted key is unrestricted")
	}
	if providers, restricted := ClientProviderKeys(cfg, "none"); !restricted || len(providers) != 0 {
		t.Fatalf("an empty list allows nothing: %v %v", providers, restricted)
	}
	providers, restricted := ClientProviderKeys(cfg, "scoped")
	if !restricted {
		t.Fatal("a listed key is restricted")
	}
	eligibility := authSelectionEligibility{providers: providers}
	for provider, want := range map[string]bool{"openai-compatible-route": true, "claude": false, "openai-compatible-other": false} {
		if got := eligibility.allows(&Auth{Provider: provider}, "model"); got != want {
			t.Errorf("%s allowed = %v, want %v", provider, got, want)
		}
	}
}

func TestRouteCooldownStaysLocal(t *testing.T) {
	m := NewManager(nil, nil, nil)
	next := time.Now().Add(time.Hour)
	m.auths = map[string]*Auth{}
	for id, route := range map[string]string{"route": "true", "account": ""} {
		m.auths[id] = &Auth{ID: id, Provider: "claude", Attributes: map[string]string{AttributeRouteProvider: route}, Unavailable: true, NextRetryAfter: next, Quota: QuotaState{Exceeded: true, NextRecoverAt: next}}
	}
	records := m.cooldownStateRecordsSnapshot()
	if len(records) == 0 {
		t.Fatal("an account's cooldown was not recorded, so the check below would prove nothing")
	}
	for _, record := range records {
		if record.AuthID == "route" {
			t.Fatal("a route's cooldown was recorded")
		}
	}
}
