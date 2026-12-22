package claudeconnectors

import (
	"io"
	"net/http"
	"strings"
	"testing"

	log "github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

// A login whose Artifact tools cannot be listed used to vanish from the catalogue with nothing in the log,
// which made a grant that was there look like one that was missing.
func TestFailedArtifactDiscoveryIsLoggedWithItsReason(t *testing.T) {
	ctx := t.Context()
	manager := coreauth.NewManager(nil, nil, nil)
	if _, err := manager.Register(ctx, &coreauth.Auth{ID: "team", Provider: "claude", Metadata: map[string]any{
		"access_token": "sk-ant-oat-team", "account_uuid": "subject", "organization_uuid": "org",
	}}); err != nil {
		t.Fatal(err)
	}
	grants := []config.OAuthCapabilityGrant{{ClientKey: "reader", Accounts: map[string][]string{"team": {"claude.artifacts.read"}}}}
	cfg := &config.SDKConfig{OAuthCapabilityGrants: &grants, OAuthCapabilityAccounts: map[string]config.OAuthCapabilityAccount{
		"team": {Provider: "claude", CredentialID: "team", Subject: "subject", Organization: "org"},
	}}
	g := New(manager, func() *config.SDKConfig { return cfg })
	g.client.Transport = roundTrip(func(req *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusForbidden, Body: io.NopCloser(strings.NewReader(`{"error":"artifacts are off for this organization"}`)), Header: make(http.Header)}, nil
	})
	hook := logtest.NewGlobal()
	defer hook.Reset()
	previous := log.GetLevel()
	log.SetLevel(log.WarnLevel)
	defer log.SetLevel(previous)

	if tools := g.tools(ctx, "reader"); len(tools) != 0 {
		t.Fatalf("a login whose Artifact tools cannot be listed offered %d tools", len(tools))
	}
	var logged string
	for _, entry := range hook.AllEntries() {
		if entry.Level == log.WarnLevel && strings.Contains(entry.Message, "artifact") {
			logged = entry.Message
		}
	}
	if logged == "" {
		t.Fatal("the failed Artifact discovery left nothing in the log")
	}
	if !strings.Contains(logged, "team") || !strings.Contains(logged, "403") {
		t.Fatalf("the log line must name the login and the upstream status: %q", logged)
	}
	if strings.Contains(logged, "sk-ant-oat-team") {
		t.Fatalf("the log line leaks the access token: %q", logged)
	}
}
