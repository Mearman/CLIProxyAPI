package claudeconnectors

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/gorilla/websocket"
	claudeauth "github.com/router-for-me/CLIProxyAPI/v8/internal/auth/claude"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func TestClaudeVoiceGrantRoutesAndRevokesStreams(t *testing.T) {
	ctx := t.Context()
	manager := coreauth.NewManager(nil, nil, nil)
	accounts := map[string]config.OAuthCapabilityAccount{}
	for _, alias := range []string{"a", "b"} {
		_, err := manager.Register(ctx, &coreauth.Auth{ID: alias, Provider: "claude", Metadata: map[string]any{
			"access_token": "sk-ant-oat-" + alias, "account_uuid": "subject-" + alias, "organization_uuid": "org",
		}})
		if err != nil {
			t.Fatal(err)
		}
		accounts[alias] = config.OAuthCapabilityAccount{Provider: "claude", CredentialID: alias, Subject: "subject-" + alias, Organization: "org"}
	}
	grants := []config.OAuthCapabilityGrant{
		{ClientKey: "both", Accounts: map[string][]string{"a": {voiceCapability}, "b": {voiceCapability}}},
		{ClientKey: "only-a", Accounts: map[string][]string{"a": {voiceCapability}, "b": {"claude.account.profile"}}},
		{ClientKey: "only-b", Accounts: map[string][]string{"b": {voiceCapability}}},
	}
	var cfg atomic.Pointer[config.SDKConfig]
	cfg.Store(&config.SDKConfig{OAuthCapabilityAccounts: accounts, OAuthCapabilityGrants: &grants})
	gateway := New(manager, cfg.Load)
	var profiles, dials atomic.Int32
	var mismatch, revokeOnProfile atomic.Bool
	revokedGrants := []config.OAuthCapabilityGrant{}
	revoked := &config.SDKConfig{OAuthCapabilityAccounts: accounts, OAuthCapabilityGrants: &revokedGrants}
	gateway.client.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		profiles.Add(1)
		alias := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer sk-ant-oat-")
		if r.URL.String() != claudeauth.ProfileURL || (alias != "a" && alias != "b") {
			t.Error("profile verification did not use the scoped credential")
		}
		if mismatch.Load() {
			alias = "different"
		}
		if revokeOnProfile.Load() {
			cfg.Store(revoked)
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(
			fmt.Sprintf(`{"account":{"uuid":"subject-%s"},"organization":{"uuid":"org"}}`, alias)))}, nil
	})
	frames := make(chan string, 8)
	upgrader := websocket.Upgrader{}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			t.Error(err)
			return
		}
		defer func() { _ = conn.Close() }()
		alias := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer sk-ant-oat-")
		for {
			kind, data, err := conn.ReadMessage()
			if err != nil {
				return
			}
			frames <- fmt.Sprintf("%s:%d:%x", alias, kind, data)
			if err := conn.WriteMessage(websocket.TextMessage, []byte(`{"type":"TranscriptText","data":"`+alias+`"}`)); err != nil {
				return
			}
		}
	}))
	defer upstream.Close()
	gateway.voiceDial = func(ctx context.Context, proxy, endpoint string, headers http.Header) (*websocket.Conn, *http.Response, error) {
		dials.Add(1)
		address, err := url.Parse(endpoint)
		if err != nil || address.Scheme != "wss" || address.Host != "api.anthropic.com" ||
			address.Path != VoicePath || address.Query().Get("sample_rate") != "16000" ||
			address.Query().Get("language") != "en-US" || headers.Get("Cookie") != "" ||
			headers.Get("X-CLIProxy-Account") != "" || headers.Get("X-Config-Keyterms") != "test, PCM" {
			t.Error("proxy constructed an unexpected upstream speech request")
		}
		return websocket.DefaultDialer.DialContext(ctx, "ws"+strings.TrimPrefix(upstream.URL, "http"), headers)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gateway.ServeVoice(w, r, r.Header.Get("X-Proxy-Test-Key"))
	}))
	defer server.Close()
	dial := func(principal string, aliases []string, query string) (*websocket.Conn, *http.Response, error) {
		headers := http.Header{"X-Proxy-Test-Key": {principal}, "Cookie": {"private=value"}, "X-CLIProxy-Account": aliases, "X-Config-Keyterms": {"test, PCM"}}
		return websocket.DefaultDialer.DialContext(ctx, "ws"+strings.TrimPrefix(server.URL, "http")+VoicePath+"?"+query, headers)
	}
	deny := func(key string, aliases []string, query string, status int) {
		t.Helper()
		conn, response, err := dial(key, aliases, query)
		if conn != nil {
			_ = conn.Close()
		}
		if response != nil {
			_ = response.Body.Close()
		}
		if err == nil || response == nil || response.StatusCode != status {
			t.Fatalf("expected denied speech handshake with HTTP %d", status)
		}
	}
	deny("missing", []string{"a"}, "language=en-US", http.StatusForbidden)
	deny("only-a", []string{"b"}, "language=en-US", http.StatusForbidden)
	deny("both", nil, "language=en-US", http.StatusForbidden)
	deny("both", []string{"a", "b"}, "language=en-US", http.StatusForbidden)
	deny("both", []string{"a"}, "language=en-US&account=b", http.StatusBadRequest)
	if profiles.Load() != 0 || dials.Load() != 0 {
		t.Fatal("denied requests reached Anthropic")
	}
	mismatch.Store(true)
	deny("both", []string{"b"}, "language=en-US", http.StatusForbidden)
	mismatch.Store(false)
	original := cfg.Load()
	revokeOnProfile.Store(true)
	deny("both", []string{"b"}, "language=en-US", http.StatusForbidden)
	revokeOnProfile.Store(false)
	cfg.Store(original)
	if profiles.Load() != 2 || dials.Load() != 0 {
		t.Fatal("unverified or revoked account attempted an upstream upgrade")
	}
	for _, test := range []struct{ key, alias, want string }{{"both", "a", "a"}, {"both", "b", "b"}, {"only-b", "", "b"}} {
		var headers []string
		if test.alias != "" {
			headers = []string{test.alias}
		}
		conn, _, err := dial(test.key, headers, "language=en-US")
		if err != nil {
			t.Fatal(err)
		}
		if err := conn.WriteMessage(websocket.BinaryMessage, []byte{0, 1}); err != nil {
			t.Fatal(err)
		}
		kind, reply, err := conn.ReadMessage()
		if err != nil || kind != websocket.TextMessage || !strings.Contains(string(reply), `"data":"`+test.want+`"`) {
			t.Fatal("speech transcript came from a different account")
		}
		if frame := <-frames; frame != test.want+":2:0001" {
			t.Fatal("speech audio reached a different account")
		}
		if test.alias == "" {
			cfg.Store(revoked)
			_ = conn.WriteMessage(websocket.BinaryMessage, []byte{1, 2})
			if _, _, err := conn.ReadMessage(); err == nil {
				t.Fatal("revoked speech stream continued")
			}
			select {
			case <-frames:
				t.Fatal("revoked speech stream forwarded audio")
			default:
			}
		}
		_ = conn.Close()
	}
}

func TestClaudeVoiceNormalizesControlFrames(t *testing.T) {
	normalized, ok := voiceFrame(websocket.TextMessage, []byte(`{"type":"Unsupported","Type":"CloseStream"}`))
	if !ok || string(normalized) != `{"type":"CloseStream"}` {
		t.Fatal("speech control did not produce a single upstream action")
	}
	for _, invalid := range []string{`{"type":"KeepAlive","account":"other"}`, `{"type":"Unsupported"}`, `{"type":"KeepAlive"}{}`} {
		if _, ok := voiceFrame(websocket.TextMessage, []byte(invalid)); ok {
			t.Fatalf("speech relay accepted an unsupported control: %s", invalid)
		}
	}
}
