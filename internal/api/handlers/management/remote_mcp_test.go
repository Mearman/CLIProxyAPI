package management

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/MoeForge/moego/base64"
	"github.com/MoeForge/moego/json"
	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	sdkauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/auth"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func TestRemoteMCPSignInOverTheManagementAPI(t *testing.T) {
	gin.SetMode(gin.TestMode)
	issued := "first"
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/auth":
			target := "/v3/signin/identifier"
			if strings.Contains(r.URL.Query().Get("scope"), "made.up") {
				target = "/signin/oauth/error"
			}
			http.Redirect(w, r, target, http.StatusFound)
		case "/token":
			id := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"123","email":"me@example.com"}`))
			_, _ = io.WriteString(w, `{"access_token":"a","refresh_token":"`+issued+`","expires_in":3600,"scope":"openid email read","id_token":"x.`+id+`.y"}`)
		default:
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer upstream.Close()
	t.Setenv("TEST_MCP_ID", "client-id")
	t.Setenv("TEST_MCP_SECRET", "client-secret")

	dir := t.TempDir()
	cfg := &config.Config{AuthDir: dir, Port: 8317}
	cfg.RemoteMCP = &config.RemoteMCPConfig{
		OAuth: map[string]config.RemoteMCPOAuth{"test": {
			AuthorizationURL: upstream.URL + "/auth", TokenURL: upstream.URL + "/token", ClientIDEnv: "TEST_MCP_ID", ClientSecretEnv: "TEST_MCP_SECRET",
		}},
		Servers: map[string]config.RemoteMCPServer{
			"notes":   {URL: upstream.URL + "/mcp", OAuth: "test", Scopes: []string{"read"}},
			"refused": {URL: upstream.URL + "/mcp", OAuth: "test", Scopes: []string{"made.up"}},
		},
	}
	manager := coreauth.NewManager(nil, nil, nil)
	h := NewHandlerWithoutConfigFilePath(cfg, manager)
	store := sdkauth.NewFileTokenStore()
	store.SetBaseDir(dir)
	h.tokenStore = store
	h.SetPostAuthPersistHook(func(ctx context.Context, auth *coreauth.Auth) error {
		if _, ok := manager.GetByID(auth.ID); ok {
			_, err := manager.Update(ctx, auth)
			return err
		}
		_, err := manager.Register(ctx, auth)
		return err
	})
	router := gin.New()
	router.GET("/accounts", h.GetRemoteMCPAccounts)
	router.POST("/check", h.CheckRemoteMCPAccount)
	router.POST("/sign-in", h.StartRemoteMCPSignIn)
	router.POST("/callback", h.PostOAuthCallback)
	router.GET("/status", h.GetAuthStatus)
	call := func(method, target, body string) string {
		t.Helper()
		w := httptest.NewRecorder()
		router.ServeHTTP(w, httptest.NewRequest(method, target, strings.NewReader(body)))
		if w.Code != http.StatusOK {
			t.Fatalf("%s %s: %d %s", method, target, w.Code, w.Body)
		}
		if strings.Contains(w.Body.String(), "client-secret") || strings.Contains(w.Body.String(), `"`+issued+`"`) {
			t.Fatalf("%s %s returns a secret", method, target)
		}
		return w.Body.String()
	}

	// A repeat sign-in has to replace the stored refresh token.
	for _, token := range []string{"first", "second"} {
		issued = token
		var started struct {
			URL      string   `json:"url"`
			State    string   `json:"state"`
			Warnings []string `json:"warnings"`
		}
		if err := json.Unmarshal([]byte(call(http.MethodPost, "/sign-in", `{"oauth":"test"}`)), &started); err != nil {
			t.Fatal(err)
		}
		asked, err := url.Parse(started.URL)
		if err != nil {
			t.Fatal(err)
		}
		redirect := asked.Query().Get("redirect_uri")
		if redirect != "http://127.0.0.1:8317"+RemoteMCPCallbackPath || len(started.Warnings) != 1 || strings.Contains(asked.Query().Get("scope"), "made.up") {
			t.Fatalf("redirect = %s, warnings = %v", redirect, started.Warnings)
		}
		body, err := json.Marshal(map[string]string{"redirect_url": redirect + "?code=c&state=" + url.QueryEscape(started.State)})
		if err != nil {
			t.Fatal(err)
		}
		call(http.MethodPost, "/callback", string(body))
		deadline := time.Now().Add(10 * time.Second)
		status := ""
		for !strings.Contains(status, `"status":"ok"`) {
			if time.Now().After(deadline) || strings.Contains(status, `"error"`) {
				t.Fatalf("status = %s", status)
			}
			time.Sleep(50 * time.Millisecond)
			status = call(http.MethodGet, "/status?state="+url.QueryEscape(started.State), "")
		}
		stored, ok := manager.GetByID("mcp-test-me@example.com.json")
		if !ok || stored.Metadata["refresh_token"] != token {
			t.Fatalf("the sign-in with token %s was not adopted", token)
		}
	}
	// The error page never redirects back, so it is posted with the state and the status reports what to leave out.
	var refused struct {
		State string `json:"state"`
	}
	if err := json.Unmarshal([]byte(call(http.MethodPost, "/sign-in", `{"oauth":"test","servers":["notes"]}`)), &refused); err != nil {
		t.Fatal(err)
	}
	page := "https://accounts.example/signin/oauth/error?authError=" + url.QueryEscape(base64.StdEncoding.EncodeToString([]byte("invalid_scope {valid=[openid], invalid=[read]}")))
	body, err := json.Marshal(map[string]string{"state": refused.State, "error": page})
	if err != nil {
		t.Fatal(err)
	}
	call(http.MethodPost, "/callback", string(body))
	deadline := time.Now().Add(10 * time.Second)
	status := ""
	for !strings.Contains(status, "invalid_scope") {
		if time.Now().After(deadline) {
			t.Fatalf("status = %s", status)
		}
		time.Sleep(50 * time.Millisecond)
		status = call(http.MethodGet, "/status?state="+url.QueryEscape(refused.State), "")
	}
	if !strings.Contains(status, "notes") {
		t.Fatalf("status = %s", status)
	}

	accounts := call(http.MethodGet, "/accounts", "")
	for _, want := range []string{`"ready":true`, `"email":"me@example.com"`, `"servers":["notes"]`, `"not_consented":["refused"]`} {
		if !strings.Contains(accounts, want) {
			t.Fatalf("%s is missing from %s", want, accounts)
		}
	}
	checked := call(http.MethodPost, "/check?credential_id="+url.QueryEscape("mcp-test-me@example.com.json"), "")
	if !strings.Contains(checked, `"server":"notes"`) || !strings.Contains(checked, "not consented") {
		t.Fatalf("checks = %s", checked)
	}
}
