package remotemcp

import (
	"context"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/MoeForge/moego/base64"
	"github.com/MoeForge/moego/json"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/mcpgateway"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

// fakeGoogle serves a token endpoint, one MCP server and the Gmail REST calls the attachment tools make.
type fakeGoogle struct {
	*httptest.Server
	mu     sync.Mutex
	writes []string
	drafts [][]byte
	forms  []url.Values
	// stall, when set, holds every MCP request until it is closed.
	stall chan struct{}
	// requests counts MCP requests, broken fails them and onRefresh runs inside a token refresh.
	requests  atomic.Int32
	broken    atomic.Bool
	onRefresh atomic.Pointer[func()]
	// reads counts attachment downloads.
	reads int
	// workSearchMayWrite leaves the work account's search tool unannotated.
	workSearchMayWrite atomic.Bool
}

func newFakeGoogle(t *testing.T) *fakeGoogle {
	t.Helper()
	f := &fakeGoogle{}
	pdf := base64.RawURLEncoding.EncodeToString([]byte("%PDF-1.7\x00\xff"))
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/auth" {
			if strings.Contains(r.URL.Query().Get("scope"), "busy") {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			target := "/v3/signin/identifier"
			if strings.Contains(r.URL.Query().Get("scope"), "refused") {
				target = "/callback?error=invalid_scope"
			}
			if strings.Contains(r.URL.Query().Get("scope"), "made.up") {
				target = "/signin/oauth/error?authError=x"
			}
			http.Redirect(w, r, target, http.StatusFound)
			return
		}
		if r.URL.Path == "/token" {
			_ = r.ParseForm()
			if hook := f.onRefresh.Load(); hook != nil && r.PostForm.Get("grant_type") == "refresh_token" {
				(*hook)()
			}
			if r.PostForm.Get("refresh_token") == "expired" {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = io.WriteString(w, `{"error":"invalid_grant"}`)
				return
			}
			f.mu.Lock()
			f.forms = append(f.forms, r.PostForm)
			f.mu.Unlock()
			id := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"123","email":"me@example.com"}`))
			// Only the sign-in issues a refresh token, except to the account named rotate, whose token is replaced on use.
			issued := ""
			if r.PostForm.Get("grant_type") == "authorization_code" {
				issued = "refresh"
			} else if r.PostForm.Get("refresh_token") == "rotate" {
				issued = "rotated"
			}
			_, _ = io.WriteString(w, `{"access_token":"access-`+r.PostForm.Get("refresh_token")+`","refresh_token":"`+issued+`","expires_in":3600,"scope":"openid email `+strings.Join(scopes("gmail.readonly", "gmail.compose", "gmail.modify", "gmail.settings.basic"), " ")+`","id_token":"x.`+id+`.y"}`)
			return
		}
		if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer access-") {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch {
		case r.URL.Path == "/mcp":
			f.requests.Add(1)
			if f.broken.Load() {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			if f.stall != nil {
				<-f.stall
			}
			mcpgateway.Serve(w, r, "fake", func(context.Context) []mcpgateway.Tool {
				search := mcpgateway.Tool{Name: "search_threads", InputSchema: json.RawMessage(`{"type":"object"}`)}
				if !f.workSearchMayWrite.Load() || r.Header.Get("Authorization") != "Bearer access-work" {
					search.Annotations = json.RawMessage(`{"readOnlyHint":true}`)
				}
				return []mcpgateway.Tool{
					search,
					{Name: "send_message", InputSchema: json.RawMessage(`{"type":"object","required":["to"]}`)},
				}
			}, func(_ context.Context, name string, _ map[string]json.RawMessage) (json.RawMessage, error) {
				return textResult("called " + name + " with " + r.Header.Get("Authorization"))
			})
		case r.Method != http.MethodGet:
			data, _ := io.ReadAll(r.Body)
			f.mu.Lock()
			f.writes = append(f.writes, r.URL.Path)
			f.drafts = append(f.drafts, data)
			f.mu.Unlock()
			_, _ = io.WriteString(w, `{"id":"draft-1"}`)
		case strings.Contains(r.URL.Path, "/attachments/"):
			f.mu.Lock()
			f.reads++
			f.mu.Unlock()
			if strings.Contains(r.URL.Path, "/messages/big/") {
				_, _ = io.WriteString(w, `{"data":"`+base64.RawURLEncoding.EncodeToString(make([]byte, 13<<20))+`"}`)
				return
			}
			_, _ = io.WriteString(w, `{"data":"`+pdf+`"}`)
		default:
			_, _ = io.WriteString(w, `{"payload":{"partId":"","parts":[{"partId":"1","filename":"a.pdf","mimeType":"application/pdf","body":{"attachmentId":"volatile","size":10}}]}}`)
		}
	}))
	t.Cleanup(f.Close)
	return f
}

func testGateway(t *testing.T, f *fakeGoogle, grants map[string][]string) (*Gateway, *config.SDKConfig) {
	t.Helper()
	off := false
	cfg := &config.SDKConfig{
		RemoteMCP: &config.RemoteMCPConfig{
			Servers: map[string]config.RemoteMCPServer{gmailServer: {URL: f.URL + "/mcp"}},
			OAuth:   map[string]config.RemoteMCPOAuth{googleOAuth: {TokenURL: f.URL + "/token"}},
		},
		OAuthCapabilityAccounts: map[string]config.OAuthCapabilityAccount{},
	}
	for name := range builtinServers() {
		if name != gmailServer {
			cfg.RemoteMCP.Servers[name] = config.RemoteMCPServer{Enabled: &off}
		}
	}
	manager := coreauth.NewManager(nil, nil, nil)
	for alias := range grants {
		id := "mcp-google-" + alias + ".json"
		if _, err := manager.Register(context.Background(), &coreauth.Auth{ID: id, Provider: Provider, Metadata: map[string]any{
			"oauth": "google", "email": alias + "@example.com", "sub": alias, "refresh_token": alias,
			"scopes": scopes("gmail.readonly", "gmail.compose", "gmail.modify", "gmail.settings.basic"),
		}}); err != nil {
			t.Fatal(err)
		}
		cfg.OAuthCapabilityAccounts[alias] = config.OAuthCapabilityAccount{Provider: Provider, CredentialID: id, Subject: alias + "@example.com", Organization: alias}
	}
	cfg.OAuthCapabilityGrants = &[]config.OAuthCapabilityGrant{{ClientKey: "key", Accounts: grants}}
	g := New(manager, func() *config.SDKConfig { return cfg })
	g.gmailAPI = f.URL
	return g, cfg
}

// bind returns the granted tools once the servers have been listed.
func bind(g *Gateway, key string) []mcpgateway.BoundTool {
	g.BindTools(context.Background(), key)
	g.listing.Wait()
	tools, _ := g.BindTools(context.Background(), key)
	return tools
}

func names(tools []mcpgateway.BoundTool) []string {
	var out []string
	for _, tool := range tools {
		out = append(out, tool.Name)
	}
	return out
}

func find(t *testing.T, tools []mcpgateway.BoundTool, name string) mcpgateway.BoundTool {
	t.Helper()
	i := slices.IndexFunc(tools, func(tool mcpgateway.BoundTool) bool { return tool.Name == name })
	if i < 0 {
		t.Fatalf("no tool %s in %v", name, names(tools))
	}
	return tools[i]
}

func TestEachToolIsListedOnceWithTheAccountsTheKeyIsGranted(t *testing.T) {
	f := newFakeGoogle(t)
	g, cfg := testGateway(t, f, map[string][]string{"personal": {"mcp.gmail"}, "work": {"mcp.gmail/search_threads"}})
	*cfg.OAuthCapabilityGrants = append(*cfg.OAuthCapabilityGrants, config.OAuthCapabilityGrant{ClientKey: "narrow", Accounts: map[string][]string{"work": {"mcp.gmail"}}})
	if tools := bind(g, "other"); len(tools) != 0 {
		t.Fatalf("an ungranted key sees %v", names(tools))
	}
	search, send := "mcp__cliproxy__gmail_search_threads", "mcp__cliproxy__gmail_send_message"
	for key, want := range map[string]map[string]string{
		"key": {
			search: `"account":{"description":"The signed-in account to act on.","enum":["personal","work"],"type":"string"}}|"required":["account"]`,
			send:   `"enum":["personal"]|"required":["to"]`,
		},
		"narrow": {search: `"enum":["work"]`, send: `"enum":["work"]|"required":["to"]`},
	} {
		tools := bind(g, key)
		if !slices.Equal(names(tools), []string{search, send, listAccountsTool}) {
			t.Fatalf("%s: tools = %v", key, names(tools))
		}
		for name, parts := range want {
			var schema any
			if err := json.Unmarshal(find(t, tools, name).InputSchema, &schema); err != nil {
				t.Fatal(err)
			}
			// Marshalling sorts the keys.
			sorted, err := json.Marshal(schema)
			if err != nil {
				t.Fatal(err)
			}
			for _, part := range strings.Split(parts, "|") {
				if !strings.Contains(string(sorted), part) {
					t.Fatalf("%s %s: %s is missing from %s", key, name, part, sorted)
				}
			}
		}
	}
}

func TestCallsNameAGrantedAccountAndStopWhenRevoked(t *testing.T) {
	f := newFakeGoogle(t)
	g, cfg := testGateway(t, f, map[string][]string{"personal": {"mcp.gmail"}, "work": {"mcp.gmail/search_threads"}})
	tools := bind(g, "key")
	search := find(t, tools, "mcp__cliproxy__gmail_search_threads")
	send := find(t, tools, "mcp__cliproxy__gmail_send_message")
	as := func(alias string) map[string]json.RawMessage {
		return map[string]json.RawMessage{"account": json.RawMessage(`"` + alias + `"`)}
	}
	result, err := search.Call(context.Background(), as("work"))
	if err != nil || !strings.Contains(string(result), "called search_threads with Bearer access-work") {
		t.Fatalf("result = %s, error = %v", result, err)
	}
	for name, attempt := range map[string]func() (json.RawMessage, error){
		"no account among several": func() (json.RawMessage, error) { return search.Call(context.Background(), nil) },
		"an ungranted account":     func() (json.RawMessage, error) { return send.Call(context.Background(), as("work")) },
		"an unknown account":       func() (json.RawMessage, error) { return search.Call(context.Background(), as("other")) },
	} {
		if _, err = attempt(); err == nil {
			t.Fatalf("%s was accepted", name)
		}
	}
	if result, err = send.Call(context.Background(), nil); err != nil || !strings.Contains(string(result), "access-personal") {
		t.Fatalf("the only account was not used: %s %v", result, err)
	}
	cfg.OAuthCapabilityGrants = &[]config.OAuthCapabilityGrant{}
	if _, err = search.Call(context.Background(), as("work")); err == nil || search.Authorized() {
		t.Fatal("a revoked grant still calls")
	}
}

func TestListAccountsShowsOnlyGrantedAccountsAndTheirLoginState(t *testing.T) {
	f := newFakeGoogle(t)
	g, cfg := testGateway(t, f, map[string][]string{"personal": {"mcp.gmail"}, "expired": {attachmentReadCapability}, "hidden": {"mcp.gmail"}})
	(*cfg.OAuthCapabilityGrants)[0].ClientKey = "admin"
	*cfg.OAuthCapabilityGrants = append(*cfg.OAuthCapabilityGrants, config.OAuthCapabilityGrant{ClientKey: "key", Accounts: map[string][]string{"personal": {"mcp.gmail"}, "expired": {attachmentReadCapability}}})
	tools := bind(g, "key")
	result, err := find(t, tools, listAccountsTool).Call(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var reply struct {
		Content []struct{ Text string } `json:"content"`
	}
	if err = json.Unmarshal(result, &reply); err != nil {
		t.Fatal(err)
	}
	want := `[{"alias":"expired","email":"expired@example.com","servers":["gmail"],"login":"needs signing in again"},` +
		`{"alias":"personal","email":"personal@example.com","servers":["gmail"],"login":"working"}]`
	if reply.Content[0].Text != want {
		t.Fatalf("accounts = %s", reply.Content[0].Text)
	}
}

func TestAttachmentsReadAndDraftWithoutSending(t *testing.T) {
	f := newFakeGoogle(t)
	g, _ := testGateway(t, f, map[string][]string{"work": {attachmentReadCapability, attachmentDraftCapability}})
	tools := bind(g, "key")
	if len(tools) != 4 {
		t.Fatalf("attachment grants expose %v", names(tools))
	}
	get := find(t, tools, "mcp__cliproxy__gmail_get_attachment")
	result, err := get.Call(context.Background(), map[string]json.RawMessage{"message_id": json.RawMessage(`"m"`), "part_id": json.RawMessage(`"1"`)})
	if err != nil || !strings.Contains(string(result), `"mimeType":"application/pdf"`) {
		t.Fatalf("result = %s, error = %v", result, err)
	}
	create := find(t, tools, toolName(gmailServer, "create_draft_with_attachments"))
	args := map[string]json.RawMessage{
		"to": json.RawMessage(`["you@example.com"]`), "subject": json.RawMessage(`"Héllo"`), "body": json.RawMessage(`"hi"`),
		"attachments": json.RawMessage(`[{"message_id":"m","part_id":"1"},{"filename":"n.txt","mime_type":"text/plain","content_base64":"bm90ZQ=="}]`),
	}
	if _, err = create.Call(context.Background(), args); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(f.writes, []string{"/upload/gmail/v1/users/me/drafts"}) {
		t.Fatalf("Gmail writes = %v", f.writes)
	}
	message, err := mail.ReadMessage(strings.NewReader(string(f.drafts[0])))
	if err != nil {
		t.Fatal(err)
	}
	_, params, err := mime.ParseMediaType(message.Header.Get("Content-Type"))
	if err != nil {
		t.Fatal(err)
	}
	var files []string
	reader := multipart.NewReader(message.Body, params["boundary"])
	for {
		p, errPart := reader.NextPart()
		if errPart != nil {
			break
		}
		if p.FileName() != "" {
			files = append(files, p.FileName())
		}
	}
	if !slices.Equal(files, []string{"a.pdf", "n.txt"}) {
		t.Fatalf("attached = %v", files)
	}
	for _, bad := range []string{`["a@b.com\r\nBcc: c@d.com"]`} {
		args["to"] = json.RawMessage(bad)
		if _, err = create.Call(context.Background(), args); err == nil {
			t.Fatal("a header injection was accepted")
		}
	}
}

func TestAttachmentHTTPRouteNeedsGrant(t *testing.T) {
	f := newFakeGoogle(t)
	g, _ := testGateway(t, f, map[string][]string{"work": {attachmentReadCapability}})
	for key, want := range map[string]int{"key": http.StatusOK, "other": http.StatusForbidden} {
		w := httptest.NewRecorder()
		g.ServeAttachment(w, httptest.NewRequest(http.MethodGet, AttachmentPath+"?message_id=m&part_id=1", nil), key)
		if w.Code != want {
			t.Fatalf("%s: status %d, want %d: %s", key, w.Code, want, w.Body)
		}
	}
	w := httptest.NewRecorder()
	g.ServeDraft(w, httptest.NewRequest(http.MethodPost, DraftPath, nil), "key")
	if w.Code != http.StatusForbidden {
		t.Fatalf("drafting without the grant: status %d", w.Code)
	}
}

func TestLoginUsesPKCEAndUnionOfScopes(t *testing.T) {
	f := newFakeGoogle(t)
	t.Setenv("GOOGLE_OAUTH_CLIENT_ID", "client")
	t.Setenv("GOOGLE_OAUTH_CLIENT_SECRET", "secret")
	cfg := &config.Config{}
	cfg.RemoteMCP = &config.RemoteMCPConfig{
		OAuth:   map[string]config.RemoteMCPOAuth{googleOAuth: {TokenURL: f.URL + "/token", AuthorizationURL: f.URL + "/auth"}},
		Servers: map[string]config.RemoteMCPServer{"bogus": {URL: f.URL + "/mcp", OAuth: googleOAuth, Scopes: []string{"made.up"}}},
	}
	var warned []string
	var asked url.Values
	record, err := Login(context.Background(), cfg, http.DefaultClient, LoginOptions{
		OAuth: googleOAuth, Servers: []string{"gmail", "drive", "bogus"},
		Warn: func(message string) { warned = append(warned, message) },
		Open: func(authURL string) {
			u, _ := url.Parse(authURL)
			asked = u.Query()
			go func() {
				// A reply with a wrong state is ignored.
				for _, state := range []string{"forged", asked.Get("state")} {
					resp, errGet := http.Get(asked.Get("redirect_uri") + "?code=c&state=" + url.QueryEscape(state))
					if errGet == nil {
						_ = resp.Body.Close()
					}
				}
			}()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	scope := strings.Fields(asked.Get("scope"))
	if len(warned) != 1 || !strings.Contains(warned[0], "bogus") || slices.Contains(scope, "made.up") || asked.Has("include_granted_scopes") {
		t.Fatalf("warnings = %v, request = %v", warned, asked)
	}
	if asked.Get("code_challenge_method") != "S256" || !slices.Contains(scope, scopePrefix+"drive.file") || !slices.Contains(scope, scopePrefix+"gmail.compose") || slices.Contains(scope, scopePrefix+"calendar.events") {
		t.Fatalf("authorization request = %v", asked)
	}
	if f.forms[0].Get("code_verifier") == "" || record.Metadata["email"] != "me@example.com" || record.Metadata["sub"] != "123" || record.Metadata["refresh_token"] != "refresh" {
		t.Fatalf("record = %v", record.ID)
	}
	left, all := LeftOut(cfg, record)
	if !slices.Contains(left, "drive") || !slices.Contains(left, "docs") || slices.Contains(left, "gmail") || !slices.Contains(all, "gmail") {
		t.Fatalf("left out = %v of %v", left, all)
	}
}

func TestOnlyConsentedScopesAreOffered(t *testing.T) {
	f := newFakeGoogle(t)
	g, cfg := testGateway(t, f, map[string][]string{"work": {"mcp.gmail", attachmentReadCapability, attachmentDraftCapability}})
	auth, _ := g.manager.GetByID(cfg.OAuthCapabilityAccounts["work"].CredentialID)
	auth.Metadata["scopes"] = scopes("gmail.readonly")
	if _, err := g.manager.Update(context.Background(), auth); err != nil {
		t.Fatal(err)
	}
	tools := bind(g, "key")
	want := []string{"mcp__cliproxy__gmail_get_attachment", "mcp__cliproxy__gmail_list_attachments", listAccountsTool}
	if !slices.Equal(names(tools), want) {
		t.Fatalf("tools = %v", names(tools))
	}
	result, err := find(t, tools, listAccountsTool).Call(context.Background(), nil)
	if err != nil || !strings.Contains(string(result), "missing") || !strings.Contains(string(result), "gmail.compose") {
		t.Fatalf("accounts = %s, error = %v", result, err)
	}
}

func TestToolNamesStayUniqueAndBounded(t *testing.T) {
	long := strings.Repeat("x", 80)
	names := []string{toolName("a", "b_c"), toolName("a_b", "c"), toolName("a", "t.u"), toolName("a", "t_u"), toolName("a", long), toolName("a", long+"y")}
	for i, name := range names {
		if len(name) > maxToolName || slices.Index(names, name) != i {
			t.Fatalf("names = %v", names)
		}
	}
}
