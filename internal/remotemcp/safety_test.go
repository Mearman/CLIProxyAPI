package remotemcp

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
)

func TestDraftStopsFetchingOnceItIsTooLarge(t *testing.T) {
	f := newFakeGoogle(t)
	g, _ := testGateway(t, f, map[string][]string{"work": {attachmentReadCapability, attachmentDraftCapability}})
	tools, _ := g.BindTools(context.Background(), "key")
	references := strings.Repeat(`{"message_id":"big","part_id":"1"},`, 10)
	_, err := find(t, tools, toolName(gmailServer, "create_draft_with_attachments")).Call(context.Background(), map[string]json.RawMessage{
		"subject": json.RawMessage(`"s"`), "body": json.RawMessage(`"b"`), "attachments": json.RawMessage("[" + strings.TrimSuffix(references, ",") + "]"),
	})
	if err == nil || f.reads > 3 || len(f.writes) != 0 {
		t.Fatalf("error = %v after %d downloads", err, f.reads)
	}
}

func TestAServerThatNeverAnswersDoesNotHoldUpBinding(t *testing.T) {
	f := newFakeGoogle(t)
	f.stall = make(chan struct{})
	t.Cleanup(func() { close(f.stall) })
	g, _ := testGateway(t, f, map[string][]string{"work": {"mcp.gmail"}})
	g.firstListWait = time.Second
	done := make(chan []string, 1)
	go func() {
		tools, _ := g.BindTools(context.Background(), "key")
		done <- names(tools)
	}()
	select {
	case got := <-done:
		if !slices.Contains(got, listAccountsTool) {
			t.Fatalf("tools = %v", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("binding waits for the server")
	}
	// Once the first wait is over, a request does not wait for the hung server at all.
	before := time.Now()
	g.BindTools(context.Background(), "key")
	if waited := time.Since(before); waited >= g.firstListWait/2 {
		t.Fatalf("a later request waited %s", waited)
	}
}

func TestGoogleTokensAreOnlySentToGoogle(t *testing.T) {
	cfg := &config.RemoteMCPConfig{Servers: map[string]config.RemoteMCPServer{
		"third":     {URL: "https://mcp.example.com/mcp", OAuth: googleOAuth},
		"lookalike": {URL: "https://googleapis.com.example.com/mcp", OAuth: googleOAuth},
		"clear":     {URL: "http://gmailmcp.googleapis.com/mcp/v1", OAuth: googleOAuth},
		"other":     {URL: "https://other.googleapis.com/mcp", OAuth: googleOAuth},
		"local":     {URL: "http://127.0.0.1:1/mcp", OAuth: googleOAuth},
	}}
	var got []string
	for _, s := range servers(cfg) {
		got = append(got, s.name)
	}
	for _, name := range []string{"third", "lookalike", "clear"} {
		if slices.Contains(got, name) {
			t.Fatalf("%s would receive a Google token: %v", name, got)
		}
	}
	if !slices.Contains(got, "other") || !slices.Contains(got, "local") || !slices.Contains(got, gmailServer) {
		t.Fatalf("servers = %v", got)
	}
}

func TestARotatedRefreshTokenIsKept(t *testing.T) {
	f := newFakeGoogle(t)
	g, cfg := testGateway(t, f, map[string][]string{"rotate": {"mcp.gmail"}})
	id := cfg.OAuthCapabilityAccounts["rotate"].CredentialID
	auth, _ := g.manager.GetByID(id)
	if _, err := g.token(context.Background(), auth); err != nil {
		t.Fatal(err)
	}
	auth, _ = g.manager.GetByID(id)
	if got := metadata(auth, "refresh_token"); got != "rotated" {
		t.Fatalf("stored refresh token = %q", got)
	}
}
