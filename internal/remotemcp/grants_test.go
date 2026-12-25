package remotemcp

import (
	"context"
	"slices"
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
)

func TestSignedInGrantsReachEveryAccountNoEntryNames(t *testing.T) {
	f := newFakeGoogle(t)
	g, cfg := testGateway(t, f, map[string][]string{"work": {"mcp.gmail/search_threads"}})
	named := cfg.OAuthCapabilityAccounts["work"].CredentialID
	added, _ := g.manager.GetByID(named)
	added = added.Clone()
	added.ID, added.FileName = "mcp-google-new@example.com.json", "mcp-google-new@example.com.json"
	added.Metadata["email"], added.Metadata["sub"] = "new@example.com", "456"
	if _, err := g.manager.Register(context.Background(), added); err != nil {
		t.Fatal(err)
	}
	if tools := bind(g, "all"); len(tools) != 0 {
		t.Fatalf("a key with no grant sees %v", names(tools))
	}
	cfg.RemoteMCP.SignedInGrants = []config.RemoteMCPSignedInGrant{{ClientKey: "all", Capabilities: []string{"mcp.gmail"}}}
	aliases := func() []string {
		var out []string
		for _, a := range g.accounts(cfg, "all") {
			out = append(out, a.alias)
		}
		return out
	}
	// The account an entry names stays with the clients that entry is granted to.
	if got := aliases(); !slices.Equal(got, []string{"new@example.com"}) {
		t.Fatalf("aliases = %v", got)
	}
	bind(g, "all")
	send := find(t, bind(g, "all"), "mcp__cliproxy__gmail_send_message")
	added.Disabled = true
	if _, err := g.manager.Update(context.Background(), added); err != nil {
		t.Fatal(err)
	}
	if got := aliases(); len(got) != 0 || send.Authorized() {
		t.Fatalf("a disabled account is still granted: %v", got)
	}
}
