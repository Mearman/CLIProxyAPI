package claudeconnectors

import (
	"strings"
	"testing"

	"github.com/MoeForge/moego/ojson"
)

// Claude Code keeps its own ToolSearch, which lists only the tools the client knows, so a model told nothing about the
// deferred connector tools never reaches them (it fell back to WebFetch and a browser). The note names the tool that does.
func TestDeferredConnectorToolsAreAnnouncedToTheModel(t *testing.T) {
	gateway, _ := newDeferredGateway(t, 400)
	ctx := t.Context()
	cases := []struct {
		name    string
		payload string
		blocks  []string
	}{
		{"no system prompt", `{"messages":[{"role":"user","content":"hi"}]}`, nil},
		{"system prompt as text", `{"system":"be brief","messages":[{"role":"user","content":"hi"}]}`, []string{"be brief"}},
		{"system prompt as blocks", `{"system":[{"type":"text","text":"be brief","cache_control":{"type":"ephemeral"}}],"messages":[{"role":"user","content":"hi"}]}`, []string{"be brief"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			prepared, local := gateway.PrepareLocal(ctx, "allowed", []byte(tc.payload))
			if local == nil {
				t.Fatal("a granted key lost its connectors")
			}
			system := ojson.GetBytes(prepared, "system")
			if !system.IsArray() {
				t.Fatalf("system is not a list of blocks: %s", system.Raw)
			}
			blocks := system.Array()
			if len(blocks) != len(tc.blocks)+1 {
				t.Fatalf("want the original blocks plus one note, got %d blocks: %s", len(blocks), system.Raw)
			}
			for i, want := range tc.blocks {
				if blocks[i].Get("text").String() != want {
					t.Fatalf("block %d was changed: %s", i, blocks[i].Raw)
				}
			}
			note := blocks[len(blocks)-1]
			if note.Get("cache_control").Exists() {
				t.Fatalf("the note must sit after the cached prefix, not inside it: %s", note.Raw)
			}
			text := note.Get("text").String()
			if !strings.Contains(text, ToolSearchName) || !strings.Contains(text, "ToolSearch") {
				t.Fatalf("the note must name the search tool to use and the one not to: %q", text)
			}
			// Each request is prepared once, but a continuation is built from a prepared request.
			again, _ := gateway.PrepareLocal(ctx, "allowed", prepared)
			if got := len(ojson.GetBytes(again, "system").Array()); got != len(blocks) {
				t.Fatalf("preparing a prepared request added another note: %d blocks", got)
			}
		})
	}
}

func TestNoteNamesTheSearchToolTheClientAlreadyHas(t *testing.T) {
	gateway, _ := newDeferredGateway(t, 400)
	payload := `{"messages":[{"role":"user","content":"hi"}],"tools":[{"type":"tool_search_tool_regex_20251119","name":"tool_search_tool_regex"}]}`
	prepared, local := gateway.PrepareLocal(t.Context(), "allowed", []byte(payload))
	if local == nil {
		t.Fatal("a granted key lost its connectors")
	}
	text := ojson.GetBytes(prepared, "system.0.text").String()
	if !strings.Contains(text, "tool_search_tool_regex") || strings.Contains(text, ToolSearchName) {
		t.Fatalf("the note must name the client's own search tool: %q", text)
	}
}

func TestSmallCatalogueIsLoadedWithoutANote(t *testing.T) {
	gateway, _ := newDeferredGateway(t, 3)
	prepared, local := gateway.PrepareLocal(t.Context(), "allowed", []byte(`{"system":"be brief","messages":[{"role":"user","content":"hi"}]}`))
	if local == nil {
		t.Fatal("a granted key lost its connectors")
	}
	if got := ojson.GetBytes(prepared, "system"); got.Raw != `"be brief"` {
		t.Fatalf("tools that are loaded in full need no note, but system became %s", got.Raw)
	}
}
