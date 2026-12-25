package claudeconnectors

import (
	"context"
	"strings"
	"testing"

	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/mcpgateway"
)

func TestOtherToolsKeepTheirResourceResults(t *testing.T) {
	raw := json.RawMessage(`{"content":[{"type":"resource","resource":{"uri":"file:///a","mimeType":"application/pdf","blob":"QUJD"}}]}`)
	ctx := TrackWireTools(context.Background())
	ObserveWireTools(ctx, ojson.NewDoc([]byte(`{"tools":[{"name":"connector"}]}`)), true, nil)
	entry := mcpgateway.BoundTool{Tool: mcpgateway.Tool{Name: "connector"}, Call: func(context.Context, map[string]json.RawMessage) (json.RawMessage, error) { return raw, nil }}
	got := ojson.ParseBytes((&LocalTools{}).result(ctx, "id", entry, ojson.Parse(`{}`)))
	if block := got.Get("content.0"); block.Get("type").String() != "text" || !strings.Contains(block.Get("text").String(), "file:///a") {
		t.Fatalf("content = %s", got.Get("content").Raw)
	}
}

func TestDeferredNoteIsUnchangedWithoutRemoteTools(t *testing.T) {
	doc := ojson.NewDoc([]byte(`{}`))
	announceDeferredTools(doc, "search", nil, nil)
	if !strings.Contains(doc.Get("system").Raw, "connected claude.ai accounts") {
		t.Fatalf("system = %s", doc.Get("system").Raw)
	}
}
