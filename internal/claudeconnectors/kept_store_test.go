package claudeconnectors

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/mcpgateway"
)

// A restart must not change the history of a conversation: the client does not hold the rounds the proxy ran itself, so
// losing them changes the prefix the API has cached.
func TestKeptTurnsSurviveARestart(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "turns")
	connector := mcpgateway.BoundTool{
		Tool:       mcpgateway.Tool{Name: "connector"},
		Authorized: func() bool { return true },
		Call: func(context.Context, map[string]json.RawMessage) (json.RawMessage, error) {
			return json.RawMessage(`{"content":[{"type":"text","text":"<found>"}]}`), nil
		},
	}
	start := func() *Gateway {
		gateway := &Gateway{mixed: map[[32]byte]mixedTurn{}}
		if err := gateway.KeepTurnsIn(dir); err != nil {
			t.Fatal(err)
		}
		return gateway
	}
	restore := func(gateway *Gateway, available ...mcpgateway.BoundTool) []byte {
		local := &LocalTools{gateway: gateway, principal: "p", available: toolsByName(available)}
		doc := ojson.NewDoc(history(historyMessage("user", oddText), historyMessage("assistant", oddThinking, oddUse), historyMessage("user", clientResult)))
		local.restoreMixed(doc)
		return doc.Bytes()
	}

	first := start()
	local := &LocalTools{gateway: first, principal: "p", targets: map[string]mcpgateway.BoundTool{"connector": connector}}
	response := `{"stop_reason":"tool_use","content":[` + oddThinking + `,{"type":"tool_use","id":"hidden","name":"connector","input":{}},` + oddUse + `]}`
	if _, err := local.Resolve(TrackWireTools(context.Background()), history(historyMessage("user", oddText)), []byte(response), true); err != nil {
		t.Fatal(err)
	}
	before := restore(first, connector)
	wantContains(t, before, `"id":"hidden"`)
	wantSamePrefix(t, before, restore(start(), connector))

	// A grant withdrawn while the proxy was down still hides the calls made with it.
	if got := ojson.GetBytes(restore(start()), "messages.1.content.#").Int(); got != 2 {
		t.Fatalf("a turn of a tool that is gone was restored: %d blocks", got)
	}

	files, err := filepath.Glob(filepath.Join(dir, "*"))
	if err != nil || len(files) != 1 {
		t.Fatalf("kept files %v, %v", files, err)
	}
	info, err := os.Stat(files[0])
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("kept file mode %v, %v", info.Mode(), err)
	}
	old := time.Now().Add(-mixedTurnTTL - time.Minute)
	if err := os.Chtimes(files[0], old, old); err != nil {
		t.Fatal(err)
	}
	start()
	if _, err := os.Stat(files[0]); !os.IsNotExist(err) {
		t.Fatalf("an expired turn was left on disk: %v", err)
	}
}
