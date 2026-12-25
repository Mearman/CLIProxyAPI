package claudeconnectors

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/mcpgateway"
)

func ledgerRecords(t *testing.T, path string) []callRecord {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var records []callRecord
	for line := range strings.Lines(string(data)) {
		var record callRecord
		if err := json.Unmarshal([]byte(line), &record); err != nil {
			t.Fatalf("invalid ledger line %q: %v", line, err)
		}
		records = append(records, record)
	}
	return records
}

func TestResolveRecordsEachCallWithoutArgumentsOrResults(t *testing.T) {
	path := filepath.Join(t.TempDir(), "calls", "calls.jsonl")
	ledger, err := OpenCallLedger(path)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Size() != 0 || info.Mode().Perm() != 0o600 {
		t.Fatalf("ledger not created empty and private: %v", err)
	}
	bound := func(name, reply string, failure error) mcpgateway.BoundTool {
		tool := mcpgateway.BoundTool{Call: func(context.Context, map[string]json.RawMessage) (json.RawMessage, error) {
			return json.RawMessage(reply), failure
		}}
		tool.Name = name
		return tool
	}
	local := &LocalTools{ledger: ledger, targets: map[string]mcpgateway.BoundTool{
		"good":    bound("good", `{"content":[{"type":"text","text":"result-secret"}]}`, nil),
		"broken":  bound("broken", "", errors.New("error-secret")),
		"refused": bound("refused", `{"isError":true,"content":[{"type":"text","text":"result-secret"}]}`, nil),
	}}
	local.SetCaller(Caller{Session: "session-1", Agent: "main"})
	ctx := TrackWireTools(context.Background())
	ObserveWireTools(ctx, ojson.NewDocString(`{"tools":[{"name":"good"},{"name":"broken"},{"name":"refused"}]}`), true, nil)
	response := []byte(`{"stop_reason":"tool_use","content":[{"type":"tool_use","id":"1","name":"good","input":{"q":"argument-secret"}},{"type":"tool_use","id":"2","name":"broken","input":{}},{"type":"tool_use","id":"3","name":"refused","input":{}}]}`)
	if _, err := local.Resolve(ctx, []byte(`{"messages":[]}`), response, true); err != nil {
		t.Fatal(err)
	}
	records := ledgerRecords(t, path)
	want := []callRecord{{Tool: "good", OK: true}, {Tool: "broken"}, {Tool: "refused"}}
	if len(records) != len(want) {
		t.Fatalf("got %d records, want %d", len(records), len(want))
	}
	for i, record := range records {
		if record.Tool != want[i].Tool || record.OK != want[i].OK || record.Session != "session-1" || record.Agent != "main" || record.Time == "" {
			t.Errorf("record %d = %+v", i, record)
		}
	}
	data, _ := os.ReadFile(path)
	if strings.Contains(string(data), "secret") {
		t.Fatal("the ledger holds arguments, results or errors")
	}
}

func TestCallLedgerAppendsWholeLinesAndSkipsUnknownSessions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "calls.jsonl")
	ledger, err := OpenCallLedger(path)
	if err != nil {
		t.Fatal(err)
	}
	ledger.record(Caller{}, "anonymous", true)
	var group sync.WaitGroup
	for range 50 {
		group.Go(func() { ledger.record(Caller{Session: "s", Agent: "main"}, "tool", true) })
	}
	group.Wait()
	reopened, err := OpenCallLedger(path)
	if err != nil {
		t.Fatal(err)
	}
	reopened.record(Caller{Session: "s", Agent: "a"}, "after-restart", false)
	if records := ledgerRecords(t, path); len(records) != 51 || records[50].Tool != "after-restart" {
		t.Fatalf("got %d records", len(records))
	}
}
