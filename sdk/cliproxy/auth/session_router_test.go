package auth

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/MoeForge/moego/json"
)

// routerToolUse is one tool call of a recorded Claude Code request: the tool name and its input.
type routerToolUse struct {
	name  string
	input map[string]any
}

func bashCall(command string) routerToolUse {
	return routerToolUse{name: "Bash", input: map[string]any{"command": command}}
}

func writeCall(filePath string) routerToolUse {
	return routerToolUse{name: "Write", input: map[string]any{"file_path": filePath, "content": "x"}}
}

func editCall(filePath string) routerToolUse {
	return routerToolUse{name: "Edit", input: map[string]any{"file_path": filePath, "old_string": "a", "new_string": "b"}}
}

// claudeCodeBody builds a Claude Messages request shaped like Claude Code's: a system prompt carrying the launch directory, then one assistant turn per tool call, each followed by its tool result.
func claudeCodeBody(t *testing.T, launchDir string, calls ...routerToolUse) []byte {
	t.Helper()
	system := []map[string]any{{"type": "text", "text": "You are Claude Code."}}
	if launchDir != "" {
		system = append(system, map[string]any{"type": "text", "text": "Here is useful information about the environment you are running in:\n<env>\nPrimary working directory: " + launchDir + "\nIs a git repository: true\n</env>"})
	}
	messages := []map[string]any{{"role": "user", "content": "do the work"}}
	for i, call := range calls {
		id := fmt.Sprintf("toolu_%02d", i)
		messages = append(messages,
			map[string]any{"role": "assistant", "content": []map[string]any{{"type": "tool_use", "id": id, "name": call.name, "input": call.input}}},
			map[string]any{"role": "user", "content": []map[string]any{{"type": "tool_result", "tool_use_id": id, "content": "ok"}}},
		)
	}
	body, err := json.Marshal(map[string]any{"model": "claude-test", "system": system, "messages": messages})
	if err != nil {
		t.Fatalf("encode body: %v", err)
	}
	return body
}

func mustRoutingTable(t *testing.T, raw string) SessionRoutingTable {
	t.Helper()
	table, err := ParseSessionRoutingTable([]byte(raw))
	if err != nil {
		t.Fatalf("ParseSessionRoutingTable: %v", err)
	}
	return table
}

const twoRepoTable = `{"version":1,"rules":[
	{"path_prefix":"/work/repo-a","auth_id":"login-a.json"},
	{"path_prefix":"/work/repo-b","account_uuid":"acct-b","model":"claude-b-model"}
]}`

func newTestRouter(t *testing.T, raw string) (*SessionRouter, *time.Time) {
	t.Helper()
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	router := NewSessionRouter(func() time.Time { return now })
	router.SetTable(mustRoutingTable(t, raw))
	return router, &now
}

func TestSessionRouterInfersTheRepositoryFromABashCd(t *testing.T) {
	router, _ := newTestRouter(t, twoRepoTable)
	cases := map[string]string{
		"plain":       "cd /work/repo-b && git status",
		"quoted":      `cd "/work/repo-b/sub dir" && ls`,
		"single":      "cd '/work/repo-b' ; make",
		"chained":     "ls && cd /work/repo-b/pkg",
		"last cd won": "cd /work/repo-a && cd /work/repo-b",
	}
	for name, command := range cases {
		t.Run(name, func(t *testing.T) {
			route, ok := router.Route("s1", claudeCodeBody(t, "", bashCall(command)))
			if !ok || route.Target.AccountUUID != "acct-b" {
				t.Fatalf("Route(%q) = %+v, %v; want the repo-b rule", command, route, ok)
			}
		})
	}
}

func TestSessionRouterIgnoresBashCommandsWithoutAnAbsoluteCd(t *testing.T) {
	router, _ := newTestRouter(t, twoRepoTable)
	for _, command := range []string{"cd repo-b", "cd ~/repo-b", "cd ../repo-b", "echo /work/repo-b", "git -C /work/repo-b status", "abcd /work/repo-b"} {
		if route, ok := router.Route("s1", claudeCodeBody(t, "", bashCall(command))); ok {
			t.Fatalf("Route(%q) = %+v; want no route", command, route)
		}
	}
}

func TestSessionRouterInfersTheRepositoryFromWriteAndEditPaths(t *testing.T) {
	router, _ := newTestRouter(t, twoRepoTable)
	for _, call := range []routerToolUse{writeCall("/work/repo-a/main.go"), editCall("/work/repo-a/x/y.go"), {name: "MultiEdit", input: map[string]any{"file_path": "/work/repo-a/z.go"}}, {name: "NotebookEdit", input: map[string]any{"notebook_path": "/work/repo-a/n.ipynb"}}} {
		route, ok := router.Route("s1", claudeCodeBody(t, "", call))
		if !ok || route.Target.AuthID != "login-a.json" {
			t.Fatalf("Route(%s) = %+v, %v; want the repo-a rule", call.name, route, ok)
		}
	}
}

func TestSessionRouterDoesNotTreatReadsAsWork(t *testing.T) {
	router, _ := newTestRouter(t, twoRepoTable)
	read := routerToolUse{name: "Read", input: map[string]any{"file_path": "/work/repo-a/main.go"}}
	if route, ok := router.Route("s1", claudeCodeBody(t, "", read)); ok {
		t.Fatalf("Route(Read) = %+v; want no route", route)
	}
}

func TestSessionRouterMatchesWholePathComponentsAndTheLongestPrefix(t *testing.T) {
	router, _ := newTestRouter(t, `{"version":1,"rules":[
		{"path_prefix":"/work/repo","auth_id":"outer.json"},
		{"path_prefix":"/work/repo/inner","auth_id":"inner.json"}
	]}`)
	cases := map[string]string{
		"/work/repo/inner/x.go": "inner.json",
		"/work/repo/inner":      "inner.json",
		"/work/repo/x.go":       "outer.json",
		"/work/repository/x.go": "",
		"/work/repo/innerx/a":   "outer.json",
	}
	for filePath, want := range cases {
		route, ok := router.Route("s1", claudeCodeBody(t, "", writeCall(filePath)))
		if got := route.Target.AuthID; (want == "") == ok || got != want {
			t.Fatalf("Route(%s) = %q, %v; want %q", filePath, got, ok, want)
		}
	}
}

func TestSessionRouterSeedsFromTheLaunchDirectory(t *testing.T) {
	router, _ := newTestRouter(t, twoRepoTable)
	route, ok := router.Route("s1", claudeCodeBody(t, "/work/repo-a"))
	if !ok || route.Target.AuthID != "login-a.json" {
		t.Fatalf("Route(launch in repo-a, no tool calls) = %+v, %v; want the repo-a rule", route, ok)
	}
}

// claudeCodeBodyLaunchInFirstMessage builds a Claude Messages request as newer Claude Code versions send it: the launch directory arrives in a system-reminder block of the first user message, not in the system prompt.
func claudeCodeBodyLaunchInFirstMessage(t *testing.T, launchDir string, firstMessageContent func(reminder string) any) []byte {
	t.Helper()
	reminder := "<system-reminder>\nAs you answer the user's questions, you can use the following context:\n# Environment\n - Primary working directory: " + launchDir + "\n - Is a git repository: true\n</system-reminder>"
	body, err := json.Marshal(map[string]any{
		"model":    "claude-test",
		"system":   []map[string]any{{"type": "text", "text": "You are Claude Code."}},
		"messages": []map[string]any{{"role": "user", "content": firstMessageContent(reminder)}},
	})
	if err != nil {
		t.Fatalf("encode body: %v", err)
	}
	return body
}

func TestSessionRouterSeedsFromALaunchDirectoryInTheFirstUserMessage(t *testing.T) {
	contents := map[string]func(string) any{
		"text blocks": func(reminder string) any {
			return []map[string]any{{"type": "text", "text": reminder}, {"type": "text", "text": "do the work"}}
		},
		"plain string": func(reminder string) any { return reminder + "\ndo the work" },
	}
	for name, content := range contents {
		t.Run(name, func(t *testing.T) {
			router, _ := newTestRouter(t, twoRepoTable)
			route, ok := router.Route("s1", claudeCodeBodyLaunchInFirstMessage(t, "/work/repo-a", content))
			if !ok || route.Target.AuthID != "login-a.json" {
				t.Fatalf("Route(launch in first message) = %+v, %v; want the repo-a rule", route, ok)
			}
		})
	}
}

func TestSessionRouterSeedsFromALaunchDirectoryInASystemRoleMessage(t *testing.T) {
	router, _ := newTestRouter(t, twoRepoTable)
	body, err := json.Marshal(map[string]any{
		"model":  "claude-test",
		"system": []map[string]any{{"type": "text", "text": "You are Claude Code."}},
		"messages": []map[string]any{
			{"role": "user", "content": "do the work"},
			{"role": "system", "content": []map[string]any{{"type": "text", "text": "<system-reminder>\n - Primary working directory: /work/repo-a\n</system-reminder>"}}},
		},
	})
	if err != nil {
		t.Fatalf("encode body: %v", err)
	}
	route, ok := router.Route("s1", body)
	if !ok || route.Target.AuthID != "login-a.json" {
		t.Fatalf("Route(launch in a system-role message) = %+v, %v; want the repo-a rule", route, ok)
	}
}

func TestSessionRouterIgnoresALaunchDirectoryLineInALaterMessage(t *testing.T) {
	router, _ := newTestRouter(t, twoRepoTable)
	body, err := json.Marshal(map[string]any{
		"model":  "claude-test",
		"system": []map[string]any{{"type": "text", "text": "You are Claude Code."}},
		"messages": []map[string]any{
			{"role": "user", "content": "read the notes"},
			{"role": "assistant", "content": []map[string]any{{"type": "tool_use", "id": "t1", "name": "Read", "input": map[string]any{"file_path": "/work/notes.txt"}}}},
			{"role": "user", "content": []map[string]any{{"type": "tool_result", "tool_use_id": "t1", "content": "Primary working directory: /work/repo-a\n"}}},
		},
	})
	if err != nil {
		t.Fatalf("encode body: %v", err)
	}
	if route, ok := router.Route("s1", body); ok {
		t.Fatalf("Route(launch line only inside a tool result) = %+v; want no route", route)
	}
}

func TestSessionRouterDwellRule(t *testing.T) {
	router, _ := newTestRouter(t, twoRepoTable)
	a, b := writeCall("/work/repo-a/f"), writeCall("/work/repo-b/f")
	cases := []struct {
		name  string
		calls []routerToolUse
		want  string
	}{
		{"one touch of b stays on a", []routerToolUse{a, b}, "a"},
		{"dwell minus one stays on a", append([]routerToolUse{a}, repeatCall(b, SessionRouteDwell-1)...), "a"},
		{"dwell touches move to b", append([]routerToolUse{a}, repeatCall(b, SessionRouteDwell)...), "b"},
		{"alternating never moves", []routerToolUse{a, b, a, b, a, b, a, b}, "a"},
		{"an a resets the streak", append(append(append([]routerToolUse{a}, repeatCall(b, SessionRouteDwell-1)...), a), repeatCall(b, SessionRouteDwell-1)...), "a"},
		{"back to a also needs the dwell", append(append([]routerToolUse{a}, repeatCall(b, SessionRouteDwell)...), a), "b"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			route, ok := router.Route("s1", claudeCodeBody(t, "", tc.calls...))
			got := ""
			switch {
			case ok && route.Target.AuthID == "login-a.json":
				got = "a"
			case ok && route.Target.AccountUUID == "acct-b":
				got = "b"
			}
			if got != tc.want {
				t.Fatalf("bound to %q (%+v, %v), want %q", got, route, ok, tc.want)
			}
		})
	}
}

func TestSessionRouterDwellMovesOffEveryRuleToNoRoute(t *testing.T) {
	router, _ := newTestRouter(t, twoRepoTable)
	calls := append([]routerToolUse{writeCall("/work/repo-a/f")}, repeatCall(writeCall("/elsewhere/f"), SessionRouteDwell)...)
	if route, ok := router.Route("s1", claudeCodeBody(t, "", calls...)); ok {
		t.Fatalf("Route after %d touches outside every rule = %+v; want no route", SessionRouteDwell, route)
	}
	calls = append([]routerToolUse{writeCall("/work/repo-a/f")}, repeatCall(writeCall("/elsewhere/f"), SessionRouteDwell-1)...)
	if route, ok := router.Route("s1", claudeCodeBody(t, "", calls...)); !ok || route.Target.AuthID != "login-a.json" {
		t.Fatalf("Route after %d touches outside every rule = %+v, %v; want repo-a still", SessionRouteDwell-1, route, ok)
	}
}

func repeatCall(call routerToolUse, n int) []routerToolUse {
	out := make([]routerToolUse, n)
	for i := range out {
		out[i] = call
	}
	return out
}

func TestSessionRouterManualBindingOverridesInference(t *testing.T) {
	router, _ := newTestRouter(t, `{"version":1,
		"rules":[{"path_prefix":"/work/repo-a","auth_id":"login-a.json"}],
		"bindings":[{"session_id":"pinned","auth_id":"login-z.json","model":"claude-z"}]}`)
	body := claudeCodeBody(t, "/work/repo-a", writeCall("/work/repo-a/f"))
	route, ok := router.Route("pinned", body)
	if !ok || route.Target.AuthID != "login-z.json" || route.Target.Model != "claude-z" || route.Source != SessionRouteSourceBinding {
		t.Fatalf("Route(pinned) = %+v, %v; want the binding", route, ok)
	}
	if route, ok = router.Route("other", body); !ok || route.Target.AuthID != "login-a.json" || route.Source != "/work/repo-a" {
		t.Fatalf("Route(other) = %+v, %v; want the repo-a rule", route, ok)
	}
	if route, ok = router.Route("pinned", claudeCodeBody(t, "")); !ok || route.Target.AuthID != "login-z.json" {
		t.Fatalf("Route(pinned, no paths) = %+v, %v; want the binding", route, ok)
	}
}

func TestSessionRouterWithoutATableRoutesNothing(t *testing.T) {
	router := NewSessionRouter(time.Now)
	if route, ok := router.Route("s1", claudeCodeBody(t, "/work/repo-a", writeCall("/work/repo-a/f"))); ok {
		t.Fatalf("Route with no table = %+v; want no route", route)
	}
	var nilRouter *SessionRouter
	if _, ok := nilRouter.Route("s1", nil); ok {
		t.Fatal("nil router routed a request")
	}
}

func TestSessionRouterCountsEachSessionOncePerOutcome(t *testing.T) {
	router, now := newTestRouter(t, twoRepoTable)
	router.Note("s1", SessionRouteUnrouted)
	router.Note("s1", SessionRouteUnrouted)
	router.Note("s2", SessionRouteUnrouted)
	router.Note("s2", SessionRouteRouted)
	router.Note("s3", SessionRouteUnserved)
	got := router.Counts()
	want := SessionRouteCounts{Routed: 1, Unrouted: 2, Unserved: 1}
	if got != want {
		t.Fatalf("Counts() = %+v, want %+v", got, want)
	}
	// A session idle past the memory window is a new session when it returns.
	*now = now.Add(sessionRouteMemory + time.Minute)
	router.Note("s1", SessionRouteUnrouted)
	if got = router.Counts(); got.Unrouted != 3 {
		t.Fatalf("Unrouted after s1 returned past the memory window = %d, want 3", got.Unrouted)
	}
	if remembered := router.rememberedSessions(); remembered != 1 {
		t.Fatalf("remembered sessions = %d, want 1 (the others expired)", remembered)
	}
}

func TestParseSessionRoutingTableRejectsMalformedTables(t *testing.T) {
	cases := map[string]string{
		"not json":                  `{"version":1,`,
		"missing version":           `{"rules":[]}`,
		"future version":            `{"version":2,"rules":[]}`,
		"unknown field":             `{"version":1,"rules":[{"path_prefix":"/a","authid":"x"}]}`,
		"relative prefix":           `{"version":1,"rules":[{"path_prefix":"a/b","auth_id":"x"}]}`,
		"unclean prefix":            `{"version":1,"rules":[{"path_prefix":"/a/../b","auth_id":"x"}]}`,
		"no target":                 `{"version":1,"rules":[{"path_prefix":"/a"}]}`,
		"two logins":                `{"version":1,"rules":[{"path_prefix":"/a","auth_id":"x","account_uuid":"y"}]}`,
		"duplicate prefix":          `{"version":1,"rules":[{"path_prefix":"/a","auth_id":"x"},{"path_prefix":"/a/","auth_id":"y"}]}`,
		"binding without session":   `{"version":1,"bindings":[{"auth_id":"x"}]}`,
		"binding without target":    `{"version":1,"bindings":[{"session_id":"s"}]}`,
		"duplicate binding session": `{"version":1,"bindings":[{"session_id":"s","auth_id":"x"},{"session_id":"s","auth_id":"y"}]}`,
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseSessionRoutingTable([]byte(raw)); err == nil {
				t.Fatalf("ParseSessionRoutingTable(%s) accepted a malformed table", raw)
			}
		})
	}
}

func TestParseSessionRoutingTableNamesTheBadEntry(t *testing.T) {
	_, err := ParseSessionRoutingTable([]byte(`{"version":1,"rules":[{"path_prefix":"/a","auth_id":"x"},{"path_prefix":"rel","auth_id":"y"}]}`))
	if err == nil || !strings.Contains(err.Error(), "rules[1]") {
		t.Fatalf("error = %v, want it to name rules[1]", err)
	}
}

func TestParseSessionRoutingTableAcceptsAModelOnlyRule(t *testing.T) {
	table := mustRoutingTable(t, `{"version":1,"rules":[{"path_prefix":"/a/","model":"claude-x"}]}`)
	if len(table.Rules) != 1 || table.Rules[0].PathPrefix != "/a" {
		t.Fatalf("rules = %+v, want one rule with the prefix cleaned to /a", table.Rules)
	}
}
