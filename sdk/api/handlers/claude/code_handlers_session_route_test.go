package claude

import (
	"net/http"
	"testing"
	"time"

	"github.com/MoeForge/moego/ojson"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func sessionRouteTestRouter(t *testing.T) *coreauth.SessionRouter {
	t.Helper()
	table, err := coreauth.ParseSessionRoutingTable([]byte(`{"version":1,
		"rules":[{"path_prefix":"/work/repo-a","model":"claude-routed"},{"path_prefix":"/work/repo-b","auth_id":"login-b"}],
		"bindings":[{"session_id":"pinned","model":"claude-pinned"}]}`))
	if err != nil {
		t.Fatalf("ParseSessionRoutingTable: %v", err)
	}
	router := coreauth.NewSessionRouter(time.Now)
	router.SetTable(table)
	return router
}

func sessionRouteHeaders(sessionID string) http.Header {
	headers := http.Header{}
	headers.Set("X-Claude-Code-Session-Id", sessionID)
	return headers
}

const repoABody = `{"model":"claude-asked","messages":[{"role":"assistant","content":[{"type":"tool_use","id":"t1","name":"Write","input":{"file_path":"/work/repo-a/x"}}]}]}`

func TestSessionRouteModelReplacesTheRequestedModel(t *testing.T) {
	router := sessionRouteTestRouter(t)
	got := ojson.GetBytes(routeSessionModel(router, sessionRouteHeaders("s1"), []byte(repoABody)), "model").String()
	if got != "claude-routed" {
		t.Fatalf("model = %q, want claude-routed", got)
	}
	got = ojson.GetBytes(routeSessionModel(router, sessionRouteHeaders("pinned"), []byte(repoABody)), "model").String()
	if got != "claude-pinned" {
		t.Fatalf("model for a bound session = %q, want claude-pinned", got)
	}
}

func TestSessionRouteModelLeavesOtherRequestsUnchanged(t *testing.T) {
	router := sessionRouteTestRouter(t)
	repoB := `{"model":"claude-asked","messages":[{"role":"assistant","content":[{"type":"tool_use","id":"t1","name":"Write","input":{"file_path":"/work/repo-b/x"}}]}]}`
	cases := map[string]struct {
		router  *coreauth.SessionRouter
		headers http.Header
		body    string
	}{
		"no router":          {nil, sessionRouteHeaders("s1"), repoABody},
		"no session header":  {router, http.Header{}, repoABody},
		"rule without model": {router, sessionRouteHeaders("s1"), repoB},
		"no rule matches":    {router, sessionRouteHeaders("s1"), `{"model":"claude-asked","messages":[]}`},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			out := routeSessionModel(tc.router, tc.headers, []byte(tc.body))
			if string(out) != tc.body {
				t.Fatalf("body changed to %s", out)
			}
		})
	}
}
