package auth

import (
	"context"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/usage"
	"net/http"
	"testing"
)

func TestWorkloadInference(t *testing.T) {
	for _, tc := range []struct{ body, repo string }{
		{`{"cwd":"/home/me/Developer/org/repo/src"}`, "org/repo"},
		{`{"system":"Primary working directory: /Users/me/Developer/org/repo"}`, "org/repo"},
		{`{"system":"Primary working directory: /Users/me/Developer/org/repo","messages":[{"role":"assistant","content":[{"type":"tool_use","name":"Write","input":{"file_path":"/Users/me/Developer/org/next/a"}},{"type":"tool_use","name":"Edit","input":{"file_path":"/Users/me/Developer/org/next/b"}},{"type":"tool_use","name":"Bash","input":{"command":"cd /Users/me/Developer/org/next"}}]}]}`, "org/next"},
	} {
		w := usage.WorkloadFromContext(withWorkload(context.Background(), []byte(tc.body)))
		if w.Repo != tc.repo {
			t.Fatalf("%+v", w)
		}
	}
	h := http.Header{"X-Workload-Repo": {"org/explicit"}, "X-Workload-Project": {"alpha"}}
	ctx := usage.TakeWorkload(context.Background(), h)
	w := usage.WorkloadFromContext(withWorkload(ctx, []byte(`{"cwd":"/home/a/b"}`)))
	if len(h) != 0 || w.Project != "alpha" || w.Repo != "org/explicit" {
		t.Fatal(w, h)
	}
}
