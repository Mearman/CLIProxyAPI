package auth

import (
	"context"
	"net/http"
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/usage"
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

func TestWorkloadProjectWithoutBorrowing(t *testing.T) {
	cfg, err := config.ParseConfigBytes([]byte(`access:
  client-key-projects: {reporter: team}
  prefix-client-keys:
    dedicated: [owner]
`))
	if err != nil {
		t.Fatal(err)
	}
	manager := NewManager(nil, nil, nil)
	manager.SetConfig(cfg)
	for _, tc := range []struct{ key, claim, project string }{
		{"reporter", "", "team"}, {"unknown", "", ""}, {"reporter", "explicit", "explicit"},
	} {
		ctx := usage.WithAPIKey(context.Background(), tc.key)
		opts := cliproxyexecutor.Options{}
		if tc.claim != "" {
			opts.Headers = http.Header{"X-Workload-Project": {tc.claim}}
		}
		ctx = manager.captureWorkload(ctx, cliproxyexecutor.Request{Payload: []byte(`{"cwd":"/home/dev/Developer/org/repo"}`)}, &opts)
		got := usage.WorkloadFromContext(ctx)
		if got.Project != tc.project || got.Repo != "org/repo" || manager.ClientMayUseModel(ctx, "dedicated/model") {
			t.Fatalf("wrong attribution or prefix access: %+v", got)
		}
	}
}

func TestWorkloadRejectsAmbiguousHeaders(t *testing.T) {
	headers := http.Header{"x-workload-project": {"other"}, "X-Workload-Project": {"team"}, "X-Workload-Repo": {"one", "two"}, "X-Workload-Extra": {"extra"}}
	ctx := usage.TakeWorkload(context.Background(), headers)
	if got := usage.WorkloadFromContext(ctx); len(headers) > 0 || got != (usage.Workload{}) {
		t.Fatal(got, headers)
	}
}
