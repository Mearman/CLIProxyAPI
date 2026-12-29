package executor

import (
	"net/http"
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func TestNeutralWorkloadHeadersStayLocal(t *testing.T) {
	incoming := http.Header{}
	incoming.Set("X-Workload-Project", "project")
	incoming.Set("X-Workload-Repo", "org/repo")
	for _, provider := range []string{"claude", "codex"} {
		req, err := http.NewRequest(http.MethodPost, "https://example.org/v1/messages", nil)
		if err != nil {
			t.Fatal(err)
		}
		a := &cliproxyauth.Auth{Provider: provider, Attributes: map[string]string{cliproxyauth.AttributeAPIKey: "fixture"}}
		if provider == "claude" {
			if err := applyClaudeHeaders(req, a, "fixture", false, nil, []byte(`{"model":"claude-haiku-4-5"}`), &config.Config{}, incoming.Clone(), true); err != nil {
				t.Fatal(err)
			}
		} else {
			applyCodexHeaders(req, a, "fixture", false, &config.Config{}, incoming.Clone())
		}
		for key := range incoming {
			if req.Header.Get(key) != "" {
				t.Errorf("%s forwarded %s", provider, key)
			}
		}
	}
}
