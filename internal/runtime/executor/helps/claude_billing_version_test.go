package helps

import (
	"net/http"
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
)

func TestClaudeBillingVersionTreatsBaselineAsFloor(t *testing.T) {
	cfg := &config.Config{}
	cfg.ClaudeHeaderDefaults.UserAgent = "claude-cli/2.1.100 (external, cli)"
	for _, test := range []struct {
		name string
		ua   string
		want string
	}{
		{name: "newer patch", ua: "claude-cli/2.1.337 (external, cli)", want: "2.1.337"},
		{name: "newer minor", ua: "claude-cli/2.3.1 (external, cli)", want: "2.3.1"},
		{name: "equal", ua: "claude-cli/2.1.100 (external, cli)", want: "2.1.100"},
		{name: "older", ua: "claude-cli/2.1.99 (external, cli)", want: "2.1.100"},
		{name: "not claude", ua: "curl/8.0", want: "2.1.100"},
		{name: "absent", ua: "", want: "2.1.100"},
	} {
		t.Run(test.name, func(t *testing.T) {
			headers := http.Header{}
			if test.ua != "" {
				headers.Set("User-Agent", test.ua)
			}
			if got := ClaudeBillingVersion(cfg, headers); got != test.want {
				t.Fatalf("ClaudeBillingVersion() = %q, want %q", got, test.want)
			}
		})
	}
}
