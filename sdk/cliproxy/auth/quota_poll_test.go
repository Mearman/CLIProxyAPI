package auth

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/quota"
)

type quotaProbeExecutor struct {
	ProviderExecutor
	calls int
	code  int
	body  string
}

func (*quotaProbeExecutor) Identifier() string { return "codex" }

func (e *quotaProbeExecutor) HttpRequest(_ context.Context, _ *Auth, req *http.Request) (*http.Response, error) {
	e.calls++
	if req.URL.String() != "https://chatgpt.com/backend-api/wham/usage" || req.Method != http.MethodGet {
		return nil, fmt.Errorf("unexpected probe %s %s", req.Method, req.URL)
	}
	return &http.Response{StatusCode: e.code, Body: io.NopCloser(strings.NewReader(e.body))}, nil
}

func TestQuotaIdlePolling(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	window := fmt.Sprintf(`{"used_percent":10,"reset_at":%d}`, now.Add(time.Hour).Unix())
	for _, tc := range []struct {
		name    string
		code    int
		data    string
		windows int
	}{
		{"complete", 200, `{"rate_limit":{"primary_window":` + window + `,"secondary_window":` + window + `}}`, 2},
		{"partial", 200, `{"rate_limit":{"primary_window":` + window + `}}`, 1},
		{"failed", 429, "{}", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := NewManager(nil, nil, nil)
			probe := &quotaProbeExecutor{code: tc.code, body: tc.data}
			m.RegisterExecutor(probe)
			ctx := context.Background()
			for _, a := range []*Auth{
				{ID: "oauth", Provider: "codex", Attributes: map[string]string{AttributeAuthKind: AuthKindOAuth}},
				{ID: "key", Provider: "codex", Attributes: map[string]string{AttributeAuthKind: AuthKindAPIKey}},
				{ID: "disabled", Provider: "codex", Disabled: true, Attributes: map[string]string{AttributeAuthKind: AuthKindOAuth}},
			} {
				if _, err := m.Register(ctx, a); err != nil {
					t.Fatal(err)
				}
			}
			for _, step := range []struct {
				at    time.Time
				calls int
			}{
				{now, 1}, {now.Add(time.Minute), 1}, {now.Add(quota.FreshFor + time.Second), 2},
			} {
				before := probe.calls
				err := m.PollQuota(ctx, step.at)
				if (err != nil) != (tc.code != http.StatusOK && step.calls != before) || probe.calls != step.calls || len(m.History.Windows("oauth", "", step.at)) != tc.windows {
					t.Fatalf("probe %d, calls %d, windows %v, error %v", step.calls, probe.calls, m.History.Windows("oauth", "", step.at), err)
				}
			}
		})
	}
}
