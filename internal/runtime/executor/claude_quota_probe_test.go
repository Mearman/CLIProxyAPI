package executor

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

type usageRoundTripper func(*http.Request) (*http.Response, error)

func (f usageRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestClaudeQuotaProbeReadsUsageWithTheLoginToken(t *testing.T) {
	var sent *http.Request
	ctx := context.WithValue(context.Background(), "cliproxy.roundtripper", http.RoundTripper(usageRoundTripper(func(req *http.Request) (*http.Response, error) {
		sent = req
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(`{"five_hour":{"utilization":0},"seven_day":{"utilization":20}}`))}, nil
	})))
	auth := &cliproxyauth.Auth{ID: "login.json", Provider: "claude", Metadata: map[string]any{"access_token": "sk-ant-oat01-test"}}

	headroom, err := NewClaudeExecutor(&config.Config{}).ProbeQuotaHeadroom(ctx, auth)
	if err != nil || !headroom {
		t.Fatalf("ProbeQuotaHeadroom() = %v, %v, want true", headroom, err)
	}
	if got := sent.URL.String(); got != "https://api.anthropic.com/api/oauth/usage" {
		t.Errorf("URL = %s", got)
	}
	if got := sent.Header.Get("Authorization"); got != "Bearer sk-ant-oat01-test" {
		t.Errorf("Authorization = %q", got)
	}
}
