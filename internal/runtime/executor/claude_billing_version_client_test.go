package executor

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/MoeForge/moego/ojson"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	sdktranslator "github.com/router-for-me/CLIProxyAPI/v8/sdk/translator"
)

// claudeBillingVersionFromBody returns the cc_version value (version plus
// fingerprint) of the first system block, which must be the billing stamp.
func claudeBillingVersionFromBody(t *testing.T, body []byte) string {
	t.Helper()
	text := ojson.GetBytes(body, "system.0.text").String()
	const prefix = "x-anthropic-billing-header: cc_version="
	if !strings.HasPrefix(text, prefix) {
		t.Fatalf("system.0 is not a billing stamp: %q", text)
	}
	value := strings.TrimPrefix(text, prefix)
	end := strings.IndexByte(value, ';')
	if end < 0 {
		t.Fatalf("billing stamp has no terminator: %q", text)
	}
	return value[:end]
}

// A native Claude Code request that carries no billing stamp of its own gets one
// from the proxy. That stamp must name the client's version, because upstream
// compares cc_version with the model's minimum client version, and a pinned
// baseline below that minimum rejects the request even though the User-Agent
// the proxy forwards is current.
func TestClaudeExecutorNativeFallbackBillingStampFollowsClientVersion(t *testing.T) {
	for _, test := range []struct {
		name       string
		clientUA   string
		stream     bool
		wantPrefix string
	}{
		{name: "newer patch", clientUA: "claude-cli/2.1.337 (external, cli)", wantPrefix: "2.1.337."},
		{name: "newer patch stream", clientUA: "claude-cli/2.1.337 (external, cli)", stream: true, wantPrefix: "2.1.337."},
		{name: "baseline patch", clientUA: "claude-cli/2.1.0 (external, cli)", wantPrefix: "2.1.0."},
	} {
		t.Run(test.name, func(t *testing.T) {
			var upstreamBody []byte
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				upstreamBody, _ = io.ReadAll(r.Body)
				if test.stream {
					w.Header().Set("Content-Type", "text/event-stream")
					_, _ = w.Write([]byte("event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"))
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"id":"msg_1","type":"message","role":"assistant","model":"claude-sonnet-5","content":[{"type":"text","text":"ok"}],"usage":{"input_tokens":1,"output_tokens":1}}`))
			}))
			defer server.Close()

			payload := []byte(`{"model":"claude-sonnet-5","max_tokens":1024,"system":[{"type":"text","text":"You are a helper."}],"messages":[{"role":"user","content":"hello"}],"metadata":{"user_id":"` + strings.ReplaceAll(claudeNativeHelperUserID, `"`, `\"`) + `"}}`)
			headers := claudeNativeHelperHeaders(claudeNativeHelperCoreBetas, "gzip, deflate, br, zstd")
			headers.Set("User-Agent", test.clientUA)

			cfg := &config.Config{DisableClaudeCloakMode: true}
			cfg.ClaudeHeaderDefaults.UserAgent = "claude-cli/2.1.0 (external, cli)"
			executor := NewClaudeExecutor(cfg)
			request := cliproxyexecutor.Request{Model: "claude-sonnet-5", Payload: payload}
			options := cliproxyexecutor.Options{
				SourceFormat:    sdktranslator.FormatClaude,
				OriginalRequest: payload,
				Headers:         headers,
				Stream:          test.stream,
			}
			auth := claudeNativeHelperOAuthAuth(server.URL)
			if test.stream {
				result, errStream := executor.ExecuteStream(context.Background(), auth, request, options)
				if errStream != nil {
					t.Fatalf("ExecuteStream() error = %v", errStream)
				}
				for range result.Chunks {
				}
			} else if _, errExecute := executor.Execute(context.Background(), auth, request, options); errExecute != nil {
				t.Fatalf("Execute() error = %v", errExecute)
			}

			if got := claudeBillingVersionFromBody(t, upstreamBody); !strings.HasPrefix(got, test.wantPrefix) {
				t.Fatalf("cc_version = %q, want prefix %q\nbody: %s", got, test.wantPrefix, upstreamBody)
			}
		})
	}
}
