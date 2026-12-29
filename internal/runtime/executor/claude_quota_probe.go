package executor

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/runtime/executor/helps"
	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	log "github.com/sirupsen/logrus"
)

var _ cliproxyauth.QuotaProber = (*ClaudeExecutor)(nil)

// ProbeQuotaHeadroom reads the subscription usage of a Claude OAuth login. Other credentials have no usage endpoint and report no headroom.
func (e *ClaudeExecutor) ProbeQuotaHeadroom(ctx context.Context, auth *cliproxyauth.Auth) (bool, error) {
	token, baseURL := claudeCreds(auth)
	if !isClaudeOAuthToken(token) || (strings.TrimSpace(baseURL) != "" && !strings.Contains(baseURL, "api.anthropic.com")) {
		return false, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, helps.ClaudeUsageURL, nil)
	if err != nil {
		return false, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Anthropic-Beta", "oauth-2025-04-20")
	resp, err := e.HttpRequest(ctx, auth, req)
	if err != nil {
		return false, fmt.Errorf("claude usage request: %w", err)
	}
	defer func() {
		if errClose := resp.Body.Close(); errClose != nil {
			log.Errorf("close claude usage response: %v", errClose)
		}
	}()
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("claude usage request: HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return false, fmt.Errorf("claude usage response: %w", err)
	}
	return helps.ClaudeUsageHasHeadroom(body), nil
}
