package auth

import (
	"context"
	"crypto/subtle"
	"fmt"
	"io"
	"math"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/quota"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/usage"
)

// QuotaAccount exposes an opaque account index, never the login file or a token.
type QuotaAccount struct {
	ID             string         `json:"id"`
	Label          string         `json:"label"`
	Windows        []quota.Window `json:"windows"`
	BorrowEligible bool           `json:"borrowEligible"`
	ReserveOwner   string         `json:"reserveOwner,omitempty"`
}

// QuotaResponse is a read-only v1 account snapshot.
type QuotaResponse struct {
	Version  int            `json:"version"`
	Accounts []QuotaAccount `json:"accounts"`
}

// Headroom returns the caller's visible accounts with fresh evidence only.
func (m *Manager) Headroom(ctx context.Context, now time.Time) QuotaResponse {
	result := QuotaResponse{Version: 1, Accounts: []QuotaAccount{}}
	cfg, _ := m.runtimeConfig.Load().(*config.Config)
	providers, restricted := m.clientProviderKeys(ctx)
	for _, a := range m.List() {
		if a.Disabled || restricted && !providers[a.Provider] {
			continue
		}
		windows := m.History.Windows(a.ID, "", now)
		id := a.EnsureIndex()
		if len(windows) == 0 || id == "" {
			continue
		}
		item := QuotaAccount{ID: id, Label: a.Provider + " " + id, Windows: windows}
		if cfg != nil {
			policy := cfg.Routing.Reserves[a.Prefix].BorrowPolicy
			item.BorrowEligible = canBorrow(ctx, policy, windows)
			item.ReserveOwner = policy.Owner
		}
		if !m.prefixDenied(ctx, a.Prefix) || item.BorrowEligible {
			result.Accounts = append(result.Accounts, item)
		}
	}
	slices.SortFunc(result.Accounts, func(a, b QuotaAccount) int { return strings.Compare(a.ID, b.ID) })
	return result
}

func canBorrow(ctx context.Context, p config.BorrowPolicy, windows []quota.Window) bool {
	if !p.Enabled || p.Owner != "proxy" {
		return false
	}
	key := usage.APIKeyFromContext(ctx)
	project := ""
	for client, name := range p.ClientProjects {
		if len(key) > 0 && subtle.ConstantTimeCompare([]byte(client), []byte(key)) == 1 {
			project = name
		}
	}
	if project == "" || !slices.Contains(p.Projects, project) {
		return false
	}
	if claimed := usage.WorkloadFromContext(ctx).Project; claimed != "" && claimed != project {
		return false
	}
	short, weekly := false, false
	for _, w := range windows {
		switch w.Kind {
		case "session":
			if w.Used >= p.Ceiling {
				return false
			}
			short = short || w.Scope == ""
		case "weekly":
			if !w.Evidence || w.Remaining <= p.Reserve+w.Forecast {
				return false
			}
			weekly = weekly || w.Scope == ""
		}
	}
	return short && weekly
}

type trendKey struct{}

func (m *Manager) withTrend(ctx context.Context) context.Context {
	cfg, _ := m.runtimeConfig.Load().(*config.Config)
	if cfg != nil && cfg.Routing.TrendAware {
		return context.WithValue(ctx, trendKey{}, &m.History)
	}
	return ctx
}

func rankedPool(h *quota.History, auths []*Auth, model string, now time.Time) []*Auth {
	best := math.Inf(-1)
	var result []*Auth
	for _, a := range auths {
		windows := h.Windows(a.ID, model, now)
		if len(windows) == 0 {
			return auths
		}
		score := quota.Score(windows)
		if score > best {
			best = score
			result = nil
		}
		if score == best {
			result = append(result, a)
		}
	}
	return result
}

// PollQuota refreshes stale OAuth accounts using the credential's existing transport.
func (m *Manager) PollQuota(ctx context.Context, now time.Time) error {
	for _, a := range m.List() {
		if a.Disabled || a.AuthKind() != AuthKindOAuth || len(m.History.Windows(a.ID, "", now)) != 0 {
			continue
		}
		var url string
		switch a.Provider {
		case "claude":
			url = "https://api.anthropic.com/api/oauth/usage"
		case "codex":
			url = "https://chatgpt.com/backend-api/wham/usage"
		default:
			continue
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return err
		}
		if a.Provider == "claude" {
			req.Header.Set("Anthropic-Beta", "oauth-2025-04-20")
			req.Header.Set("User-Agent", "claude-code/2.1.273")
		}
		resp, err := m.HttpRequest(ctx, a, req)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			continue
		}
		data, readErr := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		closeErr := resp.Body.Close()
		if readErr != nil || closeErr != nil || resp.StatusCode != http.StatusOK {
			continue
		}
		samples := quota.Active(quota.Sample{Account: a.ID, Provider: a.Provider, Observed: now}, data)
		if len(samples) == 0 {
			return fmt.Errorf("unrecognised %s quota response", a.Provider)
		}
		m.History.Add(now, true, samples...)
	}
	return nil
}
