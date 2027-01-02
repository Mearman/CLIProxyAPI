package auth

import (
	"context"
	"crypto/subtle"
	"errors"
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
	PoolRemaining map[string]float64 `json:"poolRemainingPercentPoints"`
	Version       int                `json:"version"`
	Accounts      []QuotaAccount     `json:"accounts"`
}

// Headroom returns the caller's visible accounts with fresh evidence only.
func (m *Manager) Headroom(ctx context.Context, now time.Time) QuotaResponse {
	result := QuotaResponse{PoolRemaining: map[string]float64{}, Version: 1, Accounts: []QuotaAccount{}}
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
			if a.Prefix == "" || item.BorrowEligible {
				for _, w := range windows {
					if w.Scope == "" {
						result.PoolRemaining[a.Provider+"/"+w.Kind] += w.Remaining
					}
				}
			}
		}
	}
	slices.SortFunc(result.Accounts, func(a, b QuotaAccount) int { return strings.Compare(a.ID, b.ID) })
	return result
}

func canBorrow(ctx context.Context, p config.BorrowPolicy, windows []quota.Window) bool {
	if !p.Enabled || p.Owner != "proxy" {
		return false
	}
	project := clientProject(ctx, p.ClientProjects)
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

func clientProject(ctx context.Context, projects map[string]string) string {
	key := usage.APIKeyFromContext(ctx)
	project := ""
	for client, name := range projects {
		if len(key) > 0 && subtle.ConstantTimeCompare([]byte(client), []byte(key)) == 1 {
			project = name
		}
	}
	return project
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
		if !completeWindows(windows) {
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

func completeWindows(windows []quota.Window) bool {
	var session, weekly bool
	for _, w := range windows {
		if w.Scope != "" {
			continue
		}
		session = session || w.Kind == "session"
		weekly = weekly || w.Kind == "weekly"
	}
	return session && weekly
}

const codexUsageURL = "https://chatgpt.com/backend-api/wham/usage"

func oauthUsageURL(a *Auth) string {
	if a.AuthKind() != AuthKindOAuth {
		return ""
	}
	switch a.Provider {
	case "claude":
		return ClaudeUsageURL
	case "codex":
		return codexUsageURL
	default:
		return ""
	}
}

// PollQuota refreshes stale OAuth accounts using the credential's existing transport.
func (m *Manager) PollQuota(ctx context.Context, now time.Time) error {
	var failures []error
	for _, a := range m.List() {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if a.Disabled || signInEnded(a, now) || completeWindows(m.History.Windows(a.ID, "", now)) {
			continue
		}
		url := oauthUsageURL(a)
		if url == "" || a.Provider != "claude" && !m.beginQuotaProbe(a.ID, now) {
			continue
		}
		if err := m.pollAccount(ctx, a, url, now); err != nil {
			failures = append(failures, fmt.Errorf("%s quota of %s: %w", a.Provider, a.ID, err))
		}
	}
	return errors.Join(failures...)
}

// signInEnded reports whether neither token of the credential works, so an upstream read can only be refused until someone signs in again.
func signInEnded(a *Auth, now time.Time) bool {
	return a.RequiresSignIn && !a.HasValidAccessToken(now)
}

// Even a failed probe or a plan offering only one window gets at most one attempt per freshness interval.
func (m *Manager) beginQuotaProbe(id string, now time.Time) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.lastQuotaProbe == nil {
		m.lastQuotaProbe = make(map[string]time.Time)
	}
	if last, ok := m.lastQuotaProbe[id]; ok && now.Sub(last) < quota.FreshFor {
		return false
	}
	m.lastQuotaProbe[id] = now
	return true
}

// fetchUsage fetches an OAuth account's usage response with the credential's existing transport.
func (m *Manager) fetchUsage(ctx context.Context, a *Auth, url string) (quota.UsageFetch, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return quota.UsageFetch{}, err
	}
	if a.Provider == "claude" {
		req.Header.Set("Anthropic-Beta", "oauth-2025-04-20")
		req.Header.Set("User-Agent", "claude-code/2.1.273")
	}
	resp, err := m.HttpRequest(ctx, a, req)
	if err != nil {
		return quota.UsageFetch{}, errors.New("request failed")
	}
	data, readErr := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	closeErr := resp.Body.Close()
	if readErr != nil || closeErr != nil {
		return quota.UsageFetch{}, fmt.Errorf("could not read response (HTTP %d)", resp.StatusCode)
	}
	return quota.UsageFetch{Body: data, Status: resp.StatusCode, RetryAfter: resp.Header.Get("Retry-After"), Received: time.Now()}, nil
}

func (m *Manager) readUsage(ctx context.Context, a *Auth, url string) ([]byte, error) {
	reply, err := m.fetchUsage(ctx, a, url)
	if err != nil {
		return nil, err
	}
	if reply.Status != http.StatusOK {
		return nil, fmt.Errorf("could not read response (HTTP %d)", reply.Status)
	}
	return reply.Body, nil
}

func (m *Manager) pollAccount(ctx context.Context, a *Auth, url string, now time.Time) error {
	if a.ClaudeNoSeat() {
		return nil
	}
	var data []byte
	observed := now
	if a.Provider == "claude" {
		result, err := m.ReadClaudeUsage(ctx, a, now)
		if err != nil {
			return err
		}
		if result.Status != http.StatusOK {
			if result.Fetched {
				return fmt.Errorf("could not read response (HTTP %d)", result.Status)
			}
			return nil
		}
		data, observed = result.Body, result.Observed
	} else {
		var err error
		data, err = m.readUsage(ctx, a, url)
		if err != nil {
			return err
		}
	}
	samples := quota.Active(quota.Sample{Account: a.ID, Provider: a.Provider, Observed: observed}, data)
	if len(samples) == 0 {
		return fmt.Errorf("unrecognised %s quota response", a.Provider)
	}
	m.History.Add(now, true, samples...)
	return nil
}
