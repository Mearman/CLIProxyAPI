package auth

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/MoeForge/moego/ojson"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/quota"
	log "github.com/sirupsen/logrus"
)

const ClaudeUsageURL = "https://api.anthropic.com/api/oauth/usage"

// ReadClaudeUsage reads the shared subscription snapshot and refreshes it when due.
func (m *Manager) ReadClaudeUsage(ctx context.Context, a *Auth, now time.Time) (quota.UsageReading, error) {
	return m.ReadClaudeUsageWith(ctx, a, now, func(ctx context.Context) (quota.UsageFetch, error) {
		return m.fetchUsage(ctx, a, ClaudeUsageURL)
	})
}

// ReadClaudeUsageWith uses the same cache for a caller with an already authorised transport.
func (m *Manager) ReadClaudeUsageWith(ctx context.Context, a *Auth, now time.Time, fetch func(context.Context) (quota.UsageFetch, error)) (quota.UsageReading, error) {
	if a == nil || a.Disabled || a.Provider != "claude" || signInEnded(a, now) {
		return quota.UsageReading{}, errors.New("Claude OAuth account unavailable")
	}
	m.mu.RLock()
	store, _ := m.store.(quota.UsageStore)
	m.mu.RUnlock()
	key := claudeAccountCacheKey(a, "")
	reading, err := m.claudeUsage.Read(ctx, store, key, now, quota.FreshFor, func(ctx context.Context) (quota.UsageFetch, error) {
		result, err := fetch(ctx)
		if err == nil && result.Status == http.StatusOK {
			doc := ojson.ParseBytes(result.Body)
			if !doc.IsObject() || doc.Get("error").Exists() ||
				!(doc.Get("five_hour").Exists() || doc.Get("seven_day").Exists() || doc.Get("limits").Exists() || doc.Get("extra_usage").Exists()) {
				return quota.UsageFetch{}, errors.New("invalid Claude usage response")
			}
		}
		return result, err
	})
	if reading.Fetched {
		log.Infof("Claude usage probe for %s: HTTP %d, next check %s", a.ID, reading.Status, reading.RetryAt.UTC().Format(time.RFC3339))
	}
	return reading, err
}

func claudeAccountCacheKey(a *Auth, purpose string) string {
	subject, organisation := authMetadataString(a, "account_uuid"), authMetadataString(a, "organization_uuid")
	identity := "login\x00" + a.ID
	if subject != "" && organisation != "" {
		identity = "account\x00" + organisation + "\x00" + subject
	}
	return fmt.Sprintf("%x", sha256.Sum256([]byte(purpose+identity)))
}
