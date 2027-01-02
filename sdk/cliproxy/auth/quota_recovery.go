package auth

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/http"
	"strings"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/quota"
)

const (
	// quotaProbeTick is how often the recovery loop looks for credentials due a probe.
	quotaProbeTick = time.Minute
	// quotaProbeInterval is the least time between two probes of one credential. A cooldown ending sooner than this is left to expire.
	quotaProbeInterval = 10 * time.Minute
	// quotaProbeMaxBackoff caps the delay after repeated probe failures.
	quotaProbeMaxBackoff = time.Hour
)

func credentialQuotaRecoverable(auth *Auth, now time.Time) bool {
	return auth != nil && !auth.Disabled && auth.Status != StatusDisabled && !auth.ClaudeNoSeat() &&
		oauthUsageURL(auth) != "" && !signInEnded(auth, now) &&
		auth.Quota.Exceeded && auth.Quota.Reason == "credential_quota" && auth.Quota.NextRecoverAt.After(now) &&
		!effectiveCredQuotaForceUntil(auth).After(now) && !auth.quotaForceCooldownUntil.After(now)
}

// ReconcileQuota checks account headroom and rechecks Claude models refused by an organisation's OAuth policy. Neither check clears unrelated failures.
func (m *Manager) ReconcileQuota(ctx context.Context, authID string) (bool, error) {
	if m == nil {
		return false, nil
	}
	m.mu.RLock()
	current := m.auths[strings.TrimSpace(authID)]
	var snapshot *Auth
	now := time.Now()
	recoverQuota := credentialQuotaRecoverable(current, now)
	if recoverQuota || len(claudeOrganisationRecoveryModels(current, now)) > 0 {
		snapshot = current.Clone()
	}
	m.mu.RUnlock()
	if snapshot == nil {
		return false, nil
	}
	// Organisation policy is independent of the usage endpoint and has its own model probe.
	oauthCleared, errOAuth := m.reconcileClaudeOrganisationOAuth(ctx, snapshot)
	if !recoverQuota {
		return oauthCleared, errOAuth
	}
	quotaCleared, errQuota := m.reconcileCredentialQuota(ctx, snapshot)
	return oauthCleared || quotaCleared, errors.Join(errOAuth, errQuota)
}

func (m *Manager) reconcileCredentialQuota(ctx context.Context, snapshot *Auth) (bool, error) {
	// The clear is dated before the read so that a 429 arriving during it wins.
	startedAt := time.Now()
	var usage []byte
	if snapshot.Provider == "claude" {
		result, err := m.ReadClaudeUsage(ctx, snapshot, startedAt)
		if err != nil {
			return false, fmt.Errorf("claude usage: %w", err)
		}
		if result.Status != http.StatusOK {
			return false, fmt.Errorf("claude usage: HTTP %d", result.Status)
		}
		usage, startedAt = result.Body, result.Observed
	} else {
		var err error
		usage, err = m.readUsage(ctx, snapshot, oauthUsageURL(snapshot))
		if err != nil {
			return false, fmt.Errorf("%s usage: %w", snapshot.Provider, err)
		}
	}
	if !quota.HasHeadroom(snapshot.Provider, usage) {
		return false, nil
	}

	return m.releaseReconciledCredentialQuota(ctx, snapshot, startedAt)
}

func (m *Manager) releaseReconciledCredentialQuota(ctx context.Context, snapshot *Auth, startedAt time.Time) (bool, error) {
	releaseMutation := m.lockAuthMutation(snapshot.ID)
	defer releaseMutation()
	now := time.Now()
	m.mu.Lock()
	auth := m.auths[snapshot.ID]
	if !credentialQuotaRecoverable(auth, now) || auth.CredentialVersion != snapshot.CredentialVersion || auth.Quota.ExceededAt.After(startedAt) {
		m.mu.Unlock()
		return false, nil
	}
	clear := quotaClear{credential: startedAt}
	m.noteQuotaClearLocked(auth.ID, "", clear)
	cleared := applyQuotaClear(auth, "", clear, now)
	auth.Generation++
	auth.UpdatedAt = now
	updated := auth.Clone()
	errPersist := m.persistLocked(ctx, auth)
	m.mu.Unlock()
	releaseMutation()

	if m.scheduler != nil {
		m.scheduler.upsertAuth(updated)
	}
	m.applyClientModelProjectionsForAuth(updated, now)
	if cleared {
		m.releaseAccountGroupSiblingQuota(ctx, updated, 0, startedAt)
	}
	m.persistCooldownStates(context.Background())
	return cleared, errPersist
}

type quotaProbeSchedule struct {
	next     time.Time
	failures int
	running  bool
}

// StartQuotaRecovery probes credentials in long quota or organisation OAuth cooldowns until ctx ends.
func (m *Manager) StartQuotaRecovery(ctx context.Context) {
	if m == nil {
		return
	}
	go m.watchClaudeTeamSeats(ctx)
	go func() {
		ticker := time.NewTicker(quotaProbeTick)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-ticker.C:
				for _, id := range m.dueQuotaProbes(now) {
					go m.runQuotaProbe(ctx, id)
				}
			}
		}
	}()
}

// dueQuotaProbes marks and returns the credentials to probe now.
func (m *Manager) dueQuotaProbes(now time.Time) []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pruneQuotaClearsLocked(now)
	// A later cooldown starts with a fresh spread and no old failures.
	for id, schedule := range m.quotaProbes {
		if !schedule.running && !credentialQuotaRecoverable(m.auths[id], now) && len(claudeOrganisationRecoveryModels(m.auths[id], now)) == 0 {
			delete(m.quotaProbes, id)
		}
	}
	var due []string
	for id, auth := range m.auths {
		dueCredential := credentialQuotaRecoverable(auth, now) && auth.Quota.NextRecoverAt.Sub(now) > quotaProbeInterval
		if !dueCredential && len(claudeOrganisationRecoveryModels(auth, now.Add(quotaProbeInterval))) == 0 {
			continue
		}
		if m.quotaProbes == nil {
			m.quotaProbes = map[string]*quotaProbeSchedule{}
		}
		schedule := m.quotaProbes[id]
		if schedule == nil {
			// Spread first probes so instances sharing a credential do not ask together.
			schedule = &quotaProbeSchedule{next: now.Add(rand.N(quotaProbeInterval))}
			m.quotaProbes[id] = schedule
		}
		if schedule.running || now.Before(schedule.next) {
			continue
		}
		schedule.running = true
		due = append(due, id)
	}
	return due
}

func (m *Manager) runQuotaProbe(ctx context.Context, id string) {
	cleared, errProbe := m.ReconcileQuota(ctx, id)
	if errProbe != nil {
		logEntryWithRequestID(ctx).Debugf("quota recovery probe failed: %v", errProbe)
	}
	if cleared {
		logEntryWithRequestID(ctx).Info("quota recovery probe lifted an upstream cooldown")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	schedule := m.quotaProbes[id]
	if cleared || schedule == nil {
		delete(m.quotaProbes, id)
		return
	}
	delay := quotaProbeInterval
	if errProbe != nil {
		schedule.failures++
		delay = min(quotaProbeInterval<<min(schedule.failures, 8), quotaProbeMaxBackoff)
	} else {
		schedule.failures = 0
	}
	schedule.running = false
	schedule.next = time.Now().Add(delay + rand.N(quotaProbeTick))
}
