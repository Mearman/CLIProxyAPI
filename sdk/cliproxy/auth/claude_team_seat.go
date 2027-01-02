package auth

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/MoeForge/moego/ojson"
	baseauth "github.com/router-for-me/CLIProxyAPI/v8/internal/auth"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/quota"
	log "github.com/sirupsen/logrus"
)

const (
	claudeTeamOrganisationType = "claude_team"
	claudeUnassignedSeatTier   = "unassigned"
	// Two recovery ticks allow every proxy to observe a shared seat update without issuing its own upstream request.
	claudeSeatRefreshInterval = 2 * quotaProbeTick
)

func isClaudeTeamOAuth(a *Auth) bool {
	return a != nil && a.Provider == "claude" && a.AuthKind() == AuthKindOAuth &&
		authMetadataString(a, "organization_type") == claudeTeamOrganisationType
}

// ClaudeNoSeat reports that Anthropic confirmed this Claude Team OAuth login has an unassigned seat.
func (a *Auth) ClaudeNoSeat() bool {
	return isClaudeTeamOAuth(a) && a.claudeSeatTier == claudeUnassignedSeatTier
}

func (m *Manager) watchClaudeTeamSeats(ctx context.Context) {
	ticker := time.NewTicker(quotaProbeTick)
	defer ticker.Stop()
	for {
		for _, a := range m.List() {
			if ctx.Err() != nil {
				return
			}
			if isClaudeTeamOAuth(a) && !a.Disabled && a.Status != StatusDisabled && !signInEnded(a, time.Now()) {
				if err := m.refreshClaudeTeamSeat(ctx, a.ID, time.Now()); err != nil {
					log.Debugf("Claude Team seat check for %s: %v", a.ID, err)
				}
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (m *Manager) refreshClaudeTeamSeat(ctx context.Context, id string, now time.Time) error {
	a, ok := m.GetByID(id)
	if !ok || !isClaudeTeamOAuth(a) || a.Disabled || a.Status == StatusDisabled || signInEnded(a, now) {
		return nil
	}
	m.mu.RLock()
	store, _ := m.store.(quota.UsageStore)
	m.mu.RUnlock()
	key := claudeAccountCacheKey(a, "seat\x00")
	reading, err := m.claudeUsage.Read(ctx, store, key, now, claudeSeatRefreshInterval, func(ctx context.Context) (quota.UsageFetch, error) {
		reply, err := m.fetchUsage(ctx, a, baseauth.ClaudeOAuthProfileURL)
		if err != nil || reply.Status != http.StatusOK {
			return reply, err
		}
		organisation := ojson.ParseBytes(reply.Body).Get("organization")
		tier := strings.TrimSpace(organisation.Get("seat_tier").String())
		if organisation.Get("organization_type").String() != claudeTeamOrganisationType ||
			(tier != claudeUnassignedSeatTier && !strings.HasPrefix(tier, "team_tier_")) {
			return quota.UsageFetch{}, errors.New("Claude Team profile has no seat tier")
		}
		// The shared cache holds only the seat tier, never the OAuth profile or token.
		reply.Body = []byte(tier)
		return reply, nil
	})
	if err != nil || reading.Observed.IsZero() || !reading.Observed.After(a.claudeSeatObservedAt) {
		return err
	}
	tier := string(reading.Body)
	recheck := false
	superseded := errors.New("Claude Team seat observation superseded")
	_, committed, err := m.Modify(WithSkipPersist(ctx), a.ID, a.RegistrationEpoch, func(current *Auth) error {
		if !isClaudeTeamOAuth(current) || current.CredentialVersion != a.CredentialVersion ||
			!reading.Observed.After(current.claudeSeatObservedAt) {
			return superseded
		}
		recheck = tier != claudeUnassignedSeatTier &&
			(current.claudeSeatObservedAt.IsZero() || current.ClaudeNoSeat())
		current.claudeSeatTier = tier
		current.claudeSeatObservedAt = reading.Observed
		return nil
	})
	if errors.Is(err, superseded) {
		return nil
	}
	if err != nil || !committed || !recheck {
		return err
	}
	// Positive seat evidence enables probing stale OAuth restrictions. Quota still requires its own evidence.
	current, ok := m.GetByID(a.ID)
	if !ok || len(claudeOrganisationRecoveryModels(current, now)) == 0 {
		return nil
	}
	_, err = m.reconcileClaudeOrganisationOAuth(ctx, current)
	return err
}
