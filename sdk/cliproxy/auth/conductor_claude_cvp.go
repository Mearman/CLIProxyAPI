package auth

import (
	"bytes"
	"context"
	"strings"
	"time"

	"github.com/MoeForge/moego/ojson"
	claudeauth "github.com/router-for-me/CLIProxyAPI/v8/internal/claudecatalog"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/clienterror"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
)

const (
	maxClaudeCyberBootstrapChunks = 8
	maxClaudeCyberBootstrapBytes  = 64 << 10
)

func (m *Manager) hasEligibleActiveClaudeCVPAuth(ctx context.Context, routeModel string, opts cliproxyexecutor.Options, tried map[string]struct{}, now time.Time) bool {
	if m == nil || m.HomeEnabled() || pinnedAuthIDFromMetadata(opts.Metadata) != "" {
		return false
	}
	if _, pref := claudeauth.SplitCVPModelRoute(routeModel); pref == claudeauth.CVPPreferenceNonCVP {
		return false
	}
	eligibility := m.selectionEligibility(ctx, opts)
	excludeZeroWeight := selectorExcludesZeroWeight(m.Selector())
	registryRef := registry.GetGlobalRegistry()
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, candidate := range m.auths {
		if candidate == nil || candidate.Disabled || candidate.Status == StatusDisabled {
			continue
		}
		if canonicalSchedulingProvider(executorKeyFromAuth(candidate)) != "claude" {
			continue
		}
		if _, used := tried[candidate.ID]; used {
			continue
		}
		if isAuthRefusedForRequestRetry(ctx, candidate.ID) {
			continue
		}
		if !candidate.HasClaudeCVPForModel(routeModel, now) {
			continue
		}
		if excludeZeroWeight && authWeight(candidate) <= 0 {
			continue
		}
		if !eligibility.allows(candidate, routeModel) {
			continue
		}
		if routeModel != "" && !m.authSupportsRouteModel(registryRef, candidate, routeModel) {
			continue
		}
		checkModel := routeModel
		if strings.TrimSpace(routeModel) != "" {
			checkModel = m.selectionModelForAuth(candidate, routeModel)
		}
		if blocked, _, _ := isAuthBlockedForModelForRequest(ctx, candidate, checkModel, now, opts.Headers); blocked {
			continue
		}
		return true
	}
	return false
}

func (m *Manager) canFailoverClaudeCyberRefusal(ctx context.Context, provider string, auth *Auth, routeModel string, opts cliproxyexecutor.Options, tried map[string]struct{}, now time.Time) bool {
	if canonicalSchedulingProvider(provider) != "claude" || auth == nil {
		return false
	}
	if _, pref := claudeauth.SplitCVPModelRoute(routeModel); pref == claudeauth.CVPPreferenceNonCVP {
		return false
	}
	if auth.HasClaudeCVPForModel(routeModel, now) {
		return false
	}
	return m.hasEligibleActiveClaudeCVPAuth(ctx, routeModel, opts, tried, now)
}

func (m *Manager) shouldFailoverClaudeCyberRefusal(ctx context.Context, provider string, auth *Auth, routeModel string, opts cliproxyexecutor.Options, tried map[string]struct{}, err error) bool {
	if !clienterror.IsClaudeCyberRefusalError(err) {
		return false
	}
	return m.canFailoverClaudeCyberRefusal(ctx, provider, auth, routeModel, opts, tried, time.Now())
}

func (m *Manager) excludeNonClaudeCVPAuths(tried map[string]struct{}, routeModel string, now time.Time) {
	if m == nil || tried == nil {
		return
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	for id, candidate := range m.auths {
		if candidate == nil || !candidate.HasClaudeCVPForModel(routeModel, now) {
			tried[id] = struct{}{}
		}
	}
}

// ClaudeProgramBadgeForRoute returns a CVP programme badge only when at least one active
// Claude credential serves routeID and every serving credential covers its base model under CVP.
func (m *Manager) ClaudeProgramBadgeForRoute(ctx context.Context, routeID string, now time.Time) (claudeauth.ProgramBadge, bool) {
	if m == nil || strings.TrimSpace(routeID) == "" {
		return claudeauth.ProgramBadge{}, false
	}
	if _, pref := claudeauth.SplitCVPModelRoute(routeID); pref == claudeauth.CVPPreferenceNonCVP {
		return claudeauth.ProgramBadge{}, false
	}
	eligibility := m.selectionEligibility(ctx, cliproxyexecutor.Options{})
	registryRef := registry.GetGlobalRegistry()
	m.mu.RLock()
	defer m.mu.RUnlock()
	serving := 0
	var badge claudeauth.ProgramBadge
	for _, candidate := range m.auths {
		if candidate == nil || candidate.Disabled || candidate.Status == StatusDisabled {
			continue
		}
		if canonicalSchedulingProvider(executorKeyFromAuth(candidate)) != "claude" {
			continue
		}
		if !eligibility.allows(candidate, routeID) {
			continue
		}
		if !m.authSupportsRouteModel(registryRef, candidate, routeID) {
			continue
		}
		serving++
		candidateBadge, ok := candidate.ClaudeProgramBadgeForModel(routeID, now)
		if !ok || !claudeauth.IsCVPProgramBadge(candidateBadge.Message) {
			return claudeauth.ProgramBadge{}, false
		}
		if badge.Message == "" {
			badge = candidateBadge
		}
	}
	if serving == 0 || badge.Message == "" {
		return claudeauth.ProgramBadge{}, false
	}
	return badge, true
}

// isClaudePreContentSSEChunk reports whether payload consists solely of Claude
// pre-content SSE events (message_start, ping, message_delta, message_stop).
// Content blocks, errors, or non-Claude chunks return false immediately so
// normal streaming is never delayed.
func isClaudePreContentSSEChunk(payload []byte) bool {
	var sawEvent bool
	var dataLines [][]byte
	checkEvent := func() bool {
		if len(dataLines) == 0 {
			return true
		}
		joined := bytes.TrimSpace(bytes.Join(dataLines, []byte("\n")))
		dataLines = dataLines[:0]
		if len(joined) == 0 || !ojson.ValidBytes(joined) {
			return false
		}
		eventType := ojson.GetBytesNoCopy(joined, "type").String()
		switch eventType {
		case "message_start", "ping", "message_delta", "message_stop":
			sawEvent = true
			return true
		default:
			return false
		}
	}
	for _, line := range bytes.Split(payload, []byte("\n")) {
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) == 0 {
			if !checkEvent() {
				return false
			}
			continue
		}
		if bytes.HasPrefix(trimmed, []byte("data:")) {
			dataLines = append(dataLines, bytes.TrimSpace(trimmed[len("data:"):]))
		}
	}
	if !checkEvent() {
		return false
	}
	return sawEvent
}
