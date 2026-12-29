package auth

import (
	"sort"
	"strings"
	"time"
)

// A quota clear marks quota cooldowns observed at or before its time as void. Removing a cooldown record cannot do that: a store shared between instances would hand the old record straight back.

// quotaClearTTL outlives the longest quota window, so no unexpired cooldown can predate a clear this old.
const quotaClearTTL = 8 * 24 * time.Hour

func (c quotaClear) expired(now time.Time) bool {
	return now.Sub(laterTime(c.all, c.credential)) > quotaClearTTL
}

type quotaClearKey struct{ authID, model string }

type quotaClear struct {
	// all voids every quota layer of the key; an empty model covers the whole credential.
	all time.Time
	// credential voids only the account-wide credential_quota layer.
	credential time.Time
	// recorded is when this instance first held the times above; it dates the stored record.
	recorded time.Time
}

func (c quotaClear) merge(other quotaClear) quotaClear {
	merged := quotaClear{all: laterTime(c.all, other.all), credential: laterTime(c.credential, other.credential), recorded: c.recorded}
	if !merged.all.Equal(c.all) || !merged.credential.Equal(c.credential) {
		merged.recorded = laterTime(c.recorded, other.recorded)
	}
	return merged
}

func collectQuotaClears(records []CooldownStateRecord) map[quotaClearKey]quotaClear {
	clears := map[quotaClearKey]quotaClear{}
	for _, record := range records {
		if record.QuotaClearedAt.IsZero() && record.CredentialQuotaClearedAt.IsZero() {
			continue
		}
		key := quotaClearKey{strings.TrimSpace(record.AuthID), strings.TrimSpace(record.Model)}
		clears[key] = clears[key].merge(quotaClear{all: record.QuotaClearedAt, credential: record.CredentialQuotaClearedAt, recorded: record.UpdatedAt})
	}
	return clears
}

// quotaSuperseded reports whether a clear at clearedAt voids quota. A cooldown with no observation time predates observation stamps and counts as older than any clear.
func quotaSuperseded(quota QuotaState, clearedAt time.Time) bool {
	return quota.Exceeded && !clearedAt.IsZero() && !quota.ExceededAt.After(clearedAt)
}

// quotaOnlyRecord reports whether nothing but quota keeps record cooling.
func quotaOnlyRecord(record CooldownStateRecord) bool {
	return record.Quota.Exceeded && record.NonQuota == nil && record.IndependentState == nil &&
		record.ForceCooldownUntil.IsZero() && record.CredQuotaForceCooldownUntil.IsZero() && record.QuotaForceCooldownUntil.IsZero() &&
		record.NonQuotaCooldownUntil.IsZero() && record.NonAuthCredentialRetryAfter.IsZero() && record.AuthCredentialRebindUntil.IsZero()
}

func recordSuperseded(record CooldownStateRecord, clears map[quotaClearKey]quotaClear) bool {
	if !quotaOnlyRecord(record) {
		return false
	}
	authID := strings.TrimSpace(record.AuthID)
	account := clears[quotaClearKey{authID: authID}]
	clearedAt := laterTime(account.all, clears[quotaClearKey{authID, strings.TrimSpace(record.Model)}].all)
	if strings.TrimSpace(record.Quota.Reason) == "credential_quota" {
		clearedAt = laterTime(clearedAt, account.credential)
	}
	return quotaSuperseded(record.Quota, clearedAt)
}

// stripSupersededQuota removes a voided quota layer from a record that has other layers, so its old deadline cannot outrank a newer quota report. Wrapped records keep their shape for the restore path.
func stripSupersededQuota(record CooldownStateRecord, clears map[quotaClearKey]quotaClear) CooldownStateRecord {
	if record.IndependentState != nil || record.CredentialQuotaPropagated || strings.TrimSpace(record.Quota.Reason) == "credential_quota" {
		return record
	}
	authID := strings.TrimSpace(record.AuthID)
	clearedAt := laterTime(clears[quotaClearKey{authID: authID}].all, clears[quotaClearKey{authID, strings.TrimSpace(record.Model)}].all)
	if !quotaSuperseded(record.Quota, clearedAt) {
		return record
	}
	record.Quota = QuotaState{}
	record.QuotaForceCooldownUntil = time.Time{}
	record.NextRetryAfter = time.Time{}
	for _, until := range []time.Time{record.ForceCooldownUntil, record.NonQuotaCooldownUntil, record.NonAuthCredentialRetryAfter, record.AuthCredentialRebindUntil} {
		record.NextRetryAfter = laterTime(record.NextRetryAfter, until)
	}
	return record
}

// attachQuotaClears writes each clear onto the record with the same credential and model, adding a record without a cooldown where there is none, so stores keyed by credential and model never hold two entries for one key.
func attachQuotaClears(records []CooldownStateRecord, clears map[quotaClearKey]quotaClear) []CooldownStateRecord {
	pending := make(map[quotaClearKey]quotaClear, len(clears))
	for key, clear := range clears {
		pending[key] = clear
	}
	for i := range records {
		key := quotaClearKey{strings.TrimSpace(records[i].AuthID), strings.TrimSpace(records[i].Model)}
		if clear, ok := pending[key]; ok {
			records[i].QuotaClearedAt, records[i].CredentialQuotaClearedAt = clear.all, clear.credential
			delete(pending, key)
		}
	}
	for key, clear := range pending {
		records = append(records, CooldownStateRecord{
			AuthID: key.authID, Model: key.model, Status: "cleared",
			UpdatedAt:      laterTime(clear.recorded, laterTime(clear.all, clear.credential)),
			QuotaClearedAt: clear.all, CredentialQuotaClearedAt: clear.credential,
		})
	}
	return records
}

// MergeCooldownStateRecords combines the records of several instances. Per credential and model the latest retry deadline wins, after dropping the quota-only cooldowns that a clear from any instance supersedes. Expired cooldowns are dropped; clears are kept.
func MergeCooldownStateRecords(records []CooldownStateRecord, now time.Time) []CooldownStateRecord {
	clears := collectQuotaClears(records)
	merged := map[quotaClearKey]CooldownStateRecord{}
	for _, record := range records {
		key := quotaClearKey{strings.TrimSpace(record.AuthID), strings.TrimSpace(record.Model)}
		if key.authID == "" || recordSuperseded(record, clears) {
			continue
		}
		if record = stripSupersededQuota(record, clears); !record.NextRetryAfter.After(now) {
			continue
		}
		record.QuotaClearedAt, record.CredentialQuotaClearedAt = time.Time{}, time.Time{}
		current, seen := merged[key]
		if !seen || record.NextRetryAfter.After(current.NextRetryAfter) ||
			(record.NextRetryAfter.Equal(current.NextRetryAfter) && record.UpdatedAt.After(current.UpdatedAt)) {
			merged[key] = record
		}
	}
	out := make([]CooldownStateRecord, 0, len(merged)+len(clears))
	for _, record := range merged {
		out = append(out, record)
	}
	out = attachQuotaClears(out, clears)
	sort.Slice(out, func(i, j int) bool {
		if out[i].AuthID != out[j].AuthID {
			return out[i].AuthID < out[j].AuthID
		}
		return out[i].Model < out[j].Model
	})
	return out
}

// applyQuotaClear removes from auth the quota that clear supersedes for model, keeping newer quota and every non-quota cooldown.
func applyQuotaClear(auth *Auth, model string, clear quotaClear, now time.Time) bool {
	if auth == nil {
		return false
	}
	changed := false
	// Only an operator reset (all) lifts a force cooldown.
	if clear.all.IsZero() && (effectiveCredQuotaForceUntil(auth).After(now) || auth.quotaForceCooldownUntil.After(now)) {
		return false
	}
	if model == "" && auth.Quota.Reason == "credential_quota" && quotaSuperseded(auth.Quota, laterTime(clear.all, clear.credential)) {
		changed = ReleaseCredentialQuota(auth, now)
	}
	if model == "" && !(auth.Quota.Reason == "credential_quota" && auth.Quota.NextRecoverAt.After(now)) {
		// A peer's model record can restore the account wrap without the account record; keep only the model's own layer.
		for _, state := range auth.ModelStates {
			if state != nil && (state.credentialQuotaPropagated || state.Quota.Reason == "credential_quota") && quotaSuperseded(state.Quota, laterTime(clear.all, clear.credential)) {
				releaseModelWrap(state, now)
				state.credentialQuotaPropagated, state.credentialQuotaShadow = false, nil
				updateAggregatedAvailability(auth, now)
				changed = true
			}
		}
	}
	if clear.all.IsZero() {
		return changed
	}
	var stale []string
	for key, state := range auth.ModelStates {
		if state == nil || (model != "" && !sameCanonicalModelKey(key, model)) {
			continue
		}
		own := state
		if auth.Quota.Reason == "credential_quota" && (state.credentialQuotaPropagated || state.Quota.Reason == "credential_quota") {
			own = state.credentialQuotaShadow
		}
		if own != nil && quotaSuperseded(own.Quota, clear.all) {
			stale = append(stale, key)
		}
	}
	switch {
	case len(stale) > 0:
		reset := ResetCredentialQuota(auth, stale, now)
		// Dated from the clear so that every instance serialises the same state.
		for _, key := range reset.Models {
			if state := auth.ModelStates[key]; state != nil {
				state.QuotaResetAt = clear.all
			}
		}
		changed = changed || reset.Account || len(reset.Models) > 0
	case model == "" && len(auth.ModelStates) == 0 && quotaSuperseded(auth.Quota, clear.all):
		reset := ResetCredentialQuota(auth, nil, now)
		changed = changed || reset.Account
	}
	return changed
}

// stampQuotaExceeded records when upstream reported the quota that result just put on auth. Only upstream failures stamp: a restored or re-saved cooldown keeps its original time.
func stampQuotaExceeded(auth *Auth, modelKey string, credentialScope bool, at time.Time) {
	if auth.Quota.Exceeded && (credentialScope || modelKey == "") {
		auth.Quota.ExceededAt = at
	}
	if state := existingModelState(auth, modelKey); state != nil {
		if state.Quota.Exceeded {
			state.Quota.ExceededAt = at
		}
		if shadow := state.credentialQuotaShadow; shadow != nil && shadow.Quota.Exceeded && !credentialScope {
			shadow.Quota.ExceededAt = at
		}
	}
	if !credentialScope {
		return
	}
	for _, state := range auth.ModelStates {
		if state != nil && state.Quota.Exceeded && state.Quota.Reason == "credential_quota" {
			state.Quota.ExceededAt = at
		}
	}
}

// pruneQuotaClearsLocked forgets clears too old to void anything. m.mu must be held.
func (m *Manager) pruneQuotaClearsLocked(now time.Time) {
	for key, clear := range m.quotaClears {
		if clear.expired(now) {
			delete(m.quotaClears, key)
		}
	}
}

// noteQuotaClearLocked records a clear for persistence and sharing. m.mu must be held.
func (m *Manager) noteQuotaClearLocked(authID, model string, clear quotaClear) {
	// A route's state is never shared, so neither are its clears.
	if auth := m.auths[authID]; auth != nil && auth.Attributes[AttributeRouteProvider] == "true" {
		return
	}
	if clear.recorded.IsZero() {
		clear.recorded = time.Now()
	}
	if m.quotaClears == nil {
		m.quotaClears = map[quotaClearKey]quotaClear{}
	}
	key := quotaClearKey{authID, model}
	m.quotaClears[key] = m.quotaClears[key].merge(clear)
}

// noteProvenLocked records that upstream accepted a request for authID sent at startedAt. m.mu must be held.
func (m *Manager) noteProvenLocked(authID, model string, startedAt time.Time) {
	if m.quotaProven == nil {
		m.quotaProven = map[quotaClearKey]time.Time{}
	}
	for _, key := range []quotaClearKey{{authID: authID}, {authID, model}} {
		m.quotaProven[key] = laterTime(m.quotaProven[key], startedAt)
	}
}

// noteDisprovenLocked voids, for every instance, the cooldowns in records that a later success here disproves. A cooldown this instance already holds keeps its normal release rules. It must run before records are restored. m.mu must be held.
func (m *Manager) noteDisprovenLocked(records []CooldownStateRecord, now time.Time) {
	for _, record := range records {
		authID, model := strings.TrimSpace(record.AuthID), strings.TrimSpace(record.Model)
		auth := m.auths[authID]
		account := strings.TrimSpace(record.Quota.Reason) == "credential_quota"
		// A model-less record without credential_quota is only a summary of the model records.
		if auth == nil || !record.NextRetryAfter.After(now) || !record.Quota.Exceeded || model == "" && !account || !record.ForceCooldownUntil.IsZero() || !record.CredQuotaForceCooldownUntil.IsZero() || !record.QuotaForceCooldownUntil.IsZero() {
			continue
		}
		key := quotaClearKey{authID, model}
		if account {
			key.model = ""
		}
		proven := m.quotaProven[key]
		if !quotaSuperseded(record.Quota, proven) {
			continue
		}
		held := auth.Quota
		if !account {
			held = QuotaState{}
			if state := existingModelState(auth, model); state != nil {
				held = state.Quota
			}
		}
		if held.Exceeded && held.ExceededAt.Equal(record.Quota.ExceededAt) {
			continue
		}
		clear := quotaClear{all: proven}
		if account {
			clear = quotaClear{credential: proven}
		}
		m.noteQuotaClearLocked(authID, key.model, clear)
	}
}

// adoptQuotaClearsLocked takes over the clears found in records and applies all clears to the registered auths, returning the ones that changed. m.mu must be held.
func (m *Manager) adoptQuotaClearsLocked(records []CooldownStateRecord, now time.Time) []*Auth {
	for key, clear := range collectQuotaClears(records) {
		if clear.expired(now) {
			continue
		}
		m.noteQuotaClearLocked(key.authID, key.model, clear)
	}
	changed := map[string]*Auth{}
	for key, clear := range m.quotaClears {
		if auth := m.auths[key.authID]; auth != nil && applyQuotaClear(auth, key.model, clear, now) {
			auth.Generation++
			auth.UpdatedAt = now
			changed[auth.ID] = auth
		}
	}
	out := make([]*Auth, 0, len(changed))
	for _, auth := range changed {
		out = append(out, auth.Clone())
	}
	return out
}

// latestQuotaReport is the newest quota observation auth holds.
func latestQuotaReport(auth *Auth) time.Time {
	latest := auth.Quota.ExceededAt
	for _, state := range auth.ModelStates {
		if state != nil {
			latest = laterTime(latest, state.Quota.ExceededAt)
		}
	}
	return latest
}

// afterClearsLocked dates a new quota report after every clear already known for it, so another host's faster clock cannot void it. m.mu must be held.
func (m *Manager) afterClearsLocked(authID, model string, at time.Time) time.Time {
	account := m.quotaClears[quotaClearKey{authID: authID}]
	cleared := laterTime(laterTime(account.all, account.credential), m.quotaClears[quotaClearKey{authID, model}].all)
	if at.After(cleared) {
		return at
	}
	return cleared.Add(time.Nanosecond)
}

// quotaCooling is the pair of quota cooldowns a successful request can end.
type quotaCooling struct{ account, model QuotaState }

func activeQuotaCooling(auth *Auth, modelKey string, now time.Time) quotaCooling {
	var cooling quotaCooling
	if auth.Quota.Exceeded && auth.Quota.NextRecoverAt.After(now) {
		cooling.account = auth.Quota
	}
	if state := existingModelState(auth, modelKey); state != nil && state.Quota.Exceeded && state.Quota.NextRecoverAt.After(now) {
		cooling.model = state.Quota
	}
	return cooling
}

// noteSuccessClearsLocked shares the quota cooldowns that a success ended. The clear is dated when the request started, so a 429 reported while it was running stays. m.mu must be held.
func (m *Manager) noteSuccessClearsLocked(auth *Auth, modelKey string, before quotaCooling, startedAt, now time.Time) bool {
	if startedAt.IsZero() {
		return false
	}
	after := activeQuotaCooling(auth, modelKey, now)
	noted := false
	if before.account.Exceeded && !after.account.Exceeded && before.account.Reason == "credential_quota" && quotaSuperseded(before.account, startedAt) {
		m.noteQuotaClearLocked(auth.ID, "", quotaClear{credential: startedAt})
		noted = true
	}
	if modelKey != "" && !after.model.Exceeded && quotaSuperseded(before.model, startedAt) {
		m.noteQuotaClearLocked(auth.ID, modelKey, quotaClear{all: startedAt})
		noted = true
	}
	return noted
}
