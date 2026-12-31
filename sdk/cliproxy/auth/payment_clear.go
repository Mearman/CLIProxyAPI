package auth

import (
	"strings"
	"time"
)

// A new sign-in voids the payment_required cooldowns (402, 403, exhausted credit) recorded against the previous one. It is replicated like a quota clear, so a store shared between instances cannot hand them back.

// MetadataSignedInAt is the auth file field an interactive sign-in sets. A token refresh keeps it, which is how a replaced login is told from a rotated token.
const MetadataSignedInAt = "signed_in_at"

// paymentCooldown is how long a payment_required failure blocks, so a deadline minus this is when it was observed.
const paymentCooldown = 30 * time.Minute

// StampSignIn marks record as a new sign-in. A record with no metadata writes no auth file field to mark.
func StampSignIn(record *Auth) {
	if record != nil && record.Metadata != nil {
		record.Metadata[MetadataSignedInAt] = time.Now().UTC().Format(time.RFC3339Nano)
	}
}

// signedInAgain reports whether incoming carries a different sign-in from existing. A credential with no refresh token cannot rotate, so any change to it is a replacement.
func signedInAgain(existing, incoming *Auth, credChanged bool) bool {
	if at := authMetadataString(incoming, MetadataSignedInAt); at != "" && at != authMetadataString(existing, MetadataSignedInAt) {
		return true
	}
	if !credChanged {
		return false
	}
	for _, key := range []string{"account_uuid", "email"} {
		before, after := authMetadataString(existing, key), authMetadataString(incoming, key)
		if before != "" && after != "" && before != after {
			return true
		}
	}
	return authRefreshToken(existing) == "" && authRefreshToken(incoming) == ""
}

func isPaymentFailure(err *Error, statusMessage string) bool {
	if err == nil {
		return strings.TrimSpace(statusMessage) == "payment_required"
	}
	return !isTOSViolationResultError(err) && cooldownErrorReason(err) == "payment_required"
}

// observedBy reports whether a payment failure holding deadline, last written at updatedAt, predates clearedAt. The earlier of the two readings is used: a longer layer can push the deadline out and a re-save can push updatedAt on.
func observedBy(deadline, updatedAt, clearedAt time.Time) bool {
	observed := updatedAt
	if !deadline.IsZero() && (observed.IsZero() || deadline.Add(-paymentCooldown).Before(observed)) {
		observed = deadline.Add(-paymentCooldown)
	}
	return !clearedAt.IsZero() && !observed.After(clearedAt)
}

// survivingDeadline is the latest of the deadlines that a payment failure observed by clearedAt cannot account for.
func survivingDeadline(clearedAt, now time.Time, quota QuotaState, force time.Time, others ...time.Time) time.Time {
	var next time.Time
	if quota.Exceeded && quota.NextRecoverAt.After(now) {
		next = quota.NextRecoverAt
	}
	next = laterTime(next, force)
	for _, until := range others {
		if until.After(clearedAt.Add(paymentCooldown)) {
			next = laterTime(next, until)
		}
	}
	if !next.After(now) {
		return time.Time{}
	}
	return next
}

// clearModelPayment strips the payment layer from state, whether it is the latest error or one a later 429 has overwritten and only NonQuota still names.
func clearModelPayment(state *ModelState, clearedAt, now time.Time) bool {
	if state == nil || state.Status == StatusDisabled || state.forceCooldownUntil.After(now) {
		return false
	}
	latest := isPaymentFailure(state.LastError, state.StatusMessage) && observedBy(state.NextRetryAfter, state.UpdatedAt, clearedAt)
	beneath := state.NonQuota != nil && state.NonQuota.Error != nil && isPaymentFailure(state.NonQuota.Error, "") && !state.NonQuota.At.After(clearedAt)
	if !latest && !beneath {
		return false
	}
	next := survivingDeadline(clearedAt, now, state.Quota, time.Time{}, state.nonQuotaCooldownUntil, state.nonCapacityCooldownUntil, state.nonAuthNonQuotaCooldownUntil, state.nonAuthNonCapacityCooldownUntil)
	for _, until := range []*time.Time{&state.nonQuotaCooldownUntil, &state.nonCapacityCooldownUntil, &state.nonAuthNonQuotaCooldownUntil, &state.nonAuthNonCapacityCooldownUntil} {
		if !until.After(clearedAt.Add(paymentCooldown)) {
			*until = time.Time{}
		}
	}
	state.NonQuota = nil
	if latest {
		state.LastError, state.StatusMessage = nil, ""
	}
	state.NextRetryAfter = next
	state.Unavailable = !next.IsZero()
	state.Status = StatusActive
	if state.Unavailable {
		state.Status = StatusError
		if latest {
			state.StatusMessage = state.Quota.Reason
		}
	}
	return true
}

// applyPaymentClear removes from auth the payment_required cooldowns observed by clearedAt, keeping quota, force and longer cooldowns.
func applyPaymentClear(auth *Auth, clearedAt, now time.Time) bool {
	if auth == nil || clearedAt.IsZero() || auth.Disabled || auth.Status == StatusDisabled {
		return false
	}
	changed := false
	for _, state := range auth.ModelStates {
		if state == nil {
			continue
		}
		if shadow := state.credentialQuotaShadow; shadow != nil && clearModelPayment(shadow, clearedAt, now) {
			changed = true
		}
		if clearModelPayment(state, clearedAt, now) {
			changed = true
		}
	}
	if isPaymentFailure(auth.nonAuthCredentialLastError, "") && observedBy(auth.nonAuthCredentialRetryAfter, auth.UpdatedAt, clearedAt) {
		auth.nonAuthCredentialLastError = nil
		auth.credentialRetryAfter, auth.nonAuthCredentialRetryAfter, auth.nonAuthCredentialRebindUntil = time.Time{}, time.Time{}, time.Time{}
		changed = true
	}
	if isPaymentFailure(auth.LastError, auth.StatusMessage) && !effectiveAuthForceUntil(auth).After(now) && observedBy(auth.NextRetryAfter, auth.UpdatedAt, clearedAt) {
		auth.LastError, auth.StatusMessage, auth.Status = nil, "", StatusActive
		auth.NextRetryAfter = survivingDeadline(clearedAt, now, auth.Quota, time.Time{}, auth.nonQuotaCooldownUntil)
		auth.Unavailable = !auth.NextRetryAfter.IsZero()
		if !auth.nonQuotaCooldownUntil.After(clearedAt.Add(paymentCooldown)) {
			auth.nonQuotaCooldownUntil = time.Time{}
		}
		changed = true
	}
	if changed {
		updateAggregatedAvailability(auth, now)
	}
	return changed
}

// voidPayment removes from record the payment_required cooldown that clearedAt voids, in both its layers. A record with nothing left comes back with no retry deadline.
func voidPayment(record CooldownStateRecord, clearedAt, now time.Time) CooldownStateRecord {
	if clearedAt.IsZero() {
		return record
	}
	if record.IndependentState != nil {
		layer := record.IndependentState.cloneShallow()
		layer.forceCooldownUntil = record.IndependentForceCooldownUntil
		layer.nonQuotaCooldownUntil, layer.nonCapacityCooldownUntil = record.IndependentNonQuotaCooldownUntil, record.IndependentNonCapacityCooldownUntil
		layer.nonAuthNonQuotaCooldownUntil, layer.nonAuthNonCapacityCooldownUntil = record.IndependentNonAuthNonQuotaCooldownUntil, record.IndependentNonAuthNonCapacityCooldownUntil
		if clearModelPayment(layer, clearedAt, now) {
			record.IndependentNonQuotaCooldownUntil, record.IndependentNonCapacityCooldownUntil = layer.nonQuotaCooldownUntil, layer.nonCapacityCooldownUntil
			record.IndependentNonAuthNonQuotaCooldownUntil, record.IndependentNonAuthNonCapacityCooldownUntil = layer.nonAuthNonQuotaCooldownUntil, layer.nonAuthNonCapacityCooldownUntil
			record.IndependentState = layer
			if layer.NextRetryAfter.IsZero() {
				record.IndependentState = nil
			}
		}
	}
	observedAt := record.ModelExecutedAt
	if observedAt.IsZero() {
		observedAt = record.UpdatedAt
	}
	if isPaymentFailure(record.NonAuthCredentialLastError, "") && observedBy(record.NonAuthCredentialRetryAfter, observedAt, clearedAt) {
		record.NonAuthCredentialLastError = nil
		record.CredentialRetryAfter, record.NonAuthCredentialRetryAfter, record.NonAuthCredentialRebindUntil = time.Time{}, time.Time{}, time.Time{}
	}
	own := &ModelState{
		StatusMessage: record.Reason, LastError: record.LastError, UpdatedAt: observedAt, NextRetryAfter: record.NextRetryAfter, Quota: record.Quota, NonQuota: record.NonQuota,
		forceCooldownUntil:    record.ForceCooldownUntil,
		nonQuotaCooldownUntil: record.NonQuotaCooldownUntil, nonCapacityCooldownUntil: record.NonCapacityCooldownUntil,
		nonAuthNonQuotaCooldownUntil: record.NonAuthNonQuotaCooldownUntil, nonAuthNonCapacityCooldownUntil: record.NonAuthNonCapacityCooldownUntil,
	}
	if !clearModelPayment(own, clearedAt, now) {
		return record
	}
	record.NextRetryAfter, record.LastError, record.NonQuota = own.NextRetryAfter, own.LastError, own.NonQuota
	record.NonQuotaCooldownUntil, record.NonCapacityCooldownUntil = own.nonQuotaCooldownUntil, own.nonCapacityCooldownUntil
	record.NonAuthNonQuotaCooldownUntil, record.NonAuthNonCapacityCooldownUntil = own.nonAuthNonQuotaCooldownUntil, own.nonAuthNonCapacityCooldownUntil
	if record.LastError == nil {
		record.Reason = ""
		if record.Quota.Exceeded {
			record.Reason = record.Quota.Reason
		}
	}
	return record
}
