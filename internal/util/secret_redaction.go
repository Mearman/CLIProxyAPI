package util

import (
	"github.com/MoeForge/moego/regexp"
)

var (
	googleAccessTokenSecretRe  = regexp.MustCompile(`\bya29\.[A-Za-z0-9._-]+`)
	googleRefreshTokenSecretRe = regexp.MustCompile(`\b1//[A-Za-z0-9._-]+`)
	apiKeySecretRe             = regexp.MustCompile(`\bsk-[A-Za-z0-9._-]{16,}`)
	// Match query-delimited, JSON-escaped (\u0026 / \u003f), start-of-string,
	// whitespace-delimited, or punctuation-delimited plt=* values while keeping
	// already-redacted [REDACTED]/[redacted] placeholders idempotent.
	appealPLTSecretRe = regexp.MustCompile(`(?i)(^|[?&\s"'(=,:;\[]|\\u0026|\\u003f)plt=(?:\[redacted\]|[^\s&"'<>\\,;)}\]])+`)
)

// RedactCredentialSecrets replaces bare Google OAuth access/refresh tokens
// (ya29.*, 1//*), sk-* API keys, and query or standalone plt=* values with
// [REDACTED] while preserving surrounding text and JSON syntax.
func RedactCredentialSecrets(s string) string {
	return RedactCredentialSecretsWith(s, "[REDACTED]", "[REDACTED]")
}

// RedactCredentialSecretsWith replaces bare credential tokens with
// tokenReplacement and query or standalone plt=* values with pltReplacement.
func RedactCredentialSecretsWith(s, tokenReplacement, pltReplacement string) string {
	if s == "" {
		return s
	}
	s = appealPLTSecretRe.ReplaceAllString(s, "${1}plt="+pltReplacement)
	s = googleAccessTokenSecretRe.ReplaceAllString(s, tokenReplacement)
	s = googleRefreshTokenSecretRe.ReplaceAllString(s, tokenReplacement)
	s = apiKeySecretRe.ReplaceAllString(s, tokenReplacement)
	return s
}

var (
	logURLUserinfoRe   = regexp.MustCompile(`(?i)([a-z][a-z0-9+.-]*://)[^/\s"']+@`)
	logAssignmentRe    = regexp.MustCompile(`(?i)((?:access[\s_-]*token|refresh[\s_-]*token|id[\s_-]*token|api[\s_-]*key|client[\s_-]*secret|private[\s_-]*key|authorization|password|cookie|secret|token)\\?["']?\s*[:=]\s*)(?:(?:bearer|basic)\s+[^\s,;"']+|\\?"[^"\\]*\\?"|'[^']*'|[^\s,;&}\]"']+)`)
	logSchemeRe        = regexp.MustCompile(`(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}`)
	logQueryKeyRe      = regexp.MustCompile(`(?i)([?&](?:key|code)=)[^\s&"']+`)
	logPrefixedTokenRe = regexp.MustCompile(`\b(?:gh[oprsu]_[A-Za-z0-9]{8,}|github_pat_[A-Za-z0-9_]{8,}|xai-[A-Za-z0-9_-]{8,}|AIza[A-Za-z0-9_-]{20,}|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,})`)
	logEmailRe         = regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`)
)

// RedactLogText removes credentials and account email addresses, which credential ids carry, from free-form log text before it is served to another reader.
func RedactLogText(s string) string {
	const redacted = "[redacted]"
	s = logURLUserinfoRe.ReplaceAllString(s, "${1}"+redacted+"@")
	s = logSchemeRe.ReplaceAllString(s, "${1} "+redacted)
	s = logAssignmentRe.ReplaceAllString(s, "${1}"+redacted)
	s = logQueryKeyRe.ReplaceAllString(s, "${1}"+redacted)
	s = logPrefixedTokenRe.ReplaceAllString(s, redacted)
	s = logEmailRe.ReplaceAllString(s, redacted)
	return RedactCredentialSecretsWith(s, redacted, redacted)
}
