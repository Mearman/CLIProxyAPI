package remotemcp

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/MoeForge/moego/base64"
)

// accountDependent names the built-in servers whose availability Google documents as depending on the account, so that
// they are suggested first when an account is refused a scope without being told which. It is no evidence that one of
// them caused a particular refusal.
var accountDependent = map[string]string{
	// https://developers.google.com/workspace/chat/configure-chat-api
	"chat": "Chat needs a Business or Enterprise Google Workspace account",
	// https://developers.home.google.com/mcp
	"home": "the Home MCP server is in Early Access",
}

var invalidScopes = regexp.MustCompile(`invalid=\[([^\]]*)\]`)

// refusedScopes reads the scopes Google's error page names as invalid, from the page's address or its text. Google
// shows that page after the account is chosen and does not redirect back, so the user has to pass it on.
func refusedScopes(reply string) []string {
	text := reply
	if u, err := url.Parse(strings.TrimSpace(reply)); err == nil {
		if encoded := u.Query().Get("authError"); encoded != "" {
			// The value may use either alphabet, and an unescaped plus arrives as a space.
			encoded = strings.NewReplacer(" ", "-", "+", "-", "/", "_", "=", "").Replace(encoded)
			if decoded, errDecode := base64.RawURLEncoding.DecodeString(encoded); errDecode == nil {
				text = string(decoded)
			}
		}
	}
	var out []string
	for _, match := range invalidScopes.FindAllStringSubmatch(text, -1) {
		for _, scope := range strings.FieldsFunc(match[1], func(r rune) bool { return r == ',' || r == ' ' }) {
			out = append(out, scope)
		}
	}
	return out
}

// isRefusalPage reports whether a pasted line is the authorization server's error page rather than a callback.
func isRefusalPage(line string) bool {
	return strings.Contains(line, "/oauth/error") || strings.Contains(line, "invalid_scope")
}

// Refused explains a consent that ended without a code. reply is the callback's error, or the error page's address or
// text. It names a server as the cause only when the reply lists one of its scopes.
func (c *Consent) Refused(reply string) error {
	if !isRefusalPage(reply) {
		return fmt.Errorf("sign-in refused: %s", reply)
	}
	var requested, named, suspects []string
	refused := refusedScopes(reply)
	for _, s := range c.requested {
		requested = append(requested, s.name)
		if slices.ContainsFunc(s.scopes, func(scope string) bool { return slices.Contains(refused, scope) }) {
			named = append(named, s.name)
		}
		if _, found := accountDependent[s.name]; found {
			suspects = append(suspects, s.name)
		}
	}
	leaveOut, reason := named, "the authorization server names their scopes as invalid for this account"
	if len(named) == 0 {
		leaveOut, reason = suspects, "a guess, since it does not say which scope it refused: their availability depends on the account"
	}
	keep := slices.DeleteFunc(slices.Clone(requested), func(name string) bool { return slices.Contains(leaveOut, name) })
	if len(leaveOut) == 0 || len(keep) == 0 {
		return fmt.Errorf("the account was refused a scope (invalid_scope). Sign in again with fewer of these servers: %s", strings.Join(requested, ", "))
	}
	return errors.New("the account was refused a scope (invalid_scope). Sign in again without " + strings.Join(leaveOut, ", ") +
		" (" + reason + "). Servers to keep: " + strings.Join(keep, ","))
}
