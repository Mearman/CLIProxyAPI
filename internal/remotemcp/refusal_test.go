package remotemcp

import (
	"net/url"
	"strings"
	"testing"

	"github.com/MoeForge/moego/base64"
)

func TestRefusalNamesOnlyTheServersItHasEvidenceFor(t *testing.T) {
	c := &Consent{requested: []server{{name: "chat", scopes: []string{"c"}}, {name: "drive", scopes: []string{"d"}}, {name: "gmail", scopes: []string{"g"}}}}
	page := "https://accounts.google.com/signin/oauth/error/v2?authError=" + url.QueryEscape(base64.RawURLEncoding.EncodeToString([]byte("\n\x0einvalid_scope\x12 Some requested scopes were invalid. {valid=[openid], invalid=[d]}")))
	for reply, want := range map[string][]string{
		page:            {"without drive (", "names their scopes", "keep: chat,gmail"},
		"invalid_scope": {"without chat (", "a guess", "keep: drive,gmail"},
		"access_denied": {"sign-in refused: access_denied"},
	} {
		got := c.Refused(reply).Error()
		for _, part := range want {
			if !strings.Contains(got, part) {
				t.Errorf("%.40s: %q lacks %q", reply, got, part)
			}
		}
	}
}
