package claudeconnectors

import (
	"net/http"
	"testing"
)

func TestOnlyAnExplicitOffDeclinesInjectedTools(t *testing.T) {
	for value, want := range map[string]bool{"": false, "on": false, "off": true} {
		header := make(http.Header)
		header.Set("x-cliproxy-connector-tools", value)
		if got := DeclinesInjectedTools(header); got != want {
			t.Errorf("%q declined=%v, want %v", value, got, want)
		}
	}
}
