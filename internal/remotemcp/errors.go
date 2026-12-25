package remotemcp

import (
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/MoeForge/moego/ojson"
)

// maxErrorText bounds what of a server's own words an error repeats.
const maxErrorText = 300

var authenticateError = regexp.MustCompile(`\berror="?([A-Za-z_]+)`)

// statusError is a server's refusal of a request. It carries the status, the WWW-Authenticate error and the body's
// error text, never the body itself, which can be a whole tool list.
type statusError struct {
	method    string
	status    int
	authError string
	detail    string
}

func (e *statusError) Error() string {
	message := fmt.Sprintf("MCP %s: HTTP %d", e.method, e.status)
	if e.authError != "" {
		message += " " + e.authError
	}
	if e.detail != "" {
		message += ": " + e.detail
	}
	return message
}

// oneLine collapses a server's text to one bounded line with the access token removed.
func oneLine(text, token string) string {
	if token != "" {
		text = strings.ReplaceAll(text, token, "[redacted]")
	}
	text = strings.Join(strings.Fields(text), " ")
	if len(text) <= maxErrorText {
		return text
	}
	cut := maxErrorText
	for cut > 0 && !utf8.RuneStart(text[cut]) {
		cut--
	}
	return text[:cut] + "..."
}

// refusal reads a non-success response. The error text is a JSON-RPC or Google API error.message, the error result of a
// tool call, or a body that is not JSON.
func refusal(method string, resp *http.Response, token string) *statusError {
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	out := &statusError{method: method, status: resp.StatusCode}
	if match := authenticateError.FindStringSubmatch(resp.Header.Get("Www-Authenticate")); match != nil {
		out.authError = match[1]
	}
	parsed := ojson.ParseBytes(body)
	text := parsed.Get("error.message").String()
	if text == "" && parsed.Get("result.isError").Bool() {
		text = parsed.Get("result.content.0.text").String()
	}
	if trimmed := strings.TrimSpace(string(body)); text == "" && trimmed != "" && trimmed[0] != '{' && trimmed[0] != '[' {
		text = trimmed
	}
	out.detail = oneLine(text, token)
	return out
}
