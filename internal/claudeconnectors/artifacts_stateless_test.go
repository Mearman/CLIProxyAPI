package claudeconnectors

import (
	"context"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/MoeForge/moego/json"
)

// teamGate emulates the Artifacts MCP server as a Team organisation sees it, as captured from Claude Code
// 2.1.354: the stateless 2026-07-28 protocol only (no initialize handshake, protocol and client metadata in
// params._meta of every request), served to a claude-code user agent of at least 2.1.334 and answered with a
// bare 404 otherwise.
func teamGate(t *testing.T) roundTrip {
	t.Helper()
	agent := regexp.MustCompile(`^claude-code/(\d+)\.(\d+)\.(\d+) \(sdk-cli\)$`)
	reply := func(status int, payload string) *http.Response {
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(payload)), Header: make(http.Header)}
	}
	return func(r *http.Request) (*http.Response, error) {
		parts := agent.FindStringSubmatch(r.Header.Get("User-Agent"))
		if parts == nil {
			return reply(http.StatusNotFound, "not found\n"), nil
		}
		patch, _ := strconv.Atoi(parts[3])
		if parts[1] != "2" || parts[2] != "1" || patch < 334 {
			return reply(http.StatusNotFound, "not found\n"), nil
		}
		var call struct {
			Method string `json:"method"`
			Params struct {
				Name string `json:"name"`
				Meta struct {
					Protocol string `json:"io.modelcontextprotocol/protocolVersion"`
					Client   struct {
						Name string `json:"name"`
					} `json:"io.modelcontextprotocol/clientInfo"`
				} `json:"_meta"`
			} `json:"params"`
		}
		if err := json.NewDecoder(r.Body).Decode(&call); err != nil {
			return nil, err
		}
		if call.Method == "initialize" || call.Method == "notifications/initialized" {
			return reply(http.StatusNotFound, "not found\n"), nil
		}
		if r.Header.Get("Mcp-Protocol-Version") != "2026-07-28" || call.Params.Meta.Protocol != "2026-07-28" || call.Params.Meta.Client.Name == "" {
			return reply(http.StatusBadRequest, ""), nil
		}
		if r.Header.Get("Mcp-Method") != call.Method || r.Header.Get("Mcp-Session-Id") != "" {
			t.Errorf("stateless request carried the wrong routing headers for %s", call.Method)
		}
		switch call.Method {
		case "tools/list":
			return reply(http.StatusOK, `{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"get_artifact","inputSchema":{"type":"object"}}]}}`), nil
		case "tools/call":
			if r.Header.Get("Mcp-Name") != call.Params.Name {
				t.Error("Artifact call omitted the MCP tool name")
			}
			// Content written from outside the organisation is served only to a client that declares a
			// release able to open it, in x-frame-client-version; the user agent does not count.
			if r.Header.Get("X-Frame-Client-Version") != "2.1.354" {
				return reply(http.StatusOK, `{"jsonrpc":"2.0","id":1,"result":{"isError":true,"content":[{"type":"text","text":"HTTP 403: content written from outside your organization"}]}}`), nil
			}
			return reply(http.StatusOK, `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"served"}]}}`), nil
		}
		return reply(http.StatusBadRequest, ""), nil
	}
}

func TestArtifactsSpeakTheStatelessProtocolTheTeamOrganisationServes(t *testing.T) {
	client := &http.Client{Transport: teamGate(t)}
	ctx := context.Background()
	s := session{endpoint: artifactsURL}
	entries, err := s.tools(ctx, client, "team-token")
	if err != nil || len(entries) != 1 || entries[0].Name != "get_artifact" {
		t.Fatalf("a Team organisation could not list the Artifact tools: %v %v", entries, err)
	}
	raw, _, err := s.request(ctx, client, "team-token", "tools/call", map[string]any{"name": "get_artifact", "arguments": map[string]any{"slug": "x"}})
	if err != nil || !strings.Contains(string(raw), "served") {
		t.Fatalf("a Team organisation could not call an Artifact tool: %s %v", raw, err)
	}
}
