package remotemcp

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"

	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/mcpgateway"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

// Check reports, per enabled server, whether the account's token works. Listing tools proves nothing, because servers
// answer tools/list without any token, so it calls one read-only tool that needs no argument.
func Check(ctx context.Context, cfg *config.Config, auth *coreauth.Auth, out io.Writer) {
	for _, result := range CheckServers(ctx, cfg, auth) {
		_, _ = fmt.Fprintf(out, "%s %s: %s\n", auth.Label, result.Server, result.Result)
	}
}

// ServerCheck is what one server answered to one account.
type ServerCheck struct {
	Server string `json:"server"`
	Result string `json:"result"`
}

// CheckServers runs Check for every enabled server of the account's authorization server, in name order.
func CheckServers(ctx context.Context, cfg *config.Config, auth *coreauth.Auth) []ServerCheck {
	g := New(nil, func() *config.SDKConfig { return &cfg.SDKConfig })
	out := []ServerCheck{}
	for _, s := range servers(cfg.RemoteMCP) {
		if metadata(auth, "oauth") != s.oauth {
			continue
		}
		out = append(out, ServerCheck{Server: s.name, Result: g.check(ctx, auth, s)})
	}
	return out
}

func (g *Gateway) check(ctx context.Context, auth *coreauth.Auth, s server) string {
	if !covers(auth, s) {
		return "not consented"
	}
	token, err := g.token(ctx, auth)
	if err != nil {
		return "FAILED: " + err.Error()
	}
	sess, err := openSession(ctx, g.clientFor(ctx, auth), s.url, token)
	if err != nil {
		return failed("", err)
	}
	tools, err := sess.tools(ctx)
	if err != nil {
		return failed("", err)
	}
	name := probeTool(tools)
	if name == "" {
		return "NOT VERIFIED: no read-only tool without required arguments"
	}
	raw, err := sess.call(ctx, name, nil)
	if err != nil {
		return failed(" calling "+name, err)
	}
	if reply := ojson.ParseBytes(raw); reply.Get("isError").Bool() {
		return "FAILED calling " + name + ": " + oneLine(reply.Get("content.0.text").String(), token)
	}
	return "ok (called " + name + ")"
}

// failed reports a server's answer to a token the authorization server has just issued, so a 401 is the server
// refusing the account and not a lapsed sign-in.
func failed(during string, err error) string {
	var refused *statusError
	if errors.As(err, &refused) && refused.status == http.StatusUnauthorized {
		return "FAILED" + during + ": calls are refused for this account: " + err.Error()
	}
	return "FAILED" + during + ": " + err.Error()
}

func probeTool(tools []mcpgateway.Tool) string {
	for _, entry := range tools {
		var annotations struct {
			ReadOnly bool `json:"readOnlyHint"`
		}
		var schema struct {
			Required []string `json:"required"`
		}
		if json.Unmarshal(entry.Annotations, &annotations) == nil && annotations.ReadOnly &&
			json.Unmarshal(entry.InputSchema, &schema) == nil && len(schema.Required) == 0 {
			return entry.Name
		}
	}
	return ""
}
