package remotemcp

import (
	"context"
	"fmt"
	"io"

	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/mcpgateway"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

// Check reports, per enabled server, whether the account's token works. Listing tools proves nothing, because servers
// answer tools/list without any token, so it calls one read-only tool that needs no argument.
func Check(ctx context.Context, cfg *config.Config, auth *coreauth.Auth, out io.Writer) {
	g := New(nil, func() *config.SDKConfig { return &cfg.SDKConfig })
	for _, s := range servers(cfg.RemoteMCP) {
		if metadata(auth, "oauth") != s.oauth {
			continue
		}
		_, _ = fmt.Fprintf(out, "%s %s: %s\n", auth.Label, s.name, g.check(ctx, auth, s))
	}
}

func (g *Gateway) check(ctx context.Context, auth *coreauth.Auth, s server) string {
	if !reaches(auth, s) {
		return "not consented"
	}
	token, err := g.token(ctx, auth)
	if err != nil {
		return "FAILED: " + err.Error()
	}
	sess, err := openSession(ctx, g.clientFor(ctx, auth), s.url, token)
	if err != nil {
		return "FAILED: " + err.Error()
	}
	tools, err := sess.tools(ctx)
	if err != nil {
		return "FAILED: " + err.Error()
	}
	name := probeTool(tools)
	if name == "" {
		return "NOT VERIFIED: no read-only tool without required arguments"
	}
	raw, err := sess.call(ctx, name, nil)
	if err != nil {
		return "FAILED calling " + name + ": " + err.Error()
	}
	if reply := ojson.ParseBytes(raw); reply.Get("isError").Bool() {
		return "FAILED calling " + name + ": " + reply.Get("content.0.text").String()
	}
	return "ok (called " + name + ")"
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
