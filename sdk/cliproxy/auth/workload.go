package auth

import (
	"context"
	"path"
	"strings"

	"github.com/MoeForge/moego/ojson"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/usage"
)

func repoLabel(dir string) string {
	if !path.IsAbs(dir) {
		return ""
	}
	components := strings.Split(strings.TrimPrefix(path.Clean(dir), "/"), "/")
	for i, c := range components {
		if c == "Developer" && i+2 < len(components) {
			return usage.WorkloadLabel(components[i+1] + "/" + strings.TrimSuffix(components[i+2], "-worktrees"))
		}
	}
	return usage.WorkloadLabel(path.Base(dir))
}

func withWorkload(ctx context.Context, payload []byte) context.Context {
	w := usage.WorkloadFromContext(ctx)
	if w.Repo != "" {
		return ctx
	}
	if cwd := ojson.GetBytesNoCopy(payload, "cwd").String(); path.IsAbs(cwd) {
		w.Repo = repoLabel(cwd)
	} else {
		w.Repo = inferSessionTarget(payload, repoLabel, "")
	}
	if w.Repo == "" {
		return ctx
	}
	if w.Source == "" {
		w.Source = "body"
	}
	return usage.WithWorkload(ctx, w)
}

func captureWorkload(ctx context.Context, req cliproxyexecutor.Request, opts *cliproxyexecutor.Options) context.Context {
	if opts.Headers != nil {
		opts.Headers = opts.Headers.Clone()
		ctx = usage.TakeWorkload(ctx, opts.Headers)
	}
	workloadPayload := opts.OriginalRequest
	if len(workloadPayload) == 0 {
		workloadPayload = req.Payload
	}
	return withWorkload(ctx, workloadPayload)
}
