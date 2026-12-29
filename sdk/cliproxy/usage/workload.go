package usage

import (
	"context"
	"net/http"
	"strings"
)

// Workload identifies a request for reporting. Client labels are never authorisation.
type Workload struct{ Repo, Project, Source string }
type workloadKey struct{}

// WithWorkload carries the labels independently of the HTTP request lifetime.
func WithWorkload(ctx context.Context, w Workload) context.Context {
	return context.WithValue(ctx, workloadKey{}, w)
}

// WorkloadFromContext returns the labels captured before forwarding.
func WorkloadFromContext(ctx context.Context) Workload {
	if ctx == nil {
		return Workload{}
	}
	w, _ := ctx.Value(workloadKey{}).(Workload)
	return w
}

// WorkloadLabel accepts a bounded slug or owner/repository and rejects absolute paths.
func WorkloadLabel(s string) string {
	if len(s) > 128 || strings.Count(s, "/") > 1 {
		return ""
	}
	for _, part := range strings.Split(s, "/") {
		if part == "" || part == "." || part == ".." {
			return ""
		}
		for _, c := range part {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("._-", c)) {
				return ""
			}
		}
	}
	return s
}

// TakeWorkload strips the reserved header namespace even on malformed or duplicate input.
func TakeWorkload(ctx context.Context, h http.Header) context.Context {
	w := WorkloadFromContext(ctx)
	var projects, repos []string
	for key, values := range h {
		name := strings.ToLower(key)
		if !strings.HasPrefix(name, "x-workload-") {
			continue
		}
		delete(h, key)
		switch name {
		case "x-workload-project":
			projects = append(projects, values...)
		case "x-workload-repo":
			repos = append(repos, values...)
		}
	}
	if len(projects) == 1 {
		w.Project = WorkloadLabel(projects[0])
	}
	if len(repos) == 1 {
		w.Repo = WorkloadLabel(repos[0])
	}
	if len(projects) != 1 && len(repos) != 1 {
		return ctx
	}
	if w.Repo != "" || w.Project != "" {
		w.Source = "header"
		return WithWorkload(ctx, w)
	}
	return ctx
}
