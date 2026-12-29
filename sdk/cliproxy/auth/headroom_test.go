package auth

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/quota"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/usage"
)

func TestBorrowBoundaries(t *testing.T) {
	p := config.BorrowPolicy{Enabled: true, Owner: "proxy", Projects: []string{"alpha"}, ClientProjects: map[string]string{"trusted": "alpha"}, Reserve: 20, Ceiling: 45}
	ctx := usage.WithAPIKey(context.Background(), "trusted")
	windows := []quota.Window{{Kind: "session", Used: 44}, {Kind: "weekly", Remaining: 41, Forecast: 20, Evidence: true}}
	if !canBorrow(ctx, p, windows) {
		t.Fatal("eligible")
	}
	if canBorrow(usage.WithWorkload(context.Background(), usage.Workload{Project: "alpha"}), p, windows) || canBorrow(ctx, p, windows[1:]) {
		t.Fatal("unauthorised or missing evidence")
	}
	windows[0].Used = 45
	if canBorrow(ctx, p, windows) {
		t.Fatal("at ceiling")
	}
	windows[0].Used = 40
	windows[1].Remaining = 40
	if canBorrow(ctx, p, windows) {
		t.Fatal("at reserve")
	}
	windows[1].Remaining = 60
	p.Owner = "instance"
	if canBorrow(ctx, p, windows) {
		t.Fatal("wrong owner")
	}
	p.Owner = "proxy"
	p.Enabled = false
	if canBorrow(ctx, p, windows) {
		t.Fatal("disabled")
	}
}

func TestTrendSelectionHonoursBindings(t *testing.T) {
	now := time.Now()
	var h quota.History
	observe := func(at time.Time, a, b float64) {
		for account, used := range map[string]float64{"a": a, "b": b} {
			for _, kind := range []string{"weekly", "session"} {
				h.Add(at, true, quota.Sample{Account: account, Observed: at, Reset: now.Add(time.Hour), Kind: kind, Used: used})
			}
		}
	}
	observe(now.Add(-time.Minute), 80, 20)
	auths := []*Auth{{ID: "a"}, {ID: "b"}}
	selector := NewSessionAffinitySelector(&RoundRobinSelector{})
	ctx := context.WithValue(context.Background(), trendKey{}, &h)
	pick := func(suffix, want string) {
		payload := []byte(fmt.Sprintf(`{"metadata":{"user_id":"user_xxx_account__session_ac980658-63bd-4fb3-97ba-8da64cb1e34%s"}}`, suffix))
		got, err := selector.Pick(ctx, "claude", "model", cliproxyexecutor.Options{OriginalRequest: payload}, auths)
		if err != nil || got == nil || got.ID != want {
			t.Fatalf("session %s: got %v, %v, want %s", suffix, got, err, want)
		}
	}
	pick("4", "b")
	observe(now, 80, 95)
	pick("4", "b")
	pick("5", "a")
}

func TestBorrowConfigRequiresOneOwner(t *testing.T) {
	const document = `routing:
  force-model-prefix: true
  session-affinity: true
  reserves:
    client:
      dedicated_for: team
      borrow_policy:
        enabled: true
        projects: [alpha]
        client_projects: {trusted: alpha}
        reserve_7d_percent: 20
        ceiling_5h_percent: 45
        owner: %s
access:
  prefix-client-keys:
    client: [owner-key]
`
	for _, owner := range []string{"proxy", "instance"} {
		cfg, err := config.ParseConfigBytes([]byte(fmt.Sprintf(document, owner)))
		if owner == "proxy" {
			if err != nil || !cfg.Routing.Reserves["client"].BorrowPolicy.Enabled {
				t.Fatal(err)
			}
		} else if err == nil {
			t.Fatal("accepted duplicate authority")
		}
	}
}

func TestBorrowerCannotAddressAnOwnerOrImpersonateAnotherProject(t *testing.T) {
	manager := NewManager(nil, nil, nil)
	cfg := &config.Config{}
	cfg.PrefixClientKeys = map[string][]string{"private": {"owner"}}
	cfg.ForceModelPrefix = true
	cfg.Routing.SessionAffinity = true
	cfg.Routing.Reserves = map[string]config.Reserve{"private": {DedicatedFor: "team", BorrowPolicy: config.BorrowPolicy{
		Owner: "proxy", Enabled: true, Projects: []string{"project"}, ClientProjects: map[string]string{"borrower": "project"}, Reserve: 20, Ceiling: 45,
	}}}
	manager.SetConfig(cfg)
	a := &Auth{ID: "reserve", Provider: "claude", Prefix: "private"}
	now := time.Now()
	for _, kind := range []string{"weekly", "session"} {
		for _, when := range []time.Time{now.Add(-time.Hour), now} {
			manager.History.Add(now, true, quota.Sample{Account: a.ID, Kind: kind, Used: 10, Observed: when, Reset: now.Add(time.Hour)})
		}
	}
	opts := cliproxyexecutor.Options{}
	borrower := usage.WithAPIKey(context.Background(), "borrower")
	if manager.ClientMayUseModel(borrower, "private/model") || manager.selectionEligibility(borrower, opts).allows(a, "private/model") {
		t.Fatal("borrower may address owner directly")
	}
	if !manager.selectionEligibility(borrower, opts).allows(a, "model") {
		t.Fatal("permitted borrower refused")
	}
	mapped := manager.captureWorkload(borrower, cliproxyexecutor.Request{}, &opts)
	if w := usage.WorkloadFromContext(mapped); w.Project != "project" || w.Source != "client-key" {
		t.Fatal(w)
	}
	for _, ctx := range []context.Context{
		usage.WithWorkload(borrower, usage.Workload{Project: "another"}),
		usage.WithWorkload(usage.WithAPIKey(context.Background(), "unknown"), usage.Workload{Project: "project"}),
	} {
		if manager.selectionEligibility(ctx, opts).allows(a, "model") {
			t.Fatal("accepted a spoofed workload")
		}
	}
	if !manager.selectionEligibility(usage.WithAPIKey(context.Background(), "owner"), opts).allows(a, "private/model") {
		t.Fatal("owner refused")
	}
}
