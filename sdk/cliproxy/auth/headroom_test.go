package auth

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/quota"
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
	for account, used := range map[string]float64{"a": 80, "b": 20} {
		h.Add(now, true, quota.Sample{Account: account, Observed: now, Reset: now.Add(time.Hour), Kind: "session", Used: used})
	}
	auths := []*Auth{{ID: "a"}, {ID: "b"}}
	if best := rankedPool(&h, auths, "model", now); len(best) != 1 || best[0].ID != "b" {
		t.Fatal(best)
	}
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
