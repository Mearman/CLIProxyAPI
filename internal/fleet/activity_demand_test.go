package fleet

import (
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/usagesync"
)

func TestFleetDemandUsesLabelledRequests(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 15, 0, 0, time.UTC)
	tally := newTally(now)
	for i, age := range []time.Duration{0, time.Hour, 24 * time.Hour, 7 * 24 * time.Hour} {
		r := usagesync.Record{RequestedAt: now.Add(-age), AuthID: "a", Repo: "one", Project: "alpha", TotalTokens: 10}
		if i == 1 {
			r.Repo = "two"
		}
		tally.add(r, time.Hour)
	}
	result := tally.usage()
	d := result.ByProject["alpha"].Demand
	if d.Recent != 10 || d.Day != 20 || d.Week != 30 || d.Hour[12] != 20 || d.Weekday[now.Weekday()] != 20 || result.ByRepo["two"].Demand.Day != 10 || result.ByAuthID["a"].Demand.Week != 30 {
		t.Fatal(result)
	}
}
