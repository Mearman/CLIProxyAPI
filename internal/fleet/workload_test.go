package fleet

import (
	"github.com/router-for-me/CLIProxyAPI/v8/internal/usagesync"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/usage"
	"testing"
	"time"
)

func TestActivityWorkloads(t *testing.T) {
	tally := newTally(time.Now())
	record := usagesync.FromUsage(usage.Record{SessionID: "s", AuthID: "a", Repo: "org/repo", Project: "project", AttributionSource: "header"})
	if record.SessionID != "s" || record.AttributionSource != "header" {
		t.Fatal(record)
	}
	tally.add(record, time.Hour)
	tally.add(usagesync.Record{}, time.Hour)
	got := tally.usage()
	if got.ByAuthID["a"].Requests != 1 || got.ByRepo["org/repo"].Requests != 1 || got.ByProject["project"].Requests != 1 || got.ByRepo[""].Requests != 1 || got.Totals.Requests != 2 {
		t.Fatal(got)
	}
}
