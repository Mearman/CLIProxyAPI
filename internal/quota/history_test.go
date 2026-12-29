package quota

import (
	"net/http"
	"strconv"
	"testing"
	"time"
)

func TestWindowRates(t *testing.T) {
	now := time.Date(2026, 1, 2, 12, 0, 0, 0, time.UTC)
	s := Sample{Account: "a", Kind: "session", Observed: now, Reset: now.Add(time.Hour), Used: 30}
	old := s
	old.Observed = now.Add(-time.Hour)
	old.Used = 10
	prev := old
	prev.Observed = now.Add(-2 * time.Hour)
	prev.Reset = old.Observed
	prev.Used = 4
	var h History
	h.Add(now, true, s, old, prev, s)
	w := h.Windows("a", "", now)
	if len(w) != 1 || w[0].Burn != 20 || w[0].Week != 20 || Score(w) != 50 || len(h.Local(now)) != 3 {
		t.Fatal(w)
	}
	if len(h.Windows("a", "", now.Add(FreshFor+time.Second))) != 0 {
		t.Fatal("stale")
	}
}
func TestSignals(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	reset := now.Add(time.Hour)
	for _, tc := range []struct{ name, used, reset string }{
		{"Anthropic-Ratelimit-Unified-5h-", "0.4", "Reset"},
		{"X-Codex-Primary-", "40", "Reset-At"},
	} {
		key := "Used-Percent"
		if tc.used == "0.4" {
			key = "Utilization"
		}
		data := Passive(Sample{Observed: now}, map[string]string{http.CanonicalHeaderKey(tc.name + key): tc.used, http.CanonicalHeaderKey(tc.name + tc.reset): strconv.FormatInt(reset.Unix(), 10)})
		if len(data) != 1 || data[0].Used != 40 || !data[0].Reset.Equal(reset) {
			t.Fatal(data)
		}
	}
	for provider, body := range map[string]string{"claude": `{"five_hour":{"utilization":40,"resets_at":"2026-01-01T01:00:00Z"}}`, "codex": `{"rate_limit":{"primary_window":{"used_percent":40,"reset_at":1767229200}}}`} {
		data := Active(Sample{Provider: provider}, []byte(body))
		if len(data) != 1 || data[0].Used != 40 || data[0].Kind != "session" {
			t.Fatal(data)
		}
	}
}

func TestWindowRatesExpireWithoutSync(t *testing.T) {
	now := time.Date(2026, 1, 2, 12, 0, 0, 0, time.UTC)
	var h History
	observe := func(account string, at time.Time, local bool) {
		h.Add(at, local, Sample{Account: account, Kind: "weekly", Observed: at, Reset: at.Add(week), Used: 10})
	}
	observe("retired", now, true)
	observe("remote", now, false)
	observe("active", now.Add(time.Hour), true)
	// The standalone gateway never calls Local to publish a batch.
	observe("active", now.Add(week+time.Hour), true)
	if len(h.data) != 1 || len(h.local) != 2 || h.local[0].Account != "active" {
		t.Fatalf("retained %d series and %d local observations", len(h.data), len(h.local))
	}
}
