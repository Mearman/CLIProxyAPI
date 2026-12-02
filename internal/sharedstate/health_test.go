package sharedstate

import (
	"context"
	"strings"
	"testing"
	"time"

	coreusage "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/usage"
	log "github.com/sirupsen/logrus"
)

type healthFixture struct {
	t      *testing.T
	remote *fakeRemote
	clock  time.Time
}

func newHealthFixture(t *testing.T) *healthFixture {
	return &healthFixture{t: t, remote: newFakeRemote(), clock: time.Date(2026, 12, 2, 8, 0, 0, 0, time.UTC)}
}

func (f *healthFixture) store(host string) *HealthStore {
	f.t.Helper()
	s, err := NewHealthStore(HealthConfig{Host: host, BinaryVersion: "8.1.11-test", Remote: f.remote, Now: func() time.Time { return f.clock }})
	if err != nil {
		f.t.Fatalf("NewHealthStore() error = %v", err)
	}
	return s
}

func (f *healthFixture) advance(d time.Duration) { f.clock = f.clock.Add(d) }

func (f *healthFixture) stored(host string) Health {
	f.t.Helper()
	all, err := ListHealth(context.Background(), f.remote)
	if err != nil {
		f.t.Fatalf("ListHealth() error = %v", err)
	}
	for _, record := range all {
		if record.Host == host {
			return record
		}
	}
	f.t.Fatalf("no health record stored for %s", host)
	return Health{}
}

func errorEntry(message string) *log.Entry {
	return &log.Entry{Level: log.ErrorLevel, Message: message}
}

func TestSyncUploadsTheStartTimeVersionAndHostBeforeAnythingHappens(t *testing.T) {
	f := newHealthFixture(t)
	s := f.store("host-a")
	if err := s.Sync(context.Background()); err != nil {
		t.Fatalf("Sync() error = %v", err)
	}
	got := f.stored("host-a")
	if got.BinaryVersion != "8.1.11-test" || !got.StartedAt.Equal(f.clock) || got.ErrorCount != 0 || got.LastSuccessAt != nil || got.LastErrorAt != nil {
		t.Fatalf("stored record = %+v, want a fresh record with the start time and binary version", got)
	}
}

func TestTheRecordTracksTheLastSuccessfulRequestAndTheErrorLogLines(t *testing.T) {
	f := newHealthFixture(t)
	s := f.store("host-a")
	f.advance(time.Minute)
	s.HandleUsage(context.Background(), coreusage.Record{RequestedAt: f.clock})
	f.advance(time.Minute)
	s.HandleUsage(context.Background(), coreusage.Record{RequestedAt: f.clock, Failed: true})
	if err := s.Fire(errorEntry("upstream refused")); err != nil {
		t.Fatal(err)
	}
	failedAt := f.clock
	if err := s.Sync(context.Background()); err != nil {
		t.Fatalf("Sync() error = %v", err)
	}
	got := f.stored("host-a")
	if got.LastSuccessAt == nil || !got.LastSuccessAt.Equal(f.clock.Add(-time.Minute)) {
		t.Fatalf("last success = %v, want the time of the request that did not fail", got.LastSuccessAt)
	}
	if got.LastErrorAt == nil || !got.LastErrorAt.Equal(failedAt) || got.LastError != "upstream refused" || got.ErrorCount != 1 {
		t.Fatalf("stored record = %+v, want the error line noted once", got)
	}
}

func TestOnlyErrorLevelLinesAreCounted(t *testing.T) {
	s := newHealthFixture(t).store("host-a")
	levels := map[log.Level]bool{}
	for _, level := range s.Levels() {
		levels[level] = true
	}
	for _, want := range []log.Level{log.ErrorLevel, log.FatalLevel, log.PanicLevel} {
		if !levels[want] {
			t.Fatalf("level %v is not noted", want)
		}
	}
	for _, not := range []log.Level{log.WarnLevel, log.InfoLevel, log.DebugLevel} {
		if levels[not] {
			t.Fatalf("level %v is noted, want errors only", not)
		}
	}
}

func TestTheLastErrorTextIsTrimmedToItsBoundOnACharacterBoundary(t *testing.T) {
	f := newHealthFixture(t)
	s := f.store("host-a")
	// One byte of prefix puts every two-byte character on an odd offset, so the byte limit falls in the middle of one.
	if err := s.Fire(errorEntry("x" + strings.Repeat("é", MaxErrorBytes))); err != nil {
		t.Fatal(err)
	}
	if err := s.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	got := f.stored("host-a").LastError
	if len(got) > MaxErrorBytes || len(got) < MaxErrorBytes-1 || strings.ContainsRune(got, '�') {
		t.Fatalf("stored %d bytes of error text (%q), want at most %d without a split character", len(got), got[:10], MaxErrorBytes)
	}
}

func TestAnUnchangedRecordIsNotRewritten(t *testing.T) {
	f := newHealthFixture(t)
	s := f.store("host-a")
	for i := 0; i < 3; i++ {
		if err := s.Sync(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if got := f.remote.version[HealthKeyPrefix+"/host-a.json"]; got != 1 {
		t.Fatalf("the record was written %d times, want once", got)
	}
	if err := s.Fire(errorEntry("something broke")); err != nil {
		t.Fatal(err)
	}
	if err := s.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := f.remote.version[HealthKeyPrefix+"/host-a.json"]; got != 2 {
		t.Fatalf("the record was written %d times after one change, want twice", got)
	}
}

func TestAnOutageKeepsTheNewestRecordPendingAndCatchesUp(t *testing.T) {
	f := newHealthFixture(t)
	s := f.store("host-a")
	f.remote.setDown(true)
	_ = s.Fire(errorEntry("first"))
	if err := s.Sync(context.Background()); err == nil {
		t.Fatal("Sync() during an outage error = nil, want the upload error")
	}
	_ = s.Fire(errorEntry("second"))
	f.remote.setDown(false)
	if err := s.Sync(context.Background()); err != nil {
		t.Fatalf("Sync() after the outage error = %v", err)
	}
	got := f.stored("host-a")
	if got.ErrorCount != 2 || got.LastError != "second" {
		t.Fatalf("stored record = %+v, want the newest state with both errors counted", got)
	}
}

func TestARestartReplacesTheRecordWithAFreshOne(t *testing.T) {
	f := newHealthFixture(t)
	first := f.store("host-a")
	_ = first.Fire(errorEntry("before the restart"))
	if err := first.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	f.advance(time.Hour)
	if err := f.store("host-a").Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	got := f.stored("host-a")
	if got.ErrorCount != 0 || got.LastError != "" || !got.StartedAt.Equal(f.clock) {
		t.Fatalf("stored record = %+v, want a record of the new run only", got)
	}
}

func TestNoteingARequestOrAnErrorNeverContactsTheStore(t *testing.T) {
	f := newHealthFixture(t)
	s := f.store("host-a")
	for i := 0; i < 20; i++ {
		s.HandleUsage(context.Background(), coreusage.Record{RequestedAt: f.clock})
		_ = s.Fire(errorEntry("an error"))
	}
	if calls := f.remote.callCount(); calls != 0 {
		t.Fatalf("the store was contacted %d times, want none", calls)
	}
}

func TestListHealthReadsEveryHostsRecordInHostOrder(t *testing.T) {
	f := newHealthFixture(t)
	for _, host := range []string{"host-b", "host-a"} {
		if err := f.store(host).Sync(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	all, err := ListHealth(context.Background(), f.remote)
	if err != nil {
		t.Fatalf("ListHealth() error = %v", err)
	}
	if len(all) != 2 || all[0].Host != "host-a" || all[1].Host != "host-b" {
		t.Fatalf("records = %+v, want host-a then host-b", all)
	}
}

func TestRunSyncsOnEveryTickAndOnceMoreWhenItStops(t *testing.T) {
	f := newHealthFixture(t)
	s := f.store("host-a")
	ticks := make(chan time.Time)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.Run(ctx, ticks)
	}()
	_ = s.Fire(errorEntry("one"))
	ticks <- time.Time{}
	_ = s.Fire(errorEntry("two"))
	cancel()
	<-done
	if got := f.stored("host-a"); got.ErrorCount != 2 {
		t.Fatalf("stored record = %+v, want both errors counted by the final sync", got)
	}
}

func TestNewHealthStoreRefusesAHostNameThatIsNotAKeySegment(t *testing.T) {
	f := newHealthFixture(t)
	for _, host := range []string{"", "..", "a/b"} {
		if _, err := NewHealthStore(HealthConfig{Host: host, Remote: f.remote}); err == nil {
			t.Fatalf("NewHealthStore() with host %q error = nil, want a refusal", host)
		}
	}
}
