package sharedstate

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	coreusage "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/usage"
	log "github.com/sirupsen/logrus"
)

// testSyncInterval is the tick period the fixture tells the store it is synced at.
const testSyncInterval = time.Minute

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
	s, err := NewHealthStore(HealthConfig{Host: host, BinaryVersion: "8.1.11-test", Remote: f.remote, SyncInterval: testSyncInterval, Now: func() time.Time { return f.clock }})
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
		if _, err := NewHealthStore(HealthConfig{Host: host, Remote: f.remote, SyncInterval: testSyncInterval}); err == nil {
			t.Fatalf("NewHealthStore() with host %q error = nil, want a refusal", host)
		}
	}
}

func (f *healthFixture) writes(host string) int {
	f.t.Helper()
	f.remote.mu.Lock()
	defer f.remote.mu.Unlock()
	return f.remote.version[healthKey(host)]
}

func (f *healthFixture) sync(s *HealthStore) {
	f.t.Helper()
	if err := s.Sync(context.Background()); err != nil {
		f.t.Fatalf("Sync() error = %v", err)
	}
}

func TestEveryWriteCarriesTheHeartbeatTimeAndTheLongestGapToTheNext(t *testing.T) {
	f := newHealthFixture(t)
	s := f.store("host-a")
	f.sync(s)
	got := f.stored("host-a")
	if got.Version != 6 {
		t.Fatalf("record version = %d, want 6", got.Version)
	}
	if got.HeartbeatAt == nil || !got.HeartbeatAt.Equal(f.clock) {
		t.Fatalf("heartbeat = %v, want the time of the write %v", got.HeartbeatAt, f.clock)
	}
	if want := int64((HeartbeatInterval + testSyncInterval) / time.Second); got.HeartbeatEverySeconds != want {
		t.Fatalf("heartbeat bound = %ds, want the interval plus one sync tick, %ds", got.HeartbeatEverySeconds, want)
	}
}

func TestAnUnchangedRecordIsRewrittenOnlyOnceTheHeartbeatIntervalHasPassed(t *testing.T) {
	f := newHealthFixture(t)
	s := f.store("host-a")
	f.sync(s)
	since := time.Duration(0)
	for since+testSyncInterval < HeartbeatInterval {
		f.advance(testSyncInterval)
		since += testSyncInterval
		f.sync(s)
	}
	if got := f.writes("host-a"); got != 1 {
		t.Fatalf("the unchanged record was written %d times within one heartbeat interval, want once", got)
	}
	f.advance(HeartbeatInterval - since)
	f.sync(s)
	if got := f.writes("host-a"); got != 2 {
		t.Fatalf("the unchanged record was written %d times after the heartbeat interval, want twice", got)
	}
	if got := f.stored("host-a"); got.HeartbeatAt == nil || !got.HeartbeatAt.Equal(f.clock) {
		t.Fatalf("heartbeat = %v, want the time of the second write %v", got.HeartbeatAt, f.clock)
	}
}

func TestAChangeWithinTheIntervalIsWrittenAtOnceAndRestartsTheHeartbeat(t *testing.T) {
	f := newHealthFixture(t)
	s := f.store("host-a")
	f.sync(s)
	f.advance(HeartbeatInterval / 2)
	_ = s.Fire(errorEntry("something broke"))
	f.sync(s)
	changedAt := f.clock
	if got := f.stored("host-a"); f.writes("host-a") != 2 || got.HeartbeatAt == nil || !got.HeartbeatAt.Equal(changedAt) {
		t.Fatalf("writes = %d, heartbeat = %v, want the change written with its own heartbeat %v", f.writes("host-a"), got.HeartbeatAt, changedAt)
	}
	f.advance(HeartbeatInterval - time.Second)
	f.sync(s)
	if got := f.writes("host-a"); got != 2 {
		t.Fatalf("the record was written %d times before a full interval after the change, want twice", got)
	}
}

func TestAHeartbeatThatFailsToUploadCarriesTheTimeOfTheWriteThatSucceeds(t *testing.T) {
	f := newHealthFixture(t)
	s := f.store("host-a")
	f.sync(s)
	f.advance(HeartbeatInterval)
	f.remote.setDown(true)
	if err := s.Sync(context.Background()); err == nil {
		t.Fatal("Sync() during an outage error = nil, want the upload error")
	}
	f.remote.setDown(false)
	f.advance(testSyncInterval)
	f.sync(s)
	if got := f.stored("host-a"); got.HeartbeatAt == nil || !got.HeartbeatAt.Equal(f.clock) {
		t.Fatalf("heartbeat = %v, want the time of the write after the outage %v", got.HeartbeatAt, f.clock)
	}
}

func TestAFailedRequestIsNotedApartFromTheLastSuccess(t *testing.T) {
	f := newHealthFixture(t)
	s := f.store("host-a")
	f.advance(time.Minute)
	s.HandleUsage(context.Background(), coreusage.Record{RequestedAt: f.clock, Failed: true})
	f.sync(s)
	got := f.stored("host-a")
	if got.LastSuccessAt != nil || got.LastFailureAt == nil || !got.LastFailureAt.Equal(f.clock) {
		t.Fatalf("stored record = %+v, want the failed request noted as a failure and no success", got)
	}
}

func TestTheRecordSaysWhenACatalogIsOnAFallback(t *testing.T) {
	f := newHealthFixture(t)
	states := map[string]registry.CatalogState{"models": {Origin: registry.CatalogOriginEmbedded, Degraded: true}, "codex": {Origin: registry.CatalogOriginFetched}}
	s, err := NewHealthStore(HealthConfig{Host: "host-a", Remote: f.remote, SyncInterval: testSyncInterval, Now: func() time.Time { return f.clock }, Catalogs: func() map[string]registry.CatalogState { return states }})
	if err != nil {
		t.Fatalf("NewHealthStore() error = %v", err)
	}
	f.sync(s)
	f.sync(s)
	if got := f.stored("host-a"); !got.CatalogsDegraded || got.Catalogs["models"] != states["models"] || f.writes("host-a") != 1 {
		t.Fatalf("record = %+v after %d writes, want the degraded catalog written once", got, f.writes("host-a"))
	}
	states = map[string]registry.CatalogState{"models": {Origin: registry.CatalogOriginFetched}}
	f.sync(s)
	if got := f.stored("host-a"); got.CatalogsDegraded || f.writes("host-a") != 2 {
		t.Fatalf("record = %+v, want the recovery written at once", got)
	}
}

func TestTheRecordCountsRecentUnknownModelRefusalsAndClearsThem(t *testing.T) {
	f := newHealthFixture(t)
	var refusals registry.UnknownModelLog
	s, err := NewHealthStore(HealthConfig{Host: "host-a", Remote: f.remote, SyncInterval: testSyncInterval, Now: func() time.Time { return f.clock }, UnknownModels: refusals.Recent})
	if err != nil {
		t.Fatalf("NewHealthStore() error = %v", err)
	}
	refusals.Note("older-model", f.clock)
	f.advance(time.Minute)
	refusals.Note("new-model", f.clock)
	f.sync(s)
	if got := f.stored("host-a"); got.RecentUnknownModelRefusals != 2 || got.LastUnknownModel != "new-model" || got.LastUnknownModelAt == nil || !got.LastUnknownModelAt.Equal(f.clock) {
		t.Fatalf("record = %+v, want two refusals, the latest new-model", got)
	}
	f.advance(registry.UnknownModelWindow - time.Minute)
	f.sync(s)
	if got := f.stored("host-a"); got.RecentUnknownModelRefusals != 1 {
		t.Fatalf("refusals = %d, want only the one still inside the window", got.RecentUnknownModelRefusals)
	}
	f.advance(time.Minute)
	f.sync(s)
	if got := f.stored("host-a"); got.RecentUnknownModelRefusals != 0 || got.LastUnknownModel != "" || got.LastUnknownModelAt != nil {
		t.Fatalf("record = %+v, want a recovered host to clear", got)
	}
}

func TestNewHealthStoreRefusesANonPositiveSyncInterval(t *testing.T) {
	f := newHealthFixture(t)
	for _, interval := range []time.Duration{0, -time.Second} {
		if _, err := NewHealthStore(HealthConfig{Host: "host-a", Remote: f.remote, SyncInterval: interval}); err == nil {
			t.Fatalf("NewHealthStore() with sync interval %v error = nil, want a refusal", interval)
		}
	}
}

func TestTheRecordCarriesTheSessionRoutingCounts(t *testing.T) {
	f := newHealthFixture(t)
	router := cliproxyauth.NewSessionRouter(func() time.Time { return f.clock })
	s, err := NewHealthStore(HealthConfig{Host: "host-a", BinaryVersion: "8.1.11-test", Remote: f.remote, SyncInterval: testSyncInterval, Now: func() time.Time { return f.clock }, Router: router})
	if err != nil {
		t.Fatalf("NewHealthStore() error = %v", err)
	}
	router.Note("s1", cliproxyauth.SessionRouteRouted)
	router.Note("s2", cliproxyauth.SessionRouteUnrouted)
	router.Note("s3", cliproxyauth.SessionRouteUnrouted)
	router.Note("s4", cliproxyauth.SessionRouteUnserved)
	if err = s.Sync(context.Background()); err != nil {
		t.Fatalf("Sync() error = %v", err)
	}
	got := f.stored("host-a")
	if got.Version != 6 || got.RoutedSessions != 1 || got.UnroutedSessions != 2 || got.UnservedSessions != 1 {
		t.Fatalf("record = version %d, routed %d, unrouted %d, unserved %d; want 6, 1, 2, 1", got.Version, got.RoutedSessions, got.UnroutedSessions, got.UnservedSessions)
	}
	// A new count is a change, written at once.
	router.Note("s5", cliproxyauth.SessionRouteUnrouted)
	f.advance(time.Minute)
	if err = s.Sync(context.Background()); err != nil {
		t.Fatalf("Sync() error = %v", err)
	}
	if got = f.stored("host-a"); got.UnroutedSessions != 3 {
		t.Fatalf("unrouted after a new session = %d, want 3", got.UnroutedSessions)
	}
}

func TestTheSnapshotCarriesInFlightCountsAndTheZoneOffset(t *testing.T) {
	health, err := NewHealthStore(HealthConfig{Host: "h", Remote: newFakeRemote(), SyncInterval: time.Second,
		Now:      func() time.Time { return time.Date(2026, 1, 1, 0, 0, 0, 0, time.FixedZone("x", 3600)) },
		InFlight: func() *InFlight { return &InFlight{Total: 2, ByProvider: map[string]int64{"claude": 2}} },
	})
	if err != nil {
		t.Fatal(err)
	}
	got := health.Snapshot()
	if got.InFlight == nil || got.InFlight.Total != 2 || got.UTCOffsetSeconds == nil || *got.UTCOffsetSeconds != 3600 {
		t.Fatalf("snapshot = %+v", got)
	}
}
