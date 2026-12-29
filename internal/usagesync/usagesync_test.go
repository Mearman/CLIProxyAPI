package usagesync

import (
	"context"
	"errors"
	"sort"
	"sync"
	"testing"
	"time"

	coreusage "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/usage"
)

// memorySink is an object store whose availability a test controls.
type memorySink struct {
	mu      sync.Mutex
	down    bool
	objects map[string][]byte
	puts    int
	onPut   chan struct{}
}

func newMemorySink() *memorySink { return &memorySink{objects: map[string][]byte{}} }

func (m *memorySink) PutUsageBatch(_ context.Context, key string, data []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.puts++
	if m.down {
		return errors.New("store unreachable")
	}
	m.objects[key] = append([]byte(nil), data...)
	if m.onPut != nil {
		select {
		case m.onPut <- struct{}{}:
		default:
		}
	}
	return nil
}

func (m *memorySink) setDown(down bool) {
	m.mu.Lock()
	m.down = down
	m.mu.Unlock()
}

func (m *memorySink) requestIDs(t *testing.T) []string {
	t.Helper()
	m.mu.Lock()
	defer m.mu.Unlock()
	var ids []string
	for _, data := range m.objects {
		records, err := Decode(data)
		if err != nil {
			t.Fatalf("Decode() error = %v", err)
		}
		for _, record := range records {
			ids = append(ids, record.Model)
		}
	}
	sort.Strings(ids)
	return ids
}

func fixedClock() func() time.Time {
	var tick int64
	return func() time.Time {
		tick++
		return time.Unix(1_700_000_000, 0).Add(time.Duration(tick) * time.Second)
	}
}

func newSyncer(t *testing.T, dir string, sink Sink) *Syncer {
	t.Helper()
	s, err := New(Config{Dir: dir, Host: "host-a", Sink: sink, MaxBatchRecords: 2, Now: fixedClock()})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	return s
}

func record(model string) coreusage.Record {
	return coreusage.Record{
		Provider:    "claude",
		Model:       model,
		AuthID:      "login-1",
		RequestedAt: time.Unix(1_700_000_000, 0),
		Detail:      coreusage.Detail{InputTokens: 10, OutputTokens: 5, TotalTokens: 15},
	}
}

func TestFlushSurvivesStoreOutageAndKeepsBatchKeys(t *testing.T) {
	sink := newMemorySink()
	s := newSyncer(t, t.TempDir(), sink)
	for _, model := range []string{"m1", "m2", "m3"} {
		s.HandleUsage(context.Background(), record(model))
	}

	sink.setDown(true)
	if err := s.Flush(context.Background()); err == nil {
		t.Fatal("Flush() error = nil, want the store outage reported")
	}
	if got := sink.requestIDs(t); len(got) != 0 {
		t.Fatalf("stored %v during the outage, want nothing", got)
	}

	sink.setDown(false)
	if err := s.Flush(context.Background()); err != nil {
		t.Fatalf("Flush() after recovery error = %v", err)
	}
	if got := sink.requestIDs(t); len(got) != 3 || got[0] != "m1" || got[1] != "m2" || got[2] != "m3" {
		t.Fatalf("stored %v, want m1 m2 m3 exactly once", got)
	}
	if err := s.Flush(context.Background()); err != nil {
		t.Fatalf("Flush() with nothing pending error = %v", err)
	}
	if len(sink.objects) != 2 {
		t.Fatalf("stored %d batches, want 2 (two records then one)", len(sink.objects))
	}
}

func TestRestartDuringOutageLosesAndRepeatsNothing(t *testing.T) {
	dir := t.TempDir()
	sink := newMemorySink()
	sink.setDown(true)

	first := newSyncer(t, dir, sink)
	for _, model := range []string{"m1", "m2", "m3"} {
		first.HandleUsage(context.Background(), record(model))
	}
	_ = first.Flush(context.Background())
	first.HandleUsage(context.Background(), record("m4"))
	// The process stops here with a sealed batch awaiting upload and one record in the journal.

	second := newSyncer(t, dir, sink)
	second.HandleUsage(context.Background(), record("m5"))
	sink.setDown(false)
	if err := second.Flush(context.Background()); err != nil {
		t.Fatalf("Flush() after restart error = %v", err)
	}
	want := []string{"m1", "m2", "m3", "m4", "m5"}
	got := sink.requestIDs(t)
	if len(got) != len(want) {
		t.Fatalf("stored %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("stored %v, want %v", got, want)
		}
	}
}

func TestBatchUploadedTwiceReplacesTheObject(t *testing.T) {
	dir := t.TempDir()
	sink := newMemorySink()
	s := newSyncer(t, dir, sink)
	s.HandleUsage(context.Background(), record("m1"))
	s.HandleUsage(context.Background(), record("m2"))

	// A crash between a successful upload and the local delete leaves the batch on disk; the next run uploads it again.
	if err := s.Flush(context.Background()); err != nil {
		t.Fatalf("Flush() error = %v", err)
	}
	var key string
	var body []byte
	for k, v := range sink.objects {
		key, body = k, v
	}
	if err := sink.PutUsageBatch(context.Background(), key, body); err != nil {
		t.Fatalf("PutUsageBatch() error = %v", err)
	}
	if got := sink.requestIDs(t); len(got) != 2 {
		t.Fatalf("stored %v after a repeated upload, want 2 records", got)
	}
}

func TestHandleUsageNeverWaitsOnTheStore(t *testing.T) {
	sink := newMemorySink()
	s := newSyncer(t, t.TempDir(), sink)
	sink.setDown(true)

	s.HandleUsage(context.Background(), record("m1"))
	s.HandleUsage(context.Background(), record("m2"))
	s.HandleUsage(context.Background(), record("m3"))

	if sink.puts != 0 {
		t.Fatalf("the store was called %d times while handling requests, want 0", sink.puts)
	}
}

func TestRunFlushesOnEachTickAndOnceMoreAtShutdown(t *testing.T) {
	sink := newMemorySink()
	sink.onPut = make(chan struct{}, 8)
	s := newSyncer(t, t.TempDir(), sink)

	ctx, cancel := context.WithCancel(context.Background())
	ticks := make(chan time.Time)
	done := make(chan struct{})
	go func() { s.Run(ctx, ticks); close(done) }()

	s.HandleUsage(context.Background(), record("m1"))
	ticks <- time.Time{}
	<-sink.onPut

	s.HandleUsage(context.Background(), record("m2"))
	cancel()
	<-done

	if got := sink.requestIDs(t); len(got) != 2 {
		t.Fatalf("stored %v, want m1 from the tick and m2 from the final flush", got)
	}
}

func TestNewRejectsAnUnusableHost(t *testing.T) {
	for _, host := range []string{"", "a/b"} {
		if _, err := New(Config{Dir: t.TempDir(), Host: host, Sink: newMemorySink()}); err == nil {
			t.Fatalf("New() with host %q error = nil, want a rejection", host)
		}
	}
}

func TestWorkloadSurvivesJournalRoundTrip(t *testing.T) {
	sink := newMemorySink()
	syncer := newSyncer(t, t.TempDir(), sink)
	labelled := record("labelled")
	labelled.SessionID = "session"
	labelled.Repo = "org/repo"
	labelled.Project = "team"
	labelled.AttributionSource = "client-key"
	syncer.HandleUsage(context.Background(), labelled)
	syncer.HandleUsage(context.Background(), record("legacy"))
	if err := syncer.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(sink.objects) != 1 {
		t.Fatal("expected one sealed batch")
	}
	for _, data := range sink.objects {
		rows, err := Decode(data)
		if err != nil || len(rows) != 2 {
			t.Fatal(err, len(rows))
		}
		if rows[0].SessionID != "session" || rows[0].Repo != "org/repo" || rows[0].Project != "team" || rows[0].AttributionSource != "client-key" || rows[1].Project != "" || rows[1].SessionID != "" || rows[1].Repo != "" {
			t.Fatal(rows)
		}
	}
}
