package fleet

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MoeForge/moego/base64"
	"github.com/MoeForge/moego/json"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/logsync"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/sharedstate"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/usagesync"
	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	coreusage "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/usage"
)

type memoryStore struct {
	mu      sync.Mutex
	objects map[string][]byte
	lists   int
	logGets int
	// failGet and failList make that many reads fail.
	failGet  int
	failList int
}

func newMemoryStore() *memoryStore { return &memoryStore{objects: map[string][]byte{}} }

func (m *memoryStore) put(key string, data []byte) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.objects[key] = data
}

func (m *memoryStore) PutUsageBatch(_ context.Context, key string, data []byte) error {
	m.put(key, data)
	return nil
}

func (m *memoryStore) PutLogBatch(_ context.Context, key string, data []byte) error {
	m.put(key, data)
	return nil
}

func (m *memoryStore) GetShared(_ context.Context, key string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if strings.HasPrefix(key, "logs/") {
		m.logGets++
	}
	if m.failGet > 0 && strings.HasPrefix(key, "logs/") {
		m.failGet--
		return nil, errors.New("unavailable")
	}
	data, ok := m.objects[key]
	if !ok {
		return nil, os.ErrNotExist
	}
	return data, nil
}

func (m *memoryStore) ListSharedAfter(_ context.Context, prefix, startAfter string) ([]sharedstate.Object, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.lists++
	if m.failList > 0 && strings.HasPrefix(prefix, "logs/") {
		m.failList--
		return nil, errors.New("unavailable")
	}
	var out []sharedstate.Object
	for key, data := range m.objects {
		if strings.HasPrefix(key, prefix) && key > startAfter {
			out = append(out, sharedstate.Object{Key: key, ETag: string(data)})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out, nil
}

func (m *memoryStore) ListSharedDirs(_ context.Context, prefix string) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	seen := map[string]bool{}
	for key := range m.objects {
		if rest, ok := strings.CutPrefix(key, prefix); ok {
			if name, _, isDir := strings.Cut(rest, "/"); isDir {
				seen[name] = true
			}
		}
	}
	var out []string
	for name := range seen {
		out = append(out, name)
	}
	return out, nil
}

var testNow = time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)

type clock struct{ now time.Time }

func (c *clock) Now() time.Time { return c.now }

func newService(store Store, local *Local, at *clock) *Service {
	return NewService(Config{Store: store, Local: local, Host: "self", Version: "v-test", Now: at.Now})
}

func usageRecord(at time.Time, provider, model string) coreusage.Record {
	return coreusage.Record{RequestedAt: at, Provider: provider, Model: model, Detail: coreusage.Detail{InputTokens: 2, TotalTokens: 3}}
}

func putUsage(t *testing.T, store *memoryStore, host string, sealed time.Time, records ...coreusage.Record) {
	t.Helper()
	var data []byte
	for _, record := range records {
		line, err := json.Marshal(usagesync.FromUsage(record))
		if err != nil {
			t.Fatal(err)
		}
		data = append(append(data, line...), '\n')
	}
	store.put("usage/"+host+"/"+batchTimeName(sealed)+"-000001.jsonl", data)
}

func putLog(t *testing.T, store *memoryStore, host string, sealed time.Time, text string) {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write([]byte(text)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	store.put("logs/"+host+"/"+batchTimeName(sealed)+"-000001.log.gz", buf.Bytes())
}

func logLine(at time.Time, message string) string {
	return "[" + at.Format(logTimeLayout) + "] [--------] [info ] " + message + "\n"
}

func messages(logs Logs) []string {
	var out []string
	for _, entry := range logs.Entries {
		_, message, _ := strings.Cut(entry.Line, "[info ] ")
		out = append(out, entry.Host+":"+message)
	}
	return out
}

func expect(t *testing.T, got []string, want ...string) {
	t.Helper()
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestInstancesOverlayLiveStateOnTheStore(t *testing.T) {
	store := newMemoryStore()
	stale := `{"version":6,"host":"self","binary_version":"old","in_flight":{"total":9,"by_provider":{}}}`
	peer := `{"version":6,"host":"peer","binary_version":"p","routed_sessions":4,"in_flight":{"total":2,"by_provider":{"claude":2}}}`
	store.put("health/self.json", []byte(stale))
	store.put("health/peer.json", []byte(peer))
	local := &Local{}
	local.BindInFlight(func() cliproxyauth.InFlightSnapshot {
		return cliproxyauth.InFlightSnapshot{InFlight: 1, ByProvider: map[string]int64{"codex": 1}}
	})
	got, err := newService(store, local, &clock{testNow}).Instances(context.Background())
	if err != nil || len(got.Instances) != 2 {
		t.Fatalf("instances = %+v, %v", got, err)
	}
	other, own := got.Instances[0], got.Instances[1]
	if other.Source != SourceStore || other.InFlight.Total != 2 || other.SessionCounts.Routed != 4 {
		t.Fatalf("peer = %+v", other)
	}
	if own.Source != SourceLive || own.InFlight.Total != 1 || own.Version != "v-test" {
		t.Fatalf("self = %+v", own)
	}
}

func TestActivityUnifiedAndPerInstance(t *testing.T) {
	store := newMemoryStore()
	hourAgo := testNow.Add(-time.Hour)
	putUsage(t, store, "peer", hourAgo, usageRecord(hourAgo, "claude", "a"), usageRecord(testNow.Add(-30*time.Hour), "claude", "a"))
	putUsage(t, store, "self", hourAgo, usageRecord(hourAgo, "codex", "b"))
	service := newService(store, nil, &clock{testNow})

	all, err := service.Activity(context.Background(), "", 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if all.Totals.Requests != 2 || len(all.Instances) != 2 || len(all.Models) != 2 || len(all.Buckets) != 1 {
		t.Fatalf("all = %+v", all)
	}
	one, err := service.Activity(context.Background(), "peer", 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if one.Totals.Requests != 1 || len(one.Instances) != 1 || one.Instances[0].Source != SourceStore {
		t.Fatalf("peer = %+v", one)
	}
}

// A batch uploaded between reading the local data and listing the store is counted once, as is one still awaiting upload that the store already holds.
func TestActivityMergesUnsyncedUsageOnce(t *testing.T) {
	store := newMemoryStore()
	at := &clock{testNow}
	syncer, err := usagesync.New(usagesync.Config{Dir: t.TempDir(), Host: "self", Sink: store, Now: at.Now})
	if err != nil {
		t.Fatal(err)
	}
	syncer.HandleUsage(context.Background(), usageRecord(testNow.Add(-time.Minute), "claude", "a"))
	local := &Local{}
	local.SetUsage(func() (usagesync.Unsynced, error) {
		unsynced, errRead := syncer.Unsynced()
		at.now = at.now.Add(time.Second)
		if errFlush := syncer.Flush(context.Background()); errFlush != nil {
			t.Fatal(errFlush)
		}
		return unsynced, errRead
	})
	got, err := newService(store, local, at).Activity(context.Background(), "self", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if got.Totals.Requests != 1 || got.Instances[0].Source != SourceLive {
		t.Fatalf("activity = %+v", got)
	}
}

func TestListingsAreCachedForTheTTL(t *testing.T) {
	store := newMemoryStore()
	at := &clock{testNow}
	service := newService(store, nil, at)
	query := func() int {
		if _, err := service.Activity(context.Background(), "peer", time.Hour); err != nil {
			t.Fatal(err)
		}
		return store.lists
	}
	if query() != 1 || query() != 1 {
		t.Fatalf("listings within the TTL = %d", store.lists)
	}
	at.now = at.now.Add(CacheTTL)
	if query() != 2 {
		t.Fatalf("listings after the TTL = %d", store.lists)
	}
}

type logFixture struct {
	store  *memoryStore
	at     *clock
	dir    string
	syncer *logsync.Syncer
	local  *Local
}

func newLogFixture(t *testing.T) logFixture {
	t.Helper()
	f := logFixture{store: newMemoryStore(), at: &clock{testNow}, dir: t.TempDir(), local: &Local{}}
	syncer, err := logsync.New(logsync.Config{LogDir: f.dir, Dir: t.TempDir(), Host: "self", Sink: f.store, Now: f.at.Now})
	if err != nil {
		t.Fatal(err)
	}
	f.syncer = syncer
	f.local.SetLogs(syncer.Unsynced)
	return f
}

func (f logFixture) write(t *testing.T, text string) {
	t.Helper()
	file, err := os.OpenFile(filepath.Join(f.dir, "main.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	if _, err = file.WriteString(text); err != nil {
		t.Fatal(err)
	}
}

func (f logFixture) query(t *testing.T, service *Service, query LogQuery) Logs {
	t.Helper()
	if query.Window == 0 {
		query.Window = time.Hour
	}
	if query.Limit == 0 {
		query.Limit = 100
	}
	got, err := service.Logs(context.Background(), query)
	if err != nil || len(got.Errors) > 0 {
		t.Fatalf("logs: %v %v", err, got.Errors)
	}
	return got
}

// The local zone is what the running instance writes its log in.
func localLine(at time.Time, message string) string { return logLine(at.In(time.Local), message) }

func TestLogsMergeLiveAndStoredAndKeepTheCursorAcrossUpload(t *testing.T) {
	f := newLogFixture(t)
	second := testNow.Add(-time.Minute)
	f.write(t, localLine(second, "same")+localLine(second, "same")+localLine(second, "third"))
	service := newService(f.store, f.local, f.at)

	first := f.query(t, service, LogQuery{Limit: 2})
	expect(t, messages(first), "self:same", "self:same")
	if !first.HasMore || first.Entries[0].Source != SourceLive {
		t.Fatalf("first page = %+v", first)
	}
	f.at.now = f.at.now.Add(time.Second)
	if err := f.syncer.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	f.write(t, localLine(second.Add(time.Second), "new")+"  continued\n")
	next := f.query(t, service, LogQuery{After: first.NextCursor})
	expect(t, messages(next), "self:third", "self:new\n  continued")
	if next.Entries[0].Source != SourceStore || next.Entries[1].Source != SourceLive {
		t.Fatalf("sources = %+v", next.Entries)
	}
	empty := f.query(t, service, LogQuery{After: next.NextCursor})
	if len(empty.Entries) != 0 || empty.NextCursor == "" || empty.HasMore {
		t.Fatalf("poll = %+v", empty)
	}
}

func TestLogsReturnLateRemoteBatchesAndOrderAcrossZones(t *testing.T) {
	store := newMemoryStore()
	at := &clock{testNow}
	// One host writes two hours ahead of UTC, the other in UTC.
	store.put("health/ahead.json", []byte(`{"version":6,"utc_offset_seconds":7200}`))
	store.put("health/utc.json", []byte(`{"version":6,"utc_offset_seconds":0}`))
	putLog(t, store, "ahead", testNow, logLine(testNow.Add(-10*time.Minute+2*time.Hour), "first"))
	putLog(t, store, "utc", testNow, logLine(testNow.Add(-5*time.Minute), "second"))
	service := newService(store, nil, at)
	f := logFixture{}
	page := f.query(t, service, LogQuery{})
	expect(t, messages(page), "ahead:first", "utc:second")

	putLog(t, store, "ahead", testNow.Add(time.Minute), logLine(testNow.Add(-8*time.Minute+2*time.Hour), "late token=Bearer abcdefghijklmnop"))
	at.now = at.now.Add(time.Minute)
	later := f.query(t, service, LogQuery{After: page.NextCursor})
	expect(t, messages(later), "ahead:late token=[redacted]")

	filtered := f.query(t, service, LogQuery{Host: "utc", Filter: "SECOND"})
	expect(t, messages(filtered), "utc:second")
}

// A failed read must not move the cursor past lines it never returned.
func TestLogsLoseNothingToAFailedRead(t *testing.T) {
	for name, fail := range map[string]func(*memoryStore){
		"get":  func(m *memoryStore) { m.failGet = 1 },
		"list": func(m *memoryStore) { m.failList = 1 },
	} {
		t.Run(name, func(t *testing.T) {
			f := newLogFixture(t)
			putLog(t, f.store, "self", testNow.Add(-2*time.Minute), localLine(testNow.Add(-3*time.Minute), "stored"))
			f.write(t, localLine(testNow.Add(-time.Minute), "live"))
			fail(f.store)
			service := newService(f.store, f.local, f.at)
			broken, err := service.Logs(context.Background(), LogQuery{Window: time.Hour, Limit: 10})
			if err != nil || len(broken.Errors) != 1 {
				t.Fatalf("broken = %+v, %v", broken, err)
			}
			again := f.query(t, service, LogQuery{After: broken.NextCursor})
			expect(t, append(messages(broken), messages(again)...), "self:stored", "self:live")
		})
	}
}

// A sparse search over more batches than one request reads still returns every match, a page at a time.
func TestLogsReadABoundedNumberOfBatchesPerRequest(t *testing.T) {
	store := newMemoryStore()
	const batches = 100
	for i := range batches {
		at := testNow.Add(time.Duration(i-batches) * time.Minute)
		message := "noise"
		if i%40 == 0 {
			message = "needle"
		}
		putLog(t, store, "peer", at, logLine(at.In(time.Local), message))
	}
	service := newService(store, nil, &clock{testNow})
	service.maxBatches = 20
	f := logFixture{}
	var got []string
	query := LogQuery{Host: "peer", Window: 3 * time.Hour, Filter: "needle"}
	for requests := 1; ; requests++ {
		before := store.logGets
		page := f.query(t, service, query)
		if read := store.logGets - before; read > service.maxBatches+fetchParallel {
			t.Fatalf("one request fetched %d batches", read)
		}
		got = append(got, messages(page)...)
		if !page.HasMore {
			break
		}
		if requests > batches {
			t.Fatal("the cursor does not advance")
		}
		query.After = page.NextCursor
	}
	expect(t, got, "peer:needle", "peer:needle", "peer:needle")
}

func TestLogsRefuseImpossibleCursorsAndIgnoreQuotedFutureHeaders(t *testing.T) {
	f := newLogFixture(t)
	service := newService(f.store, f.local, f.at)
	for _, raw := range []string{`{"s":10000000000}`, `{"s":-1}`, `{"s":0,"h":{"self":{"t":10000000000,"n":0}}}`} {
		_, err := service.Logs(context.Background(), LogQuery{Limit: 1, After: base64.RawURLEncoding.EncodeToString([]byte(raw))})
		if !errors.Is(err, ErrCursor) {
			t.Errorf("cursor %s: %v", raw, err)
		}
	}
	f.write(t, localLine(testNow.Add(-time.Minute), "quoting")+localLine(testNow.Add(24*time.Hour), "forged"))
	page := f.query(t, service, LogQuery{})
	if len(page.Entries) != 1 {
		t.Fatalf("entries = %+v", page.Entries)
	}
	f.write(t, localLine(testNow.Add(-time.Second), "real"))
	expect(t, messages(f.query(t, service, LogQuery{After: page.NextCursor})), "self:real")
}

// A zone read wrongly, as after a change of summer time, moves lines past their batch's sealing. They are clamped, not lost.
func TestLogsKeepLinesStampedAfterTheirBatchWasSealed(t *testing.T) {
	store := newMemoryStore()
	store.put("health/peer.json", []byte(`{"version":6,"utc_offset_seconds":0}`))
	sealed := testNow.Add(-10 * time.Minute)
	ahead := sealed.Add(time.Hour)
	putLog(t, store, "peer", sealed, logLine(ahead.Add(-time.Second), "one")+logLine(ahead, "two"))
	at := &clock{testNow}
	service := newService(store, nil, at)
	f := logFixture{}
	first := f.query(t, service, LogQuery{Host: "peer", Limit: 1})
	putLog(t, store, "peer", testNow, logLine(testNow.Add(time.Hour), "three"))
	at.now = at.now.Add(time.Minute)
	rest := f.query(t, service, LogQuery{Host: "peer", After: first.NextCursor})
	expect(t, append(messages(first), messages(rest)...), "peer:one", "peer:two", "peer:three")
}

func TestLogsIgnoreAnImpossibleZoneOffset(t *testing.T) {
	store := newMemoryStore()
	store.put("health/peer.json", []byte(`{"version":6,"utc_offset_seconds":999999999}`))
	at := testNow.Add(-time.Minute)
	putLog(t, store, "peer", testNow, logLine(at.In(time.Local), "kept"))
	page := logFixture{}.query(t, newService(store, nil, &clock{testNow}), LogQuery{Host: "peer"})
	if len(page.Entries) != 1 || !page.Entries[0].Timestamp.Equal(at) {
		t.Fatalf("entries = %+v", page.Entries)
	}
}

// A second spread over several batches is resumed from the first of them.
func TestLogsPageThroughASecondSpanningBatches(t *testing.T) {
	store := newMemoryStore()
	second := testNow.Add(-time.Minute)
	for i, message := range []string{"a", "b", "c", "d"} {
		putLog(t, store, "peer", testNow.Add(time.Duration(i)*time.Millisecond), logLine(second.In(time.Local), message))
	}
	service := newService(store, nil, &clock{testNow.Add(time.Second)})
	query := LogQuery{Host: "peer", Limit: 1}
	var got []string
	for range 4 {
		page := logFixture{}.query(t, service, query)
		got = append(got, messages(page)...)
		query.After = page.NextCursor
	}
	expect(t, got, "peer:a", "peer:b", "peer:c", "peer:d")
}
