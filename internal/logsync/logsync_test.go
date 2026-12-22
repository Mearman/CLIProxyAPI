package logsync

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

// memorySink is an object store whose availability a test controls. A put can also be made to store its object and still report a failure, as a lost response would.
type memorySink struct {
	mu          sync.Mutex
	down        bool
	failAfter   bool
	objects     map[string][]byte
	puts        int
	forbidCalls bool
	t           *testing.T
}

func newMemorySink(t *testing.T) *memorySink {
	return &memorySink{objects: map[string][]byte{}, t: t}
}

func (m *memorySink) PutLogBatch(_ context.Context, key string, data []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.puts++
	if m.forbidCalls {
		m.t.Errorf("the store was contacted for %s", key)
	}
	if m.down {
		return errors.New("store unreachable")
	}
	m.objects[key] = append([]byte(nil), data...)
	if m.failAfter {
		m.failAfter = false
		return errors.New("response lost")
	}
	return nil
}

func (m *memorySink) setDown(down bool) {
	m.mu.Lock()
	m.down = down
	m.mu.Unlock()
}

// lines returns every stored line in key order, which is the order the batches were sealed in.
func (m *memorySink) lines(t *testing.T) []string {
	t.Helper()
	m.mu.Lock()
	defer m.mu.Unlock()
	keys := make([]string, 0, len(m.objects))
	for key := range m.objects {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var out []string
	for _, key := range keys {
		text, err := Decode(m.objects[key])
		if err != nil {
			t.Fatalf("Decode(%s) error = %v", key, err)
		}
		for _, line := range strings.Split(strings.TrimSuffix(text, "\n"), "\n") {
			out = append(out, line)
		}
	}
	return out
}

type fixture struct {
	t      *testing.T
	logDir string
	dir    string
	sink   *memorySink
	clock  time.Time
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	root := t.TempDir()
	f := &fixture{t: t, logDir: filepath.Join(root, "logs"), dir: filepath.Join(root, "sync"), sink: newMemorySink(t), clock: time.Unix(1_700_000_000, 0)}
	if err := os.MkdirAll(f.logDir, 0o755); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *fixture) syncer(mutate ...func(*Config)) *Syncer {
	f.t.Helper()
	cfg := Config{LogDir: f.logDir, Dir: f.dir, Host: "host-a", Sink: f.sink, Now: func() time.Time {
		f.clock = f.clock.Add(time.Second)
		return f.clock
	}}
	for _, apply := range mutate {
		apply(&cfg)
	}
	s, err := New(cfg)
	if err != nil {
		f.t.Fatalf("New() error = %v", err)
	}
	return s
}

func (f *fixture) append(name, text string) {
	f.t.Helper()
	file, err := os.OpenFile(filepath.Join(f.logDir, name), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		f.t.Fatal(err)
	}
	if _, err = file.WriteString(text); err != nil {
		f.t.Fatal(err)
	}
	if err = file.Close(); err != nil {
		f.t.Fatal(err)
	}
}

func numbered(from, to int) []string {
	var out []string
	for i := from; i <= to; i++ {
		out = append(out, fmt.Sprintf("line %03d", i))
	}
	return out
}

func joined(lines []string) string { return strings.Join(lines, "\n") + "\n" }

func assertLines(t *testing.T, got, want []string) {
	t.Helper()
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("stored lines = %q, want %q", got, want)
	}
}

func TestFlushUploadsTheLinesOfTheApplicationLog(t *testing.T) {
	f := newFixture(t)
	f.append("main.log", joined(numbered(1, 3)))
	if err := f.syncer().Flush(context.Background()); err != nil {
		t.Fatalf("Flush() error = %v", err)
	}
	assertLines(t, f.sink.lines(t), numbered(1, 3))
	for key := range f.sink.objects {
		if !strings.HasPrefix(key, "logs/host-a/") || !strings.HasSuffix(key, ".log.gz") {
			t.Fatalf("object key %q, want logs/host-a/<name>.log.gz", key)
		}
	}
}

func TestOnlyTheApplicationLogIsRead(t *testing.T) {
	f := newFixture(t)
	f.append("main.log", "application line\n")
	f.append("v1-messages-2026-12-02T07-00-00-abc.log", "prompt text\n")
	f.append("error-v1-messages-2026-12-02T07-00-00-abc.log", "error text\n")
	if err := f.syncer().Flush(context.Background()); err != nil {
		t.Fatalf("Flush() error = %v", err)
	}
	assertLines(t, f.sink.lines(t), []string{"application line"})
}

func TestAMissingLogIsNotAnError(t *testing.T) {
	f := newFixture(t)
	if err := f.syncer().Flush(context.Background()); err != nil {
		t.Fatalf("Flush() error = %v", err)
	}
	if f.sink.puts != 0 {
		t.Fatalf("puts = %d, want none", f.sink.puts)
	}
}

func TestAPartialLastLineWaitsForItsNewline(t *testing.T) {
	f := newFixture(t)
	s := f.syncer()
	f.append("main.log", "complete\npart")
	if err := s.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	assertLines(t, f.sink.lines(t), []string{"complete"})
	f.append("main.log", "ial\n")
	if err := s.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	assertLines(t, f.sink.lines(t), []string{"complete", "partial"})
}

func TestARestartLosesAndRepeatsNoLine(t *testing.T) {
	f := newFixture(t)
	f.append("main.log", joined(numbered(1, 5)))
	if err := f.syncer().Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	f.append("main.log", joined(numbered(6, 9)))
	restarted := f.syncer()
	if err := restarted.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	assertLines(t, f.sink.lines(t), numbered(1, 9))
}

func TestARestartAfterSealingButBeforeSavingThePositionRepeatsNoLine(t *testing.T) {
	f := newFixture(t)
	f.append("main.log", joined(numbered(1, 4)))
	if err := f.syncer().Collect(); err != nil {
		t.Fatal(err)
	}
	// The process died after the batch was sealed and before the position was saved.
	if err := os.Remove(filepath.Join(f.dir, "state.json")); err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	f.append("main.log", joined(numbered(5, 6)))
	if err := f.syncer().Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	assertLines(t, f.sink.lines(t), numbered(1, 6))
}

func TestARotationMidReadLosesNoLine(t *testing.T) {
	f := newFixture(t)
	s := f.syncer()
	f.append("main.log", joined(numbered(1, 3)))
	if err := s.Collect(); err != nil {
		t.Fatal(err)
	}
	// Lines written after the last read are still unread when the file is rotated away.
	f.append("main.log", joined(numbered(4, 6)))
	if err := os.Rename(filepath.Join(f.logDir, "main.log"), filepath.Join(f.logDir, "main-2026-12-02T07-10-00.000.log")); err != nil {
		t.Fatal(err)
	}
	f.append("main.log", joined(numbered(7, 9)))
	if err := s.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	assertLines(t, f.sink.lines(t), numbered(1, 9))
}

func TestARotationWhileTheServiceWasStoppedLosesNoLine(t *testing.T) {
	f := newFixture(t)
	f.append("main.log", joined(numbered(1, 2)))
	if err := f.syncer().Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	f.append("main.log", joined(numbered(3, 4)))
	if err := os.Rename(filepath.Join(f.logDir, "main.log"), filepath.Join(f.logDir, "main-2026-12-02T07-10-00.000.log")); err != nil {
		t.Fatal(err)
	}
	f.append("main.log", joined(numbered(5, 6)))
	if err := f.syncer().Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	assertLines(t, f.sink.lines(t), numbered(1, 6))
}

func TestAnOutageKeepsBufferingAndCatchesUpInOrder(t *testing.T) {
	f := newFixture(t)
	s := f.syncer()
	f.sink.setDown(true)
	f.append("main.log", joined(numbered(1, 3)))
	if err := s.Flush(context.Background()); err == nil {
		t.Fatal("Flush() during an outage error = nil, want the upload error")
	}
	f.append("main.log", joined(numbered(4, 6)))
	if err := s.Flush(context.Background()); err == nil {
		t.Fatal("Flush() during an outage error = nil, want the upload error")
	}
	f.sink.setDown(false)
	if err := s.Flush(context.Background()); err != nil {
		t.Fatalf("Flush() after the outage error = %v", err)
	}
	assertLines(t, f.sink.lines(t), numbered(1, 6))
}

func TestACrashDuringAnOutageLosesNoLine(t *testing.T) {
	f := newFixture(t)
	f.sink.setDown(true)
	f.append("main.log", joined(numbered(1, 3)))
	_ = f.syncer().Flush(context.Background())
	f.sink.setDown(false)
	f.append("main.log", joined(numbered(4, 5)))
	if err := f.syncer().Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	assertLines(t, f.sink.lines(t), numbered(1, 5))
}

func TestABatchUploadedTwiceIsStoredOnce(t *testing.T) {
	f := newFixture(t)
	s := f.syncer()
	f.append("main.log", joined(numbered(1, 3)))
	f.sink.failAfter = true
	if err := s.Flush(context.Background()); err == nil {
		t.Fatal("Flush() whose response was lost error = nil, want the upload error")
	}
	if err := s.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(f.sink.objects) != 1 {
		t.Fatalf("stored %d objects, want 1", len(f.sink.objects))
	}
	assertLines(t, f.sink.lines(t), numbered(1, 3))
}

func TestCollectingNeverContactsTheStore(t *testing.T) {
	f := newFixture(t)
	f.sink.forbidCalls = true
	f.append("main.log", joined(numbered(1, 50)))
	if err := f.syncer().Collect(); err != nil {
		t.Fatal(err)
	}
}

func TestABatchStaysWithinItsSizeCap(t *testing.T) {
	f := newFixture(t)
	f.append("main.log", joined(numbered(1, 40)))
	if err := f.syncer(func(c *Config) { c.MaxBatchBytes = 64 }).Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(f.sink.objects) < 2 {
		t.Fatalf("stored %d objects, want the log split into several", len(f.sink.objects))
	}
	for key, data := range f.sink.objects {
		text, err := Decode(data)
		if err != nil {
			t.Fatal(err)
		}
		if len(text) > 64 {
			t.Fatalf("batch %s holds %d bytes, want at most 64", key, len(text))
		}
	}
	assertLines(t, f.sink.lines(t), numbered(1, 40))
}

func TestALineLongerThanTheCapIsKeptAndSplitNowhereElse(t *testing.T) {
	f := newFixture(t)
	long := strings.Repeat("x", 200)
	f.append("main.log", "short\n"+long+"\nafter\n")
	if err := f.syncer(func(c *Config) { c.MaxBatchBytes = 64 }).Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	var all strings.Builder
	for _, line := range f.sink.lines(t) {
		all.WriteString(line)
	}
	if all.String() != "short"+long+"after" {
		t.Fatalf("stored text %q, want every byte of the three lines", all.String())
	}
}

func TestReadingPausesWhileTooMuchAwaitsUploadAndLosesNothing(t *testing.T) {
	f := newFixture(t)
	f.append("main.log", joined(numbered(1, 40)))
	s := f.syncer(func(c *Config) { c.MaxBatchBytes = 64; c.MaxPendingBytes = 1 })
	f.sink.setDown(true)
	if err := s.Flush(context.Background()); err == nil {
		t.Fatal("Flush() during an outage error = nil, want the upload error")
	}
	pending, err := os.ReadDir(filepath.Join(f.dir, "pending"))
	if err != nil {
		t.Fatal(err)
	}
	if len(pending) > 2 {
		t.Fatalf("%d batches await upload, want reading to stop once the cap is reached", len(pending))
	}
	f.sink.setDown(false)
	for i := 0; i < 60 && len(f.sink.lines(t)) < 40; i++ {
		if err = s.Flush(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	assertLines(t, f.sink.lines(t), numbered(1, 40))
}

func TestRunFlushesOnEveryTickAndOnceMoreWhenItStops(t *testing.T) {
	f := newFixture(t)
	s := f.syncer()
	ticks := make(chan time.Time)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.Run(ctx, ticks)
	}()
	f.append("main.log", joined(numbered(1, 2)))
	ticks <- time.Time{}
	f.append("main.log", joined(numbered(3, 4)))
	cancel()
	<-done
	assertLines(t, f.sink.lines(t), numbered(1, 4))
}

func TestNewRefusesAHostNameThatIsNotAKeySegment(t *testing.T) {
	f := newFixture(t)
	for _, host := range []string{"", "a/b", `a\b`} {
		if _, err := New(Config{LogDir: f.logDir, Dir: f.dir, Host: host, Sink: f.sink}); err == nil {
			t.Fatalf("New() with host %q error = nil, want a refusal", host)
		}
	}
}

func TestReadLocalReturnsCompleteRecentLines(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "main.log"), []byte("done\nunfinished"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "error-request.log"), []byte("prompt\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := ReadLocal(dir, time.Now().Add(-time.Hour))
	if err != nil || got.Text != "done\n" {
		t.Fatalf("text = %q, %v", got.Text, err)
	}
}

func TestDecodeRefusesABatchThatExpandsTooFar(t *testing.T) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(make([]byte, maxDecodedBytes+1)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := Decode(buf.Bytes()); err == nil {
		t.Fatal("Decode() error = nil")
	}
}

func TestUnsyncedLeavesOutUnsealedFilesWrittenBeforeSince(t *testing.T) {
	logDir := t.TempDir()
	old := filepath.Join(logDir, "main-2026-12-02T07-10-00.000.log")
	for path, text := range map[string]string{old: "old\n", filepath.Join(logDir, "main.log"): "new\n"} {
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	since := time.Now().Add(-time.Hour)
	if err := os.Chtimes(old, since.Add(-time.Hour), since.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	syncer, err := New(Config{LogDir: logDir, Dir: t.TempDir(), Host: "h", Sink: nopSink{}})
	if err != nil {
		t.Fatal(err)
	}
	got, err := syncer.Unsynced(since)
	if err != nil || got.Text != "new\n" {
		t.Fatalf("text = %q, %v", got.Text, err)
	}
}

type nopSink struct{}

func (nopSink) PutLogBatch(context.Context, string, []byte) error { return nil }
