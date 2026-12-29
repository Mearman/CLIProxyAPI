// Package usagesync copies each usage record to a shared object store so that usage seen by every instance can be added up in one place.
//
// Records are appended to a local journal as they arrive and uploaded in batches by a background loop, so a request never waits on the store. A batch is a sealed journal file whose name never changes, and its object key is derived from that name, so uploading it again after a crash or a failed delete overwrites the same object rather than adding a second copy. Batches that cannot be uploaded stay on disk, in order, until the store answers again.
package usagesync

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/MoeForge/moego/json"
	coreusage "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/usage"
	log "github.com/sirupsen/logrus"
)

const (
	// KeyPrefix is the object key prefix every batch is stored under, followed by the host name and the batch file name.
	KeyPrefix = "usage"

	// DefaultMaxBatchRecords is the number of records after which the current journal is sealed into a batch.
	DefaultMaxBatchRecords = 500

	// FinalFlushTimeout bounds the upload attempt made when the loop stops.
	FinalFlushTimeout = 10 * time.Second

	currentName = "current.jsonl"
	pendingDir  = "pending"
	batchSuffix = ".jsonl"
)

// Sink stores one sealed batch. Putting the same key twice must replace the object, never add a second one.
type Sink interface {
	PutUsageBatch(ctx context.Context, key string, data []byte) error
}

// Config configures a Syncer.
type Config struct {
	// Dir is the local directory holding the journal and the batches awaiting upload.
	Dir string
	// Host names this instance in the object keys.
	Host string
	// Sink receives the sealed batches.
	Sink Sink
	// MaxBatchRecords seals the journal once it holds this many records. Zero means DefaultMaxBatchRecords.
	MaxBatchRecords int
	// Now supplies the time used to name batches. Zero means time.Now.
	Now func() time.Time
}

// Record is one request's usage as stored in a batch, one JSON object per line.
type Record struct {
	SessionID           string    `json:"session_id,omitempty"`
	Repo                string    `json:"repo,omitempty"`
	Project             string    `json:"project,omitempty"`
	AttributionSource   string    `json:"attribution_source,omitempty"`
	RequestedAt         time.Time `json:"requested_at"`
	Provider            string    `json:"provider"`
	Model               string    `json:"model"`
	AuthID              string    `json:"auth_id"`
	Failed              bool      `json:"failed"`
	LatencyMillis       int64     `json:"latency_ms"`
	InputTokens         int64     `json:"input_tokens"`
	OutputTokens        int64     `json:"output_tokens"`
	ReasoningTokens     int64     `json:"reasoning_tokens"`
	CachedTokens        int64     `json:"cached_tokens"`
	CacheReadTokens     int64     `json:"cache_read_tokens"`
	CacheCreationTokens int64     `json:"cache_creation_tokens"`
	TotalTokens         int64     `json:"total_tokens"`
}

// FromUsage converts a usage record to the stored form.
func FromUsage(record coreusage.Record) Record {
	return Record{
		SessionID: record.SessionID, Repo: record.Repo, Project: record.Project, AttributionSource: record.AttributionSource,
		RequestedAt:         record.RequestedAt.UTC(),
		Provider:            record.Provider,
		Model:               record.Model,
		AuthID:              record.AuthID,
		Failed:              record.Failed,
		LatencyMillis:       record.Latency.Milliseconds(),
		InputTokens:         record.Detail.InputTokens,
		OutputTokens:        record.Detail.OutputTokens,
		ReasoningTokens:     record.Detail.ReasoningTokens,
		CachedTokens:        record.Detail.CachedTokens,
		CacheReadTokens:     record.Detail.CacheReadTokens,
		CacheCreationTokens: record.Detail.CacheCreationTokens,
		TotalTokens:         record.Detail.TotalTokens,
	}
}

// Syncer journals usage records locally and uploads them in batches. It implements the usage plugin interface.
type Syncer struct {
	cfg Config

	mu      sync.Mutex
	current *os.File
	count   int
	seq     int

	// flushMu serialises uploads so batches reach the store in order.
	flushMu sync.Mutex
}

// New prepares the journal directories and seals a journal left by an earlier run, so its records are uploaded with the next flush.
func New(cfg Config) (*Syncer, error) {
	if strings.TrimSpace(cfg.Dir) == "" {
		return nil, errors.New("usagesync: directory is required")
	}
	if strings.TrimSpace(cfg.Host) == "" || strings.ContainsAny(cfg.Host, "/\\") {
		return nil, errors.New("usagesync: host must be a non-empty name without path separators")
	}
	if cfg.Sink == nil {
		return nil, errors.New("usagesync: sink is required")
	}
	if cfg.MaxBatchRecords <= 0 {
		cfg.MaxBatchRecords = DefaultMaxBatchRecords
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if err := os.MkdirAll(filepath.Join(cfg.Dir, pendingDir), 0o700); err != nil {
		return nil, fmt.Errorf("usagesync: create directory: %w", err)
	}
	s := &Syncer{cfg: cfg}
	if err := s.sealLocked(); err != nil {
		return nil, err
	}
	return s, nil
}

// HandleUsage appends the record to the local journal. It never contacts the store.
func (s *Syncer) HandleUsage(_ context.Context, record coreusage.Record) {
	line, err := json.Marshal(FromUsage(record))
	if err != nil {
		log.Warnf("usagesync: encode record: %v", err)
		return
	}
	line = append(line, '\n')

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.current == nil {
		f, errOpen := os.OpenFile(filepath.Join(s.cfg.Dir, currentName), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if errOpen != nil {
			log.Warnf("usagesync: open journal: %v", errOpen)
			return
		}
		s.current = f
	}
	if _, errWrite := s.current.Write(line); errWrite != nil {
		log.Warnf("usagesync: write journal: %v", errWrite)
		return
	}
	s.count++
	if s.count >= s.cfg.MaxBatchRecords {
		if errSeal := s.sealLocked(); errSeal != nil {
			log.Warnf("usagesync: seal journal: %v", errSeal)
		}
	}
}

// sealLocked turns the current journal, if it holds anything, into a batch awaiting upload. s.mu must be held, or the Syncer not yet shared.
func (s *Syncer) sealLocked() error {
	if s.current != nil {
		if err := s.current.Close(); err != nil {
			return fmt.Errorf("usagesync: close journal: %w", err)
		}
		s.current = nil
	}
	s.count = 0
	path := filepath.Join(s.cfg.Dir, currentName)
	info, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("usagesync: stat journal: %w", err)
	}
	if info.Size() == 0 {
		return os.Remove(path)
	}
	// A rename replaces an existing file, so the name is chosen so that it is free: a restart resets the counter, and a clock that moved back could otherwise repeat an earlier batch's name and overwrite its records.
	now := s.cfg.Now().UnixNano()
	var target string
	for {
		s.seq++
		target = filepath.Join(s.cfg.Dir, pendingDir, fmt.Sprintf("%020d-%06d%s", now, s.seq, batchSuffix))
		if _, errStat := os.Stat(target); errors.Is(errStat, os.ErrNotExist) {
			break
		} else if errStat != nil {
			return fmt.Errorf("usagesync: check batch name: %w", errStat)
		}
	}
	if err = os.Rename(path, target); err != nil {
		return fmt.Errorf("usagesync: seal journal: %w", err)
	}
	return nil
}

// Flush uploads every sealed batch, oldest first, after sealing the current journal. A batch that fails stays on disk and stops the pass, so the order is kept. It returns the first upload error.
func (s *Syncer) Flush(ctx context.Context) error {
	s.flushMu.Lock()
	defer s.flushMu.Unlock()

	s.mu.Lock()
	errSeal := s.sealLocked()
	s.mu.Unlock()
	if errSeal != nil {
		return errSeal
	}

	dir := filepath.Join(s.cfg.Dir, pendingDir)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("usagesync: list batches: %w", err)
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		if !entry.IsDir() && strings.HasSuffix(entry.Name(), batchSuffix) {
			names = append(names, entry.Name())
		}
	}
	sort.Strings(names)

	for _, name := range names {
		path := filepath.Join(dir, name)
		data, errRead := os.ReadFile(path)
		if errRead != nil {
			return fmt.Errorf("usagesync: read batch %s: %w", name, errRead)
		}
		key := KeyPrefix + "/" + s.cfg.Host + "/" + name
		if errPut := s.cfg.Sink.PutUsageBatch(ctx, key, data); errPut != nil {
			return fmt.Errorf("usagesync: upload %s: %w", key, errPut)
		}
		if errRemove := os.Remove(path); errRemove != nil {
			return fmt.Errorf("usagesync: remove uploaded batch %s: %w", name, errRemove)
		}
	}
	return nil
}

// Unsynced is the usage held locally that the store may not have yet.
type Unsynced struct {
	// At is when the local state was read. A batch sealed after it may hold records listed in Records.
	At time.Time
	// Batches names the sealed batches whose records are in Records, without directory or suffix.
	Batches map[string]bool
	Records []Record
}

// Unsynced reads the journal and the batches awaiting upload. A reader that lists the store afterwards counts every record exactly once by skipping this host's objects that are named in Batches or were sealed after At.
func (s *Syncer) Unsynced() (Unsynced, error) {
	// Holding mu stops the journal being sealed while the two are read.
	s.mu.Lock()
	defer s.mu.Unlock()
	out := Unsynced{At: s.cfg.Now(), Batches: map[string]bool{}}
	add := func(path string) (bool, error) {
		data, err := os.ReadFile(path)
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		if err != nil {
			return false, fmt.Errorf("usagesync: read unsynced usage: %w", err)
		}
		records, err := Decode(data)
		if err != nil {
			return false, err
		}
		out.Records = append(out.Records, records...)
		return true, nil
	}
	if _, err := add(filepath.Join(s.cfg.Dir, currentName)); err != nil {
		return Unsynced{}, err
	}
	dir := filepath.Join(s.cfg.Dir, pendingDir)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return Unsynced{}, fmt.Errorf("usagesync: list batches: %w", err)
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), batchSuffix) {
			continue
		}
		// A batch gone by now was uploaded, so the listing will show it.
		present, errAdd := add(filepath.Join(dir, entry.Name()))
		if errAdd != nil {
			return Unsynced{}, errAdd
		}
		if present {
			out.Batches[strings.TrimSuffix(entry.Name(), batchSuffix)] = true
		}
	}
	return out, nil
}

// Run flushes on every tick until ctx ends, then makes one bounded final attempt. A failed flush is logged and retried on the next tick.
func (s *Syncer) Run(ctx context.Context, ticks <-chan time.Time) {
	for {
		select {
		case <-ctx.Done():
			final, cancel := context.WithTimeout(context.Background(), FinalFlushTimeout)
			if err := s.Flush(final); err != nil {
				log.Warnf("usagesync: final flush: %v", err)
			}
			cancel()
			return
		case <-ticks:
			if err := s.Flush(ctx); err != nil {
				log.Warnf("usagesync: flush: %v", err)
			}
		}
	}
}

// Decode reads the records of one stored batch.
func Decode(data []byte) ([]Record, error) {
	var out []Record
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var record Record
		if err := json.Unmarshal(line, &record); err != nil {
			return nil, fmt.Errorf("usagesync: decode record: %w", err)
		}
		out = append(out, record)
	}
	return out, scanner.Err()
}
