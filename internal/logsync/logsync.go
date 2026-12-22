// Package logsync copies the application log to a shared object store so that the logs of every instance can be read in one place.
//
// Only the application log is read: main.log and the files the rotation renamed from it. The request and response files hold prompts and are never touched. A background pass reads complete lines from a saved position, seals them into a compressed batch on disk and uploads the sealed batches in order, so neither a request nor the logging itself ever waits on the store.
//
// A batch is named from the time it was sealed and a counter, and the byte range it covers is part of its file name on disk. The position to resume from is the end of the newest sealed batch or the last saved position, whichever lies further on, so a process that died between sealing a batch and saving the position neither repeats nor loses the lines. A batch keeps its name until it is uploaded, so uploading it again after a lost response replaces the same object.
//
// Objects are stored as logs/<host>/<time>-<counter>.log.gz, each the gzip of whole log lines. Batch names sort in the order the batches were sealed, which is the order of the lines they hold.
package logsync

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/regexp"
	log "github.com/sirupsen/logrus"
)

const (
	// KeyPrefix is the object key prefix every batch is stored under, followed by the host name and the batch name.
	KeyPrefix = "logs"

	// DefaultMaxBatchBytes is the most uncompressed log text one batch holds, so memory per pass is bounded by it.
	DefaultMaxBatchBytes = 1 << 20

	// DefaultMaxPendingBytes is the size of sealed batches awaiting upload above which reading pauses. The log files keep what was not read until the log directory cleaner removes them.
	DefaultMaxPendingBytes = 256 << 20

	// FinalFlushTimeout bounds the upload attempt made when the loop stops.
	FinalFlushTimeout = 10 * time.Second

	// MaxUnsyncedBytes is the most log text one read of the local, not yet uploaded log returns.
	MaxUnsyncedBytes = 32 << 20

	// maxDecodedBytes is the most text a stored batch may expand to, far above what a sealed batch holds.
	maxDecodedBytes = 16 << 20

	currentLogName = "main.log"
	logSuffix      = ".log"
	pendingDir     = "pending"
	stateName      = "state.json"
	batchSuffix    = ".log.gz"
	rangeSeparator = "~"
)

// Sink stores one sealed, compressed batch of log lines. Putting the same key twice must replace the object, never add a second one.
type Sink interface {
	PutLogBatch(ctx context.Context, key string, data []byte) error
}

// rotatedName matches the names the log rotation gives the files it renames from main.log.
var rotatedName = regexp.MustCompile(`^main-\d{4}-\d{2}-\d{2}T\d{2}-\d{2}-\d{2}\.\d{3}\.log$`)

// Config configures a Syncer.
type Config struct {
	// LogDir is the directory holding the application log.
	LogDir string
	// Dir is the local directory holding the saved position and the batches awaiting upload.
	Dir string
	// Host names this instance in the object keys.
	Host string
	// Sink receives the sealed batches.
	Sink Sink
	// MaxBatchBytes seals a batch once it holds this much log text. Zero means DefaultMaxBatchBytes.
	MaxBatchBytes int64
	// MaxPendingBytes pauses reading while sealed batches of this size await upload. Zero means DefaultMaxPendingBytes.
	MaxPendingBytes int64
	// Now supplies the time used to name batches. Zero means time.Now.
	Now func() time.Time
}

// position is the next unread byte: its offset in the file with the given identity.
type position struct {
	ID     string `json:"id"`
	Offset int64  `json:"offset"`
}

type logFile struct {
	path string
	id   string
	size int64
}

// Syncer reads the application log and uploads it in batches. It implements the same Run and Flush shape as the usage syncer.
type Syncer struct {
	cfg Config

	// collectMu serialises reads of the log so the position and the sealed batches stay consistent.
	collectMu sync.Mutex
	seq       int

	// flushMu serialises uploads so batches reach the store in order.
	flushMu sync.Mutex
}

// New prepares the directories for the saved position and the sealed batches.
func New(cfg Config) (*Syncer, error) {
	if strings.TrimSpace(cfg.LogDir) == "" {
		return nil, errors.New("logsync: log directory is required")
	}
	if strings.TrimSpace(cfg.Dir) == "" {
		return nil, errors.New("logsync: directory is required")
	}
	if strings.TrimSpace(cfg.Host) == "" || strings.ContainsAny(cfg.Host, "/\\") {
		return nil, errors.New("logsync: host must be a non-empty name without path separators")
	}
	if cfg.Sink == nil {
		return nil, errors.New("logsync: sink is required")
	}
	if cfg.MaxBatchBytes <= 0 {
		cfg.MaxBatchBytes = DefaultMaxBatchBytes
	}
	if cfg.MaxPendingBytes <= 0 {
		cfg.MaxPendingBytes = DefaultMaxPendingBytes
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if err := os.MkdirAll(filepath.Join(cfg.Dir, pendingDir), 0o700); err != nil {
		return nil, fmt.Errorf("logsync: create directory: %w", err)
	}
	return &Syncer{cfg: cfg}, nil
}

// logFiles lists the application log files oldest first: the rotated files by name, which the rotation makes sortable by time, then the current file.
func (s *Syncer) logFiles() ([]logFile, error) {
	entries, err := os.ReadDir(s.cfg.LogDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("logsync: list log directory: %w", err)
	}
	var rotated []string
	hasCurrent := false
	for _, entry := range entries {
		name := entry.Name()
		switch {
		case entry.IsDir():
		case name == currentLogName:
			hasCurrent = true
		case rotatedName.MatchString(name):
			rotated = append(rotated, name)
		}
	}
	sort.Strings(rotated)
	if hasCurrent {
		rotated = append(rotated, currentLogName)
	}
	files := make([]logFile, 0, len(rotated))
	for _, name := range rotated {
		path := filepath.Join(s.cfg.LogDir, name)
		info, errStat := os.Stat(path)
		if errors.Is(errStat, os.ErrNotExist) {
			continue
		}
		if errStat != nil {
			return nil, fmt.Errorf("logsync: stat %s: %w", name, errStat)
		}
		id := fileID(info)
		if id == "" {
			id = "name:" + name
		}
		files = append(files, logFile{path: path, id: id, size: info.Size()})
	}
	return files, nil
}

type pendingBatch struct {
	name  string
	id    string
	start int64
	end   int64
	size  int64
}

// stem is the part of the file name that is also the object name: the time and the counter.
func (p pendingBatch) stem() string { return strings.SplitN(p.name, rangeSeparator, 2)[0] }

func pendingName(stem, id string, start, end int64) string {
	return stem + rangeSeparator + id + rangeSeparator + strconv.FormatInt(start, 10) + rangeSeparator + strconv.FormatInt(end, 10) + batchSuffix
}

func parsePending(name string, size int64) (pendingBatch, bool) {
	if !strings.HasSuffix(name, batchSuffix) {
		return pendingBatch{}, false
	}
	parts := strings.Split(strings.TrimSuffix(name, batchSuffix), rangeSeparator)
	if len(parts) != 4 {
		return pendingBatch{}, false
	}
	start, errStart := strconv.ParseInt(parts[2], 10, 64)
	end, errEnd := strconv.ParseInt(parts[3], 10, 64)
	if errStart != nil || errEnd != nil {
		return pendingBatch{}, false
	}
	return pendingBatch{name: name, id: parts[1], start: start, end: end, size: size}, true
}

// pending lists the sealed batches awaiting upload, oldest first.
func (s *Syncer) pending() ([]pendingBatch, error) {
	entries, err := os.ReadDir(filepath.Join(s.cfg.Dir, pendingDir))
	if err != nil {
		return nil, fmt.Errorf("logsync: list batches: %w", err)
	}
	var out []pendingBatch
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		info, errInfo := entry.Info()
		if errInfo != nil {
			return nil, fmt.Errorf("logsync: stat batch %s: %w", entry.Name(), errInfo)
		}
		if batch, ok := parsePending(entry.Name(), info.Size()); ok {
			out = append(out, batch)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].name < out[j].name })
	return out, nil
}

func (s *Syncer) loadState() position {
	data, err := os.ReadFile(filepath.Join(s.cfg.Dir, stateName))
	if err != nil {
		return position{}
	}
	var state position
	if err = json.Unmarshal(data, &state); err != nil {
		log.Warnf("logsync: ignoring unreadable position file: %v", err)
		return position{}
	}
	return state
}

func (s *Syncer) saveState(state position) error {
	data, err := json.Marshal(state)
	if err != nil {
		return fmt.Errorf("logsync: encode position: %w", err)
	}
	tmp := filepath.Join(s.cfg.Dir, stateName+".tmp")
	if err = os.WriteFile(tmp, data, 0o600); err != nil {
		return fmt.Errorf("logsync: write position: %w", err)
	}
	if err = os.Rename(tmp, filepath.Join(s.cfg.Dir, stateName)); err != nil {
		return fmt.Errorf("logsync: save position: %w", err)
	}
	return nil
}

// resume finds where reading continues: the file index and offset of the position that lies furthest on among the saved one and the end of the newest sealed batch. A position whose file is gone counts for nothing.
func (s *Syncer) resume(files []logFile, batches []pendingBatch) (index int, offset int64) {
	candidates := []position{s.loadState()}
	if len(batches) > 0 {
		last := batches[len(batches)-1]
		candidates = append(candidates, position{ID: last.id, Offset: last.end})
	}
	found := false
	for _, candidate := range candidates {
		if candidate.ID == "" {
			continue
		}
		for i, file := range files {
			if file.id != candidate.ID {
				continue
			}
			if !found || i > index || (i == index && candidate.Offset > offset) {
				index, offset, found = i, candidate.Offset, true
			}
		}
	}
	if !found && len(candidates) > 0 && (candidates[0].ID != "" || len(candidates) > 1) {
		log.Warn("logsync: the log file last read is gone; reading from the oldest log file that remains")
	}
	return index, offset
}

func (s *Syncer) pendingBytes(batches []pendingBatch) int64 {
	var total int64
	for _, batch := range batches {
		total += batch.size
	}
	return total
}

// Collect seals the complete lines written since the last pass into batches awaiting upload. It never contacts the store.
func (s *Syncer) Collect() error {
	s.collectMu.Lock()
	defer s.collectMu.Unlock()

	files, err := s.logFiles()
	if err != nil {
		return err
	}
	if len(files) == 0 {
		return nil
	}
	batches, err := s.pending()
	if err != nil {
		return err
	}
	index, offset := s.resume(files, batches)
	pendingTotal := s.pendingBytes(batches)

	for ; index < len(files); index++ {
		file := files[index]
		last := index == len(files)-1
		if offset > file.size {
			offset = 0
		}
		for {
			if pendingTotal >= s.cfg.MaxPendingBytes {
				return s.saveState(position{ID: file.id, Offset: offset})
			}
			chunk, errRead := s.readChunk(file.path, offset, last)
			if errRead != nil {
				return errRead
			}
			if len(chunk) == 0 {
				break
			}
			sealed, errSeal := s.seal(file.id, offset, chunk)
			if errSeal != nil {
				return errSeal
			}
			pendingTotal += sealed
			offset += int64(len(chunk))
		}
		if last {
			return s.saveState(position{ID: file.id, Offset: offset})
		}
		offset = 0
		if err = s.saveState(position{ID: files[index+1].id, Offset: 0}); err != nil {
			return err
		}
	}
	return nil
}

// readChunk reads up to one batch of whole lines starting at offset. A file that is still being written leaves its last, unfinished line for a later pass; a rotated file is complete, so its last line is taken as it is.
func (s *Syncer) readChunk(path string, offset int64, current bool) ([]byte, error) {
	file, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("logsync: open log: %w", err)
	}
	defer func() { _ = file.Close() }()
	if _, err = file.Seek(offset, io.SeekStart); err != nil {
		return nil, fmt.Errorf("logsync: seek log: %w", err)
	}
	data, err := io.ReadAll(io.LimitReader(file, s.cfg.MaxBatchBytes))
	if err != nil {
		return nil, fmt.Errorf("logsync: read log: %w", err)
	}
	atEnd := int64(len(data)) < s.cfg.MaxBatchBytes
	if atEnd && !current {
		return data, nil
	}
	cut := bytes.LastIndexByte(data, '\n')
	switch {
	case cut >= 0:
		return data[:cut+1], nil
	case !atEnd:
		// One line fills the whole batch, so it is split rather than held back for ever.
		return data, nil
	default:
		return nil, nil
	}
}

// seal compresses chunk into a batch awaiting upload and returns its size on disk. The batch is written under a temporary name and renamed, so a batch that exists is complete.
func (s *Syncer) seal(id string, start int64, chunk []byte) (int64, error) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(chunk); err != nil {
		return 0, fmt.Errorf("logsync: compress batch: %w", err)
	}
	if err := zw.Close(); err != nil {
		return 0, fmt.Errorf("logsync: compress batch: %w", err)
	}
	dir := filepath.Join(s.cfg.Dir, pendingDir)
	now := s.cfg.Now().UnixNano()
	// A rename replaces an existing file, so the name is chosen so that it is free: a restart resets the counter, and a clock that moved back could otherwise repeat an earlier batch's name and overwrite its lines.
	var target string
	for {
		s.seq++
		stem := fmt.Sprintf("%020d-%06d", now, s.seq)
		target = filepath.Join(dir, pendingName(stem, id, start, start+int64(len(chunk))))
		matches, err := filepath.Glob(filepath.Join(dir, stem+rangeSeparator+"*"))
		if err != nil {
			return 0, fmt.Errorf("logsync: check batch name: %w", err)
		}
		if len(matches) == 0 {
			break
		}
	}
	tmp := filepath.Join(dir, ".sealing")
	if err := os.WriteFile(tmp, buf.Bytes(), 0o600); err != nil {
		return 0, fmt.Errorf("logsync: write batch: %w", err)
	}
	if err := os.Rename(tmp, target); err != nil {
		return 0, fmt.Errorf("logsync: seal batch: %w", err)
	}
	return int64(buf.Len()), nil
}

// Flush collects new log lines, then uploads every sealed batch, oldest first. A batch that fails stays on disk and stops the pass, so the order is kept. It returns the first error.
func (s *Syncer) Flush(ctx context.Context) error {
	s.flushMu.Lock()
	defer s.flushMu.Unlock()

	errCollect := s.Collect()

	batches, err := s.pending()
	if err != nil {
		return err
	}
	dir := filepath.Join(s.cfg.Dir, pendingDir)
	for _, batch := range batches {
		data, errRead := os.ReadFile(filepath.Join(dir, batch.name))
		if errRead != nil {
			return fmt.Errorf("logsync: read batch %s: %w", batch.name, errRead)
		}
		key := KeyPrefix + "/" + s.cfg.Host + "/" + batch.stem() + batchSuffix
		if errPut := s.cfg.Sink.PutLogBatch(ctx, key, data); errPut != nil {
			return fmt.Errorf("logsync: upload %s: %w", key, errPut)
		}
		if errRemove := os.Remove(filepath.Join(dir, batch.name)); errRemove != nil {
			return fmt.Errorf("logsync: remove uploaded batch %s: %w", batch.name, errRemove)
		}
	}
	return errCollect
}

// Unsynced is the log text held locally that the store may not have yet.
type Unsynced struct {
	// At is when the local state was read. A batch sealed after it may hold lines listed in Text.
	At time.Time
	// Batches names the sealed batches whose text is in Text, without directory or suffix.
	Batches map[string]bool
	// Text holds the unsynced lines in the order they were written.
	Text string
	// Truncated reports that Text stopped at MaxUnsyncedBytes and later lines were left out.
	Truncated bool
}

// Unsynced reads the batches awaiting upload and the complete lines not yet sealed into one, oldest first, up to MaxUnsyncedBytes. Batches sealed before since are not read. A reader that lists the store afterwards sees every line exactly once by skipping this host's objects that are named in Batches or were sealed after At.
func (s *Syncer) Unsynced(since time.Time) (Unsynced, error) {
	// Holding collectMu stops lines moving from the log into a batch while both are read.
	s.collectMu.Lock()
	defer s.collectMu.Unlock()
	out := Unsynced{At: s.cfg.Now(), Batches: map[string]bool{}}
	batches, err := s.pending()
	if err != nil {
		return Unsynced{}, err
	}
	var text strings.Builder
	for _, batch := range batches {
		stem := strings.TrimSuffix(batch.stem(), batchSuffix)
		out.Batches[stem] = true
		sealed, _, _ := strings.Cut(stem, "-")
		if nanos, errParse := strconv.ParseInt(sealed, 10, 64); out.Truncated || (errParse == nil && nanos < since.UnixNano()) {
			continue
		}
		data, errRead := os.ReadFile(filepath.Join(s.cfg.Dir, pendingDir, batch.name))
		if errors.Is(errRead, os.ErrNotExist) {
			// Uploaded since the listing, so the store shows it.
			delete(out.Batches, stem)
			continue
		}
		if errRead != nil {
			return Unsynced{}, fmt.Errorf("logsync: read batch %s: %w", batch.name, errRead)
		}
		decoded, errDecode := Decode(data)
		if errDecode != nil {
			return Unsynced{}, errDecode
		}
		text.WriteString(decoded)
		out.Truncated = text.Len() >= MaxUnsyncedBytes
	}
	files, err := s.logFiles()
	if err != nil {
		return Unsynced{}, err
	}
	index, offset := s.resume(files, batches)
	for ; index < len(files) && !out.Truncated; index++ {
		file := files[index]
		if offset > file.size {
			offset = 0
		}
		// A file last written before since holds nothing wanted. Skipping it lets a reader that advances since get past more than MaxUnsyncedBytes of unsealed log.
		info, errStat := os.Stat(file.path)
		if errStat != nil && !errors.Is(errStat, os.ErrNotExist) {
			return Unsynced{}, fmt.Errorf("logsync: stat log: %w", errStat)
		}
		if errStat == nil && info.ModTime().Before(since) {
			offset = 0
			continue
		}
		for !out.Truncated {
			chunk, errRead := s.readChunk(file.path, offset, index == len(files)-1)
			if errRead != nil {
				return Unsynced{}, errRead
			}
			if len(chunk) == 0 {
				break
			}
			text.Write(chunk)
			offset += int64(len(chunk))
			out.Truncated = text.Len() >= MaxUnsyncedBytes
		}
		offset = 0
	}
	out.Text = text.String()
	return out, nil
}

// ReadLocal returns the application log still on disk, for an instance that uploads none of it, oldest first, up to MaxUnsyncedBytes. Files last written before since are left out. Its At is the Unix epoch, so a reader takes nothing for this host from the store: the files are read instead of what an earlier run may have uploaded.
func ReadLocal(logDir string, since time.Time) (Unsynced, error) {
	s := &Syncer{cfg: Config{LogDir: logDir, MaxBatchBytes: DefaultMaxBatchBytes}}
	files, err := s.logFiles()
	if err != nil {
		return Unsynced{}, err
	}
	out := Unsynced{At: time.Unix(0, 0), Batches: map[string]bool{}}
	var text strings.Builder
	for _, file := range files {
		info, errStat := os.Stat(file.path)
		if errors.Is(errStat, os.ErrNotExist) || (errStat == nil && info.ModTime().Before(since)) {
			continue
		}
		if errStat != nil {
			return Unsynced{}, fmt.Errorf("logsync: stat log: %w", errStat)
		}
		for offset := int64(0); !out.Truncated; {
			// Treating every file as current leaves out an unfinished last line.
			chunk, errRead := s.readChunk(file.path, offset, true)
			if errRead != nil {
				return Unsynced{}, errRead
			}
			if len(chunk) == 0 {
				break
			}
			text.Write(chunk)
			offset += int64(len(chunk))
			out.Truncated = text.Len() >= MaxUnsyncedBytes
		}
	}
	out.Text = text.String()
	return out, nil
}

// Run flushes on every tick until ctx ends, then makes one bounded final attempt. A failed flush is logged and retried on the next tick.
func (s *Syncer) Run(ctx context.Context, ticks <-chan time.Time) {
	for {
		select {
		case <-ctx.Done():
			final, cancel := context.WithTimeout(context.Background(), FinalFlushTimeout)
			if err := s.Flush(final); err != nil {
				log.Warnf("logsync: final flush: %v", err)
			}
			cancel()
			return
		case <-ticks:
			if err := s.Flush(ctx); err != nil {
				log.Warnf("logsync: flush: %v", err)
			}
		}
	}
}

// Decode returns the log text of one stored batch.
func Decode(data []byte) (string, error) {
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return "", fmt.Errorf("logsync: open batch: %w", err)
	}
	defer func() { _ = zr.Close() }()
	text, err := io.ReadAll(io.LimitReader(zr, maxDecodedBytes+1))
	if err != nil {
		return "", fmt.Errorf("logsync: read batch: %w", err)
	}
	if len(text) > maxDecodedBytes {
		return "", fmt.Errorf("logsync: batch expands beyond %d bytes", maxDecodedBytes)
	}
	return string(text), nil
}
