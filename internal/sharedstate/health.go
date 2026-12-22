package sharedstate

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"path"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/MoeForge/moego/json"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/util"
	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	coreusage "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/usage"
	log "github.com/sirupsen/logrus"
)

const (
	// HealthKeyPrefix is the object key prefix of the health records, followed by the host name and ".json".
	HealthKeyPrefix = "health"

	// MaxErrorBytes bounds the stored text of the last error.
	MaxErrorBytes = 512

	// HeartbeatInterval is the longest an instance leaves its health record unwritten while nothing in it changes, so a reader can tell a running instance that served no request from one that stopped.
	HeartbeatInterval = 5 * time.Minute

	healthFormat = 6
)

// HealthConfig configures a HealthStore.
type HealthConfig struct {
	// Host names this instance in the object key.
	Host string
	// BinaryVersion is the version of the running binary, stored in the record.
	BinaryVersion string
	// Remote is the shared object store.
	Remote Remote
	// SyncInterval is the period Sync is called at. It bounds how late a heartbeat can be written past HeartbeatInterval.
	SyncInterval time.Duration
	// Now supplies the time the record is stamped with. Zero means time.Now.
	Now func() time.Time
	// Router is the session router whose counts the record carries; nil leaves them zero.
	Router *cliproxyauth.SessionRouter
	// Catalogs supplies what each model catalog is serving; nil leaves them out of the record.
	Catalogs func() map[string]registry.CatalogState
	// UnknownModels supplies the requests refused for their model; nil leaves them out of the record.
	UnknownModels func(now time.Time) registry.UnknownModels
	// InFlight supplies the requests executing now; nil, or a nil result, leaves them out of the record.
	InFlight func() *InFlight
}

// InFlight counts the requests an instance is executing.
type InFlight struct {
	Total      int64            `json:"total"`
	ByProvider map[string]int64 `json:"by_provider"`
}

// Health is the small record each instance keeps about itself in the shared store, so the state of every instance can be read without reaching it.
type Health struct {
	Version       int       `json:"version"`
	Host          string    `json:"host"`
	BinaryVersion string    `json:"binary_version"`
	StartedAt     time.Time `json:"started_at"`
	// HeartbeatAt is the time this record was written. Absent from records written before format 2.
	HeartbeatAt *time.Time `json:"heartbeat_at,omitempty"`
	// HeartbeatEverySeconds is the longest gap between two writes of a running instance's record: HeartbeatInterval plus one sync period.
	HeartbeatEverySeconds int64      `json:"heartbeat_every_seconds,omitempty"`
	LastSuccessAt         *time.Time `json:"last_success_at,omitempty"`
	// LastFailureAt is the time of the last request that failed.
	LastFailureAt *time.Time `json:"last_failure_at,omitempty"`
	LastErrorAt   *time.Time `json:"last_error_at,omitempty"`
	LastError     string     `json:"last_error,omitempty"`
	// ErrorCount is the number of error-level log lines written since this run started.
	ErrorCount int64 `json:"error_count"`
	// RoutedSessions, UnroutedSessions and UnservedSessions count the Claude Code sessions since this run started that a routing rule or binding served, that no rule or binding matched, and that matched one no login could serve (see cliproxyauth.SessionRouteCounts). Absent from records written before format 3.
	RoutedSessions   int64 `json:"routed_sessions"`
	UnroutedSessions int64 `json:"unrouted_sessions"`
	UnservedSessions int64 `json:"unserved_sessions"`
	// CatalogsDegraded is true while any model catalog is serving a fallback, and Catalogs says which and from where. Absent from records written before format 4.
	CatalogsDegraded bool                             `json:"catalogs_degraded"`
	Catalogs         map[string]registry.CatalogState `json:"catalogs,omitempty"`
	// RecentUnknownModelRefusals counts the requests refused in the past registry.UnknownModelWindow because no provider serves their model. LastUnknownModel and LastUnknownModelAt describe the latest and are omitted when there was none in that window. Absent from records written before format 5.
	RecentUnknownModelRefusals int        `json:"recent_unknown_model_refusals"`
	LastUnknownModel           string     `json:"last_unknown_model,omitempty"`
	LastUnknownModelAt         *time.Time `json:"last_unknown_model_at,omitempty"`
	// InFlight is the count at the time of writing. Absent from records written before format 6.
	InFlight *InFlight `json:"in_flight,omitempty"`
	// UTCOffsetSeconds is the offset from UTC of the zone this instance writes its log timestamps in. Absent from records written before format 6.
	UTCOffsetSeconds *int `json:"utc_offset_seconds,omitempty"`
}

// HealthStore keeps this instance's health record in memory and uploads it when it changes, and at least once per HeartbeatInterval while it does not. It is both a usage plugin, which notes finished requests, and a logrus hook, which notes error lines. Both only update memory: the store is contacted by Sync alone, from a background loop, so a request never waits on it.
type HealthStore struct {
	cfg HealthConfig

	mu     sync.Mutex
	health Health

	// syncMu serialises Sync so uploads do not interleave.
	syncMu sync.Mutex
	// uploaded is the encoded record last stored, without its heartbeat time: a record whose content equals it need not replace it until the heartbeat is due.
	uploaded []byte
	// writtenAt is the heartbeat time of the record last stored, zero before the first.
	writtenAt time.Time
}

// NewHealthStore starts the record of a new run.
func NewHealthStore(cfg HealthConfig) (*HealthStore, error) {
	if err := checkHostName(cfg.Host); err != nil {
		return nil, err
	}
	if cfg.Remote == nil {
		return nil, errors.New("sharedstate: remote is required")
	}
	if cfg.SyncInterval <= 0 {
		return nil, fmt.Errorf("sharedstate: sync interval must be positive, got %v", cfg.SyncInterval)
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &HealthStore{cfg: cfg, health: Health{
		Version:       healthFormat,
		Host:          cfg.Host,
		BinaryVersion: cfg.BinaryVersion,
		StartedAt:     cfg.Now().UTC(),
		// Sync runs once per SyncInterval, so a heartbeat falls due at most one period after HeartbeatInterval.
		HeartbeatEverySeconds: int64((HeartbeatInterval + cfg.SyncInterval) / time.Second),
	}}, nil
}

// HandleUsage notes the time of a finished request, as the last success or the last failure. It never contacts the store.
func (h *HealthStore) HandleUsage(_ context.Context, record coreusage.Record) {
	at := record.RequestedAt
	if at.IsZero() {
		at = h.cfg.Now()
	}
	at = at.UTC()
	h.mu.Lock()
	defer h.mu.Unlock()
	last := &h.health.LastSuccessAt
	if record.Failed {
		last = &h.health.LastFailureAt
	}
	if *last == nil || at.After(**last) {
		*last = &at
	}
}

// Levels lists the log levels the store notes: the error levels only.
func (h *HealthStore) Levels() []log.Level {
	return []log.Level{log.PanicLevel, log.FatalLevel, log.ErrorLevel}
}

// Fire notes an error log line. It never logs and never contacts the store.
func (h *HealthStore) Fire(entry *log.Entry) error {
	at := entry.Time
	if at.IsZero() {
		at = h.cfg.Now()
	}
	at = at.UTC()
	h.mu.Lock()
	defer h.mu.Unlock()
	h.health.ErrorCount++
	h.health.LastErrorAt = &at
	// Redacted before it is shortened, so a cut cannot leave part of a credential unrecognisable.
	h.health.LastError = trimBytes(util.RedactLogText(entry.Message), MaxErrorBytes)
	return nil
}

// trimBytes shortens text to at most limit bytes without splitting a character.
func trimBytes(text string, limit int) string {
	if len(text) <= limit {
		return text
	}
	cut := limit
	for cut > 0 && !utf8.RuneStart(text[cut]) {
		cut--
	}
	return text[:cut]
}

func healthKey(host string) string { return path.Join(HealthKeyPrefix, host+snapshotSuffix) }

// Snapshot is the record as this instance would write it now, without a heartbeat time. It never contacts the store.
func (h *HealthStore) Snapshot() Health {
	h.mu.Lock()
	record := h.health
	h.mu.Unlock()
	counts := h.cfg.Router.Counts()
	record.RoutedSessions, record.UnroutedSessions, record.UnservedSessions = counts.Routed, counts.Unrouted, counts.Unserved
	if h.cfg.Catalogs != nil {
		record.Catalogs = h.cfg.Catalogs()
		for _, state := range record.Catalogs {
			record.CatalogsDegraded = record.CatalogsDegraded || state.Degraded
		}
	}
	if h.cfg.UnknownModels != nil {
		if refused := h.cfg.UnknownModels(h.cfg.Now()); refused.Count > 0 {
			// The name is client supplied, so it is bounded like the last error.
			record.RecentUnknownModelRefusals, record.LastUnknownModel, record.LastUnknownModelAt = refused.Count, trimBytes(util.RedactLogText(refused.Model), MaxErrorBytes), &refused.At
		}
	}
	if h.cfg.InFlight != nil {
		record.InFlight = h.cfg.InFlight()
	}
	_, offset := h.cfg.Now().Zone()
	record.UTCOffsetSeconds = &offset
	return record
}

// Sync uploads the record when its content differs from the one last stored, or when HeartbeatInterval has passed since the last write. Every write carries its own time as the heartbeat. A failed upload leaves the newest record pending for the next call.
func (h *HealthStore) Sync(ctx context.Context) error {
	h.syncMu.Lock()
	defer h.syncMu.Unlock()

	record := h.Snapshot()
	content, err := json.Marshal(record)
	if err != nil {
		return fmt.Errorf("sharedstate: encode health record: %w", err)
	}
	now := h.cfg.Now().UTC()
	due := h.writtenAt.IsZero() || now.Sub(h.writtenAt) >= HeartbeatInterval
	if !due && bytes.Equal(content, h.uploaded) {
		return nil
	}
	record.HeartbeatAt = &now
	encoded, err := json.Marshal(record)
	if err != nil {
		return fmt.Errorf("sharedstate: encode health record: %w", err)
	}
	if err = h.cfg.Remote.PutShared(ctx, healthKey(h.cfg.Host), encoded); err != nil {
		return fmt.Errorf("sharedstate: upload health record: %w", err)
	}
	h.uploaded = content
	h.writtenAt = now
	return nil
}

// Run syncs on every tick until ctx ends, then makes one bounded final attempt. A failed sync is logged and retried on the next tick.
func (h *HealthStore) Run(ctx context.Context, ticks <-chan time.Time) {
	for {
		select {
		case <-ctx.Done():
			final, cancel := context.WithTimeout(context.Background(), FinalSyncTimeout)
			if err := h.Sync(final); err != nil {
				log.Warnf("sharedstate: final health sync: %v", err)
			}
			cancel()
			return
		case <-ticks:
			if err := h.Sync(ctx); err != nil {
				log.Warnf("sharedstate: health sync: %v", err)
			}
		}
	}
}

// ListHealth reads the record of every instance that stored one, in host order. A record that cannot be read is left out and reported in the returned error.
func ListHealth(ctx context.Context, remote Remote) ([]Health, error) {
	objects, err := remote.ListShared(ctx, HealthKeyPrefix+"/")
	if err != nil {
		return nil, fmt.Errorf("sharedstate: list health records: %w", err)
	}
	var out []Health
	var errs []error
	for _, object := range objects {
		if !strings.HasSuffix(object.Key, snapshotSuffix) {
			continue
		}
		data, errGet := remote.GetShared(ctx, object.Key)
		if errGet != nil {
			errs = append(errs, fmt.Errorf("sharedstate: download %s: %w", object.Key, errGet))
			continue
		}
		var record Health
		if errDecode := json.Unmarshal(data, &record); errDecode != nil {
			errs = append(errs, fmt.Errorf("sharedstate: %s is not a health record: %w", object.Key, errDecode))
			continue
		}
		out = append(out, record)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Host < out[j].Host })
	return out, errors.Join(errs...)
}
