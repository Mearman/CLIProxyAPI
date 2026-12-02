package sharedstate

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/MoeForge/moego/json"
	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	log "github.com/sirupsen/logrus"
)

const (
	// CooldownKeyPrefix is the object key prefix of the cooldown snapshots, followed by the host name and ".json".
	CooldownKeyPrefix = "cooldown"

	// FinalSyncTimeout bounds the upload attempt made when a loop stops.
	FinalSyncTimeout = 10 * time.Second

	ownFile        = "own.json"
	peersDir       = "peers"
	snapshotSuffix = ".json"
	snapshotFormat = 1
)

// CooldownConfig configures a CooldownStore.
type CooldownConfig struct {
	// Dir is the local directory holding this instance's snapshot and the copies of the other instances' snapshots.
	Dir string
	// Host names this instance in the object keys.
	Host string
	// Remote is the shared object store.
	Remote Remote
}

// CooldownStore shares cooldown and quota state between instances. It implements the manager's cooldown state store, but Save and Load only touch local files: Sync does the store traffic.
//
// Each instance uploads one snapshot object of its own, replaced whenever its state changes, and keeps the last copy it downloaded of every other instance's snapshot. Load merges them per credential and model with the later retry deadline winning, so an earlier deadline from one instance never shortens a later one learned from another. Snapshots hold only runtime state, so a record that has expired is dropped on load.
type CooldownStore struct {
	cfg CooldownConfig

	mu sync.Mutex
	// own is the encoded snapshot of this instance, as last saved.
	own []byte
	// dirty is set while own has not been uploaded.
	dirty bool
	// etags records the ETag last downloaded for each other instance.
	etags map[string]string

	changes chan struct{}
	// syncMu serialises Sync so uploads and downloads do not interleave.
	syncMu sync.Mutex
}

type cooldownSnapshot struct {
	Version int                                `json:"version"`
	Host    string                             `json:"host"`
	Records []cliproxyauth.CooldownStateRecord `json:"records"`
}

// NewCooldownStore prepares the local directories and reads the snapshot saved by an earlier run, which the next Sync uploads.
func NewCooldownStore(cfg CooldownConfig) (*CooldownStore, error) {
	if strings.TrimSpace(cfg.Dir) == "" {
		return nil, errors.New("sharedstate: directory is required")
	}
	if err := checkHostName(cfg.Host); err != nil {
		return nil, err
	}
	if cfg.Remote == nil {
		return nil, errors.New("sharedstate: remote is required")
	}
	if err := os.MkdirAll(filepath.Join(cfg.Dir, peersDir), 0o700); err != nil {
		return nil, fmt.Errorf("sharedstate: create directory: %w", err)
	}
	s := &CooldownStore{cfg: cfg, etags: map[string]string{}, changes: make(chan struct{}, 1)}
	own, err := os.ReadFile(filepath.Join(cfg.Dir, ownFile))
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return nil, fmt.Errorf("sharedstate: read own snapshot: %w", err)
	default:
		s.own = own
		s.dirty = true
	}
	return s, nil
}

func checkHostName(host string) error {
	if strings.TrimSpace(host) == "" || host == "." || host == ".." || strings.ContainsAny(host, "/\\") {
		return errors.New("sharedstate: host must be a non-empty name without path separators")
	}
	return nil
}

func ownKey(host string) string { return path.Join(CooldownKeyPrefix, host+snapshotSuffix) }

// Save records this instance's cooldown state in its local snapshot. It never contacts the store, and a state equal to the one already saved changes nothing.
func (s *CooldownStore) Save(_ context.Context, records []cliproxyauth.CooldownStateRecord) error {
	sorted := append([]cliproxyauth.CooldownStateRecord(nil), records...)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].AuthID != sorted[j].AuthID {
			return sorted[i].AuthID < sorted[j].AuthID
		}
		return sorted[i].Model < sorted[j].Model
	})
	encoded, err := json.Marshal(cooldownSnapshot{Version: snapshotFormat, Host: s.cfg.Host, Records: sorted})
	if err != nil {
		return fmt.Errorf("sharedstate: encode cooldown snapshot: %w", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if bytes.Equal(encoded, s.own) {
		return nil
	}
	if err = writeFileAtomic(filepath.Join(s.cfg.Dir, ownFile), encoded); err != nil {
		return fmt.Errorf("sharedstate: save own snapshot: %w", err)
	}
	s.own = encoded
	s.dirty = true
	return nil
}

// Load returns the merged cooldown state of this instance and the last copy seen of every other instance. It reads local files only.
func (s *CooldownStore) Load(_ context.Context) ([]cliproxyauth.CooldownStateRecord, error) {
	s.mu.Lock()
	own := s.own
	s.mu.Unlock()

	type key struct{ authID, model string }
	merged := map[key]cliproxyauth.CooldownStateRecord{}
	now := time.Now()
	add := func(data []byte, source string) {
		var snapshot cooldownSnapshot
		if err := json.Unmarshal(data, &snapshot); err != nil {
			log.Warnf("sharedstate: ignore unreadable cooldown snapshot %s: %v", source, err)
			return
		}
		for _, record := range snapshot.Records {
			if strings.TrimSpace(record.AuthID) == "" || !record.NextRetryAfter.After(now) {
				continue
			}
			k := key{strings.TrimSpace(record.AuthID), strings.TrimSpace(record.Model)}
			current, seen := merged[k]
			if !seen || record.NextRetryAfter.After(current.NextRetryAfter) ||
				(record.NextRetryAfter.Equal(current.NextRetryAfter) && record.UpdatedAt.After(current.UpdatedAt)) {
				merged[k] = record
			}
		}
	}
	if len(own) > 0 {
		add(own, "own")
	}
	entries, err := os.ReadDir(filepath.Join(s.cfg.Dir, peersDir))
	if err != nil {
		return nil, fmt.Errorf("sharedstate: list peer snapshots: %w", err)
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), snapshotSuffix) {
			continue
		}
		data, errRead := os.ReadFile(filepath.Join(s.cfg.Dir, peersDir, entry.Name()))
		if errRead != nil {
			log.Warnf("sharedstate: read peer snapshot %s: %v", entry.Name(), errRead)
			continue
		}
		add(data, entry.Name())
	}

	out := make([]cliproxyauth.CooldownStateRecord, 0, len(merged))
	for _, record := range merged {
		out = append(out, record)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].AuthID != out[j].AuthID {
			return out[i].AuthID < out[j].AuthID
		}
		return out[i].Model < out[j].Model
	})
	return out, nil
}

// Sync uploads this instance's snapshot when it changed and downloads the snapshots of other instances that changed. A failed upload stays pending for the next call. The first error is returned after the whole pass has been tried.
func (s *CooldownStore) Sync(ctx context.Context) error {
	s.syncMu.Lock()
	defer s.syncMu.Unlock()

	var errs []error
	s.mu.Lock()
	own, dirty := s.own, s.dirty
	s.mu.Unlock()
	if dirty {
		if err := s.cfg.Remote.PutShared(ctx, ownKey(s.cfg.Host), own); err != nil {
			errs = append(errs, fmt.Errorf("sharedstate: upload cooldown snapshot: %w", err))
		} else {
			s.mu.Lock()
			// A Save that ran during the upload leaves its newer snapshot pending.
			if bytes.Equal(s.own, own) {
				s.dirty = false
			}
			s.mu.Unlock()
		}
	}

	objects, err := s.cfg.Remote.ListShared(ctx, CooldownKeyPrefix+"/")
	if err != nil {
		return errors.Join(append(errs, fmt.Errorf("sharedstate: list cooldown snapshots: %w", err))...)
	}
	changed := false
	for _, object := range objects {
		name := path.Base(object.Key)
		host := strings.TrimSuffix(name, snapshotSuffix)
		if !strings.HasSuffix(name, snapshotSuffix) || host == s.cfg.Host || checkHostName(host) != nil {
			continue
		}
		if s.etags[host] == object.ETag && object.ETag != "" {
			continue
		}
		data, errGet := s.cfg.Remote.GetShared(ctx, object.Key)
		if errGet != nil {
			errs = append(errs, fmt.Errorf("sharedstate: download %s: %w", object.Key, errGet))
			continue
		}
		var probe cooldownSnapshot
		if errDecode := json.Unmarshal(data, &probe); errDecode != nil {
			errs = append(errs, fmt.Errorf("sharedstate: %s is not a cooldown snapshot: %w", object.Key, errDecode))
			continue
		}
		if errWrite := writeFileAtomic(filepath.Join(s.cfg.Dir, peersDir, host+snapshotSuffix), data); errWrite != nil {
			errs = append(errs, fmt.Errorf("sharedstate: keep %s: %w", object.Key, errWrite))
			continue
		}
		s.etags[host] = object.ETag
		changed = true
	}
	if changed {
		select {
		case s.changes <- struct{}{}:
		default:
		}
	}
	return errors.Join(errs...)
}

// Run syncs on every tick until ctx ends, then makes one bounded final attempt. A failed sync is logged and retried on the next tick.
func (s *CooldownStore) Run(ctx context.Context, ticks <-chan time.Time) {
	for {
		select {
		case <-ctx.Done():
			final, cancel := context.WithTimeout(context.Background(), FinalSyncTimeout)
			if err := s.Sync(final); err != nil {
				log.Warnf("sharedstate: final cooldown sync: %v", err)
			}
			cancel()
			return
		case <-ticks:
			if err := s.Sync(ctx); err != nil {
				log.Warnf("sharedstate: cooldown sync: %v", err)
			}
		}
	}
}

// Changes signals that a Sync brought in a snapshot from another instance, so the state loaded from this store should be applied again. Signals that arrive while one is pending are merged into it.
func (s *CooldownStore) Changes() <-chan struct{} { return s.changes }
