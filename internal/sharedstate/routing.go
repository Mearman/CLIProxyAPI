package sharedstate

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"

	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	log "github.com/sirupsen/logrus"
)

// RoutingKey is the object key of the session routing table shared by every instance. An absent object means no rules: every session uses the existing selection.
const RoutingKey = "routing/rules.json"

const routingFile = "rules.json"

// RoutingConfig configures a RoutingStore.
type RoutingConfig struct {
	// Dir is the local directory holding the copy of the last valid table, read at start so a restart while the store is unreachable keeps routing.
	Dir string
	// Remote is the shared object store.
	Remote Remote
	// Router receives every valid table.
	Router *cliproxyauth.SessionRouter
}

// RoutingStore reads the session routing table from the shared store in the background and hands it to the router, so rules and bindings change without a restart. Requests never wait on the store: an unreachable store leaves the router on the last valid table, and a malformed table is reported at error level, once per stored version, and ignored.
type RoutingStore struct {
	cfg RoutingConfig

	// syncMu serialises Sync.
	syncMu sync.Mutex
	// etag is the ETag of the object last read, valid or not, so an unchanged object is not downloaded or reported again.
	etag string
	// present records whether the router holds a table from the store or the local copy.
	present bool
}

// NewRoutingStore prepares the local directory and applies the local copy saved by an earlier run, if it is valid.
func NewRoutingStore(cfg RoutingConfig) (*RoutingStore, error) {
	if strings.TrimSpace(cfg.Dir) == "" {
		return nil, errors.New("sharedstate: directory is required")
	}
	if cfg.Remote == nil {
		return nil, errors.New("sharedstate: remote is required")
	}
	if cfg.Router == nil {
		return nil, errors.New("sharedstate: router is required")
	}
	if err := os.MkdirAll(cfg.Dir, 0o700); err != nil {
		return nil, fmt.Errorf("sharedstate: create directory: %w", err)
	}
	s := &RoutingStore{cfg: cfg}
	local, err := os.ReadFile(filepath.Join(cfg.Dir, routingFile))
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return nil, fmt.Errorf("sharedstate: read local routing table: %w", err)
	default:
		table, errParse := cliproxyauth.ParseSessionRoutingTable(local)
		if errParse != nil {
			log.Errorf("sharedstate: ignoring the local copy of the routing table: %v", errParse)
			break
		}
		cfg.Router.SetTable(table)
		s.present = true
		log.Infof("sharedstate: session routing table loaded from the local copy: %d rules, %d bindings", len(table.Rules), len(table.Bindings))
	}
	return s, nil
}

// Sync reads the routing table when its object changed. A deleted object clears the table; a malformed one is reported and leaves the current table in place.
func (s *RoutingStore) Sync(ctx context.Context) error {
	s.syncMu.Lock()
	defer s.syncMu.Unlock()

	objects, err := s.cfg.Remote.ListShared(ctx, path.Dir(RoutingKey)+"/")
	if err != nil {
		return fmt.Errorf("sharedstate: list routing table: %w", err)
	}
	var current *Object
	for i := range objects {
		if objects[i].Key == RoutingKey {
			current = &objects[i]
			break
		}
	}
	if current == nil {
		if s.present || s.etag != "" {
			s.cfg.Router.SetTable(cliproxyauth.SessionRoutingTable{Version: cliproxyauth.SessionRoutingFormat})
			if errRemove := os.Remove(filepath.Join(s.cfg.Dir, routingFile)); errRemove != nil && !errors.Is(errRemove, os.ErrNotExist) {
				return fmt.Errorf("sharedstate: remove local routing table: %w", errRemove)
			}
			s.present, s.etag = false, ""
			log.Infof("sharedstate: session routing table removed from the store; every session uses the existing selection")
		}
		return nil
	}
	if current.ETag != "" && current.ETag == s.etag {
		return nil
	}
	data, err := s.cfg.Remote.GetShared(ctx, RoutingKey)
	if err != nil {
		return fmt.Errorf("sharedstate: download %s: %w", RoutingKey, err)
	}
	s.etag = current.ETag
	table, err := cliproxyauth.ParseSessionRoutingTable(data)
	if err != nil {
		log.Errorf("sharedstate: rejected the session routing table %s (ETag %s), keeping the previous one: %v", RoutingKey, current.ETag, err)
		return nil
	}
	if err = writeFileAtomic(filepath.Join(s.cfg.Dir, routingFile), data); err != nil {
		return fmt.Errorf("sharedstate: keep %s: %w", RoutingKey, err)
	}
	s.cfg.Router.SetTable(table)
	s.present = true
	log.Infof("sharedstate: session routing table loaded: %d rules, %d bindings", len(table.Rules), len(table.Bindings))
	return nil
}

// Run syncs on every tick until ctx ends. A failed sync is logged and retried on the next tick.
func (s *RoutingStore) Run(ctx context.Context, ticks <-chan time.Time) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticks:
			if err := s.Sync(ctx); err != nil {
				log.Warnf("sharedstate: routing sync: %v", err)
			}
		}
	}
}
