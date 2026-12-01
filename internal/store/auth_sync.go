package store

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/misc"
	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	log "github.com/sirupsen/logrus"
)

// DefaultAuthSyncInterval is how often a running instance compares the shared credential store with its local spool when no interval is configured.
const DefaultAuthSyncInterval = time.Minute

// AuthSyncer is a store that can bring its local credential spool up to date with the shared store in one pass.
type AuthSyncer interface {
	SyncAuth(ctx context.Context) error
}

// ParseAuthSyncInterval reads a sync interval setting. An empty value selects DefaultAuthSyncInterval; "0", "off", "false" and "disabled" turn the periodic sync off and return zero; anything else must be a positive Go duration.
func ParseAuthSyncInterval(value string) (time.Duration, error) {
	trimmed := strings.ToLower(strings.TrimSpace(value))
	switch trimmed {
	case "":
		return DefaultAuthSyncInterval, nil
	case "0", "off", "false", "disabled":
		return 0, nil
	}
	interval, errParse := time.ParseDuration(trimmed)
	if errParse != nil {
		return 0, fmt.Errorf("invalid credential sync interval %q: %w", value, errParse)
	}
	if interval < 0 {
		return 0, fmt.Errorf("invalid credential sync interval %q: must not be negative", value)
	}
	return interval, nil
}

// StartAuthSync runs a sync pass every interval until ctx is cancelled. Each pass is bounded by the interval so a stalled connection cannot hold the loop. A zero interval starts nothing.
func StartAuthSync(ctx context.Context, syncer AuthSyncer, interval time.Duration) {
	if syncer == nil || interval <= 0 {
		return
	}
	ticker := time.NewTicker(interval)
	go func() {
		defer ticker.Stop()
		runAuthSync(ctx, syncer, ticker.C, interval)
	}()
}

// runAuthSync performs one pass per tick until ctx is cancelled or ticks closes. Each pass only refreshes credential material from the store (credential acquisition), which is why it carries a deadline.
func runAuthSync(ctx context.Context, syncer AuthSyncer, ticks <-chan time.Time, passTimeout time.Duration) {
	for {
		select {
		case <-ctx.Done():
			return
		case _, ok := <-ticks:
			if !ok {
				return
			}
			passCtx, cancel := context.WithTimeout(ctx, passTimeout)
			// SyncAuth reports and logs its own failures; the next tick retries.
			_ = syncer.SyncAuth(passCtx)
			cancel()
		}
	}
}

// authBaseline is the content this instance last read from or wrote to the store for one credential. version is the store's change token for that content (an object ETag or a digest of the stored row); it is empty when the content was taken from the local spool without the store confirming it.
type authBaseline struct {
	data    []byte
	version string
	// seq orders baselines so a pass can tell which were recorded after it began.
	seq uint64
}

// authMirror tracks the local spool against the shared store. Every method requires the owning store's mutex, which also serialises Save, Delete and PersistAuthFiles, so a sync pass never interleaves with a local write of the same file.
type authMirror struct {
	baselines map[string]authBaseline
	seq       uint64
	// outage is set while the store is unreachable, so each outage is logged once.
	outage bool
}

func (m *authMirror) baseline(rel string) (authBaseline, bool) {
	b, ok := m.baselines[rel]
	return b, ok
}

func (m *authMirror) record(rel string, data []byte, version string) {
	if m.baselines == nil {
		m.baselines = make(map[string]authBaseline)
	}
	m.seq++
	m.baselines[rel] = authBaseline{data: append([]byte(nil), data...), version: version, seq: m.seq}
}

// sequence returns a mark that later records exceed. A pass takes it before reading the store; a baseline recorded after the mark comes from a local write newer than anything the pass read, so the pass leaves that credential alone.
func (m *authMirror) sequence() uint64 {
	return m.seq
}

func (m *authMirror) forget(rel string) {
	delete(m.baselines, rel)
}

func (m *authMirror) reset() {
	m.baselines = make(map[string]authBaseline)
}

// seedFromSpool records every spool file as the last known store content with no confirmed version. It is used when the instance starts without reaching the store: local changes made after this point are then recognised as newer than the store, while files that never change locally take the store's version once it is reachable, exactly as a start-up sync would have.
func (m *authMirror) seedFromSpool(authDir string) error {
	m.reset()
	return filepath.WalkDir(authDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() || !strings.HasSuffix(strings.ToLower(d.Name()), ".json") {
			return nil
		}
		data, errRead := os.ReadFile(path)
		if errRead != nil {
			return errRead
		}
		rel, errRel := filepath.Rel(authDir, path)
		if errRel != nil {
			return errRel
		}
		m.record(filepath.ToSlash(rel), data, "")
		return nil
	})
}

// unchanged reports whether local is exactly what the store has confirmed it holds for rel. Uploading it again would at best repeat the stored content and at worst replace a newer credential written since, so callers skip the upload.
func (m *authMirror) unchanged(rel string, local []byte) bool {
	b, ok := m.baselines[rel]
	return ok && b.version != "" && jsonEqual(local, b.data)
}

// applyRemote brings the spool file for rel in line with the stored content data, unless this instance holds newer local state for it or wrote it after the pass began (since). It reports whether the spool file was written.
func (m *authMirror) applyRemote(rel, path string, data []byte, version string, since uint64) (bool, error) {
	if b, ok := m.baseline(rel); ok && b.seq > since {
		return false, nil
	}
	local, errRead := os.ReadFile(path)
	localExists := errRead == nil
	if errRead != nil && !errors.Is(errRead, fs.ErrNotExist) {
		return false, fmt.Errorf("read spool auth %s: %w", rel, errRead)
	}
	baseline, hasBaseline := m.baseline(rel)
	if !remoteAuthWins(local, localExists, baseline, hasBaseline, data) {
		// Keep the local state, but remember what the store holds so that later passes and uploads compare against the store's current content.
		m.record(rel, data, version)
		return false, nil
	}
	m.record(rel, data, version)
	if localExists && jsonEqual(local, data) {
		return false, nil
	}
	if errWrite := misc.WriteFileAtomic(path, data, 0o600); errWrite != nil {
		return false, fmt.Errorf("write spool auth %s: %w", rel, errWrite)
	}
	return true, nil
}

// removeVanished deletes spool files for credentials missing from a complete store listing taken after since. A file is removed only when the store had confirmed it and the local copy has not changed since; anything else is local state that the store never held or that this instance has changed, and is kept.
func (m *authMirror) removeVanished(present map[string]struct{}, since uint64, pathFor func(rel string) (string, error)) error {
	for rel, baseline := range m.baselines {
		if _, ok := present[rel]; ok || baseline.seq > since {
			continue
		}
		path, errPath := pathFor(rel)
		if errPath != nil {
			log.WithError(errPath).Warnf("credential sync: skipping %s outside the spool", rel)
			continue
		}
		local, errRead := os.ReadFile(path)
		if errors.Is(errRead, fs.ErrNotExist) {
			m.forget(rel)
			continue
		}
		if errRead != nil {
			return fmt.Errorf("read spool auth %s: %w", rel, errRead)
		}
		if baseline.version == "" || !jsonEqual(local, baseline.data) {
			continue
		}
		// Forget first: the watcher's removal event must not delete the record again, and no baseline means PersistAuthFiles skips that delete.
		m.forget(rel)
		if errRemove := os.Remove(path); errRemove != nil && !errors.Is(errRemove, fs.ErrNotExist) {
			return fmt.Errorf("remove spool auth %s: %w", rel, errRemove)
		}
	}
	return nil
}

// observe logs a pass result once per change between reachable and unreachable.
func (m *authMirror) observe(backend string, errPass error) {
	if errPass != nil {
		if !m.outage {
			m.outage = true
			log.Warnf("%s: credential store unreachable; serving credentials from the local spool and retrying on the next sync: %v", backend, errPass)
			return
		}
		log.Debugf("%s: credential store still unreachable: %v", backend, errPass)
		return
	}
	if m.outage {
		m.outage = false
		log.Infof("%s: credential store reachable again; local spool synchronised", backend)
	}
}

// remoteAuthWins decides whether the stored content replaces the spool file. It applies the stale-write rule from the other direction, comparing the refresh and access tokens as conditional saves do (cliproxyauth.CredentialTokensFromJSON): a local copy that carries tokens the store never held is a local refresh and is kept; a local change that left the tokens alone gives way only once the store holds other tokens.
func remoteAuthWins(local []byte, localExists bool, baseline authBaseline, hasBaseline bool, remote []byte) bool {
	if !localExists {
		// Without a baseline this credential is new to this instance. With one, the file was deleted here and that deletion is newer local state.
		return !hasBaseline
	}
	if jsonEqual(local, remote) || !hasBaseline {
		// No record of what the store held: the store wins, as at start-up.
		return true
	}
	if jsonEqual(local, baseline.data) {
		return true
	}
	baseTokens := cliproxyauth.CredentialTokensFromJSON(baseline.data)
	if cliproxyauth.CredentialTokensFromJSON(local) != baseTokens {
		return false
	}
	return cliproxyauth.CredentialTokensFromJSON(remote) != baseTokens
}

// startFromSpool serves a start-up that could not reach the store from the local spool. The spool is usable when its config file exists and parses; otherwise errStore is returned unchanged, so an instance with neither fails as it always has. Every spooled credential is seeded as the last known store content, and the outage is recorded so it is logged once.
func (m *authMirror) startFromSpool(backend, configPath, authDir string, optional bool, errStore error) (*config.Config, error) {
	cfg, errSpool := loadSpoolConfig(configPath, optional)
	if errSpool != nil {
		return nil, errStore
	}
	if errSeed := m.seedFromSpool(authDir); errSeed != nil {
		return nil, errors.Join(errStore, fmt.Errorf("read spooled credentials: %w", errSeed))
	}
	m.outage = true
	log.Warnf("%s: credential store unreachable at start-up; starting from the local spool in %s and retrying on the next sync: %v", backend, filepath.Dir(configPath), errStore)
	return cfg, nil
}

// loadSpoolConfig returns the configuration in the local spool, or an error when the spool holds no config or it does not parse.
func loadSpoolConfig(path string, optional bool) (*config.Config, error) {
	local, errLocal := readLocalConfigSnapshot(path)
	if errLocal != nil {
		return nil, errLocal
	}
	if local == nil {
		return nil, fmt.Errorf("no spooled config at %s", path)
	}
	prepared, errPrepare := config.PrepareConfigBytesForUploadWithOptional(local.Bytes(), optional)
	if errPrepare != nil {
		return nil, errPrepare
	}
	return config.ParsePreparedConfigBytes(prepared)
}
