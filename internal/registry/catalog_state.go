package registry

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	log "github.com/sirupsen/logrus"
)

// Backoff bounds for retrying a catalog whose refresh failed. The delay doubles from the minimum up to the maximum and attempts never stop, so a host that boots before its network recovers without a restart.
const (
	catalogRetryMinDelay = 2 * time.Second
	catalogRetryMaxDelay = 5 * time.Minute
)

// Origins of the catalog data a process is serving.
const (
	CatalogOriginEmbedded = "embedded"
	CatalogOriginCache    = "cache"
	CatalogOriginFetched  = "fetched"
)

// CatalogState describes the data one model catalog is currently serving.
type CatalogState struct {
	// Origin is one of the CatalogOrigin constants.
	Origin string `json:"origin"`
	// Degraded is true when the catalog is configured to be fetched and no fetch from the configured source has succeeded, so the data is a saved or compiled-in fallback.
	Degraded bool `json:"degraded"`
}

var catalogCacheDir atomic.Pointer[string]

// SetCatalogCacheDir sets the directory that keeps the last successfully fetched catalogs, and must be called before the updaters start. An empty directory disables the cache. The directory must not be one that is scanned for credentials or committed to a repository.
func SetCatalogCacheDir(dir string) { catalogCacheDir.Store(&dir) }

// catalogCachePath is keyed by source so that data saved from one source is never served for another. It is empty when nothing should be cached. The name does not end in .json because auth directories are walked for .json files, and the cache can sit beneath one.
func catalogCachePath(name, source string) string {
	dir := catalogCacheDir.Load()
	if dir == nil || *dir == "" || name == "" || source == embeddedCatalogSource || source == "disabled" {
		return ""
	}
	sum := sha256.Sum256([]byte(source))
	return filepath.Join(*dir, name+"-"+hex.EncodeToString(sum[:8])+".catalog")
}

func writeCatalogCache(path string, data []byte) (err error) {
	if errDir := os.MkdirAll(filepath.Dir(path), 0o700); errDir != nil {
		return errDir
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".catalog-*")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			if errRemove := os.Remove(tmp.Name()); errRemove != nil {
				log.Debugf("catalog cache cleanup failed: %v", errRemove)
			}
		}
	}()
	_, errWrite := tmp.Write(data)
	errSync := tmp.Sync()
	errClose := tmp.Close()
	for _, errStep := range []error{errWrite, errSync, errClose} {
		if errStep != nil {
			return errStep
		}
	}
	return os.Rename(tmp.Name(), path)
}

// restoreLocked publishes the saved catalog of the current source, if there is a valid one, and returns the providers it changed. The caller holds u.mu.
func (u *catalogUpdater) restoreLocked() []string {
	path := catalogCachePath(u.name, u.source)
	if path == "" {
		return nil
	}
	data, errRead := os.ReadFile(path)
	if errRead != nil {
		if !os.IsNotExist(errRead) {
			log.Warnf("saved %s model catalog could not be read: %v", u.name, errRead)
		}
		return nil
	}
	changed, errPublish := u.publish(data)
	if errPublish != nil {
		log.Warnf("saved %s model catalog rejected: %v", u.name, errPublish)
		return nil
	}
	u.origin = CatalogOriginCache
	log.Infof("loaded saved %s model catalog", u.name)
	return changed
}

// publishFetchedLocked publishes data fetched from source and saves it. The caller holds u.mu.
func (u *catalogUpdater) publishFetchedLocked(source string, data []byte) ([]string, error) {
	changed, errPublish := u.publish(data)
	if errPublish != nil {
		return nil, errPublish
	}
	if source == embeddedCatalogSource {
		u.origin = CatalogOriginEmbedded
	} else {
		u.origin = CatalogOriginFetched
	}
	u.fresh = true
	if path := catalogCachePath(u.name, source); path != "" {
		if errWrite := writeCatalogCache(path, data); errWrite != nil {
			log.Warnf("%s model catalog could not be saved: %v", u.name, errWrite)
		}
	}
	return changed, nil
}

func (u *catalogUpdater) state() CatalogState {
	u.mu.Lock()
	defer u.mu.Unlock()
	origin := u.origin
	if origin == "" {
		origin = CatalogOriginEmbedded
	}
	remote := u.ctx != nil && u.source != embeddedCatalogSource && u.source != "disabled"
	return CatalogState{Origin: origin, Degraded: remote && !u.fresh}
}

// ModelCatalogStates reports what each model catalog is serving, keyed by catalog name.
func ModelCatalogStates() map[string]CatalogState {
	out := make(map[string]CatalogState, 3)
	for _, u := range []*catalogUpdater{generalCatalogUpdater, codexCatalogUpdater, devinCatalogUpdater} {
		out[u.name] = u.state()
	}
	return out
}

// run keeps one source refreshed: every ModelsRefreshInterval after a success, and with exponential backoff after a failure.
func (u *catalogUpdater) run(ctx context.Context, source string, generation uint64) {
	after := u.after
	if after == nil {
		after = time.After
	}
	delay := catalogRetryMinDelay
	for {
		wait := ModelsRefreshInterval
		if u.refresh(ctx, source, generation) {
			delay = catalogRetryMinDelay
			if source == embeddedCatalogSource {
				return
			}
		} else {
			wait = delay
			delay = min(delay*2, catalogRetryMaxDelay)
		}
		select {
		case <-ctx.Done():
			return
		case <-after(wait):
		}
	}
}
