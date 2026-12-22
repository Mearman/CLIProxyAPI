package registry

import (
	"context"
	"errors"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// recoveringUpdater builds an updater whose source fails until up is set, and whose waits are released by the test.
func recoveringUpdater(t *testing.T, up *atomic.Bool) (*catalogUpdater, chan time.Duration, chan time.Time, chan string) {
	t.Helper()
	waits, release, published := make(chan time.Duration), make(chan time.Time), make(chan string, 64)
	u := &catalogUpdater{
		name: "test",
		fetch: func(context.Context, string) ([]byte, error) {
			if up.Load() {
				return []byte("fetched"), nil
			}
			return nil, errors.New("unreachable")
		},
		publish: func(data []byte) ([]string, error) {
			if string(data) == "corrupt" {
				return nil, errors.New("invalid")
			}
			published <- string(data)
			return nil, nil
		},
		after: func(d time.Duration) <-chan time.Time { waits <- d; return release },
	}
	return u, waits, release, published
}

func useCatalogCache(t *testing.T) {
	t.Helper()
	SetCatalogCacheDir(t.TempDir())
	t.Cleanup(func() { SetCatalogCacheDir("") })
}

func TestCatalogColdStartRetriesUntilTheSourceRecovers(t *testing.T) {
	useCatalogCache(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var up atomic.Bool
	u, waits, release, published := recoveringUpdater(t, &up)
	u.configure(ctx, "")

	want := catalogRetryMinDelay
	for range 12 {
		if got := <-waits; got != want {
			t.Fatalf("retry delay = %v, want %v", got, want)
		}
		want = min(want*2, catalogRetryMaxDelay)
		if state := u.state(); !state.Degraded || state.Origin != CatalogOriginEmbedded {
			t.Fatalf("state while unreachable = %+v", state)
		}
		release <- time.Time{}
	}
	<-waits
	up.Store(true)
	release <- time.Time{}
	if got := <-waits; got != ModelsRefreshInterval {
		t.Fatalf("delay after recovery = %v", got)
	}
	if got := <-published; got != "fetched" {
		t.Fatalf("published %q", got)
	}
	if state := u.state(); state.Degraded || state.Origin != CatalogOriginFetched {
		t.Fatalf("state after recovery = %+v", state)
	}
	saved, errRead := os.ReadFile(catalogCachePath("test", ""))
	if errRead != nil || string(saved) != "fetched" {
		t.Fatalf("saved catalog = %q, %v", saved, errRead)
	}
}

func TestCatalogColdStartServesTheSavedCatalog(t *testing.T) {
	useCatalogCache(t)
	if err := writeCatalogCache(catalogCachePath("test", ""), []byte("saved")); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var up atomic.Bool
	u, waits, _, published := recoveringUpdater(t, &up)
	u.configure(ctx, "")
	// Published synchronously, before any fetch has run.
	select {
	case got := <-published:
		if got != "saved" {
			t.Fatalf("published %q", got)
		}
	default:
		t.Fatal("saved catalog was not published by configure")
	}
	<-waits
	if state := u.state(); !state.Degraded || state.Origin != CatalogOriginCache {
		t.Fatalf("state = %+v", state)
	}
}

func TestCatalogCacheIsIgnoredWhenCorruptForeignOrEmbedded(t *testing.T) {
	useCatalogCache(t)
	for source, data := range map[string]string{"": "corrupt", "/other/source.json": "saved"} {
		if err := writeCatalogCache(catalogCachePath("test", source), []byte(data)); err != nil {
			t.Fatal(err)
		}
	}
	var up atomic.Bool
	for _, source := range []string{"", "/configured/source.json"} {
		ctx, cancel := context.WithCancel(context.Background())
		u, waits, _, published := recoveringUpdater(t, &up)
		u.configure(ctx, source)
		<-waits
		cancel()
		if len(published) != 0 || u.state().Origin != CatalogOriginEmbedded {
			t.Fatalf("source %q served a catalog it should not have", source)
		}
	}
	if path := catalogCachePath("test", embeddedCatalogSource); path != "" {
		t.Fatalf("embedded source has a cache path %q", path)
	}
}

func TestCatalogOnDemandRefreshClearsDegradedAndSaves(t *testing.T) {
	useCatalogCache(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var up atomic.Bool
	u, waits, _, published := recoveringUpdater(t, &up)
	u.configure(ctx, "")
	<-waits
	up.Store(true)
	if _, err := u.refreshOnDemand(ctx, "", nil); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal([]string{<-published}, []string{"fetched"}) || u.state().Degraded {
		t.Fatalf("state = %+v", u.state())
	}
	if saved, err := os.ReadFile(catalogCachePath("test", "")); err != nil || string(saved) != "fetched" {
		t.Fatalf("saved catalog = %q, %v", saved, err)
	}
}

// Auth directories are walked recursively for .json files and the cache can sit beneath one.
func TestCatalogCacheFilesAreNeverMistakenForCredentials(t *testing.T) {
	useCatalogCache(t)
	for _, name := range []string{"models", "codex", "devin"} {
		path := catalogCachePath(name, "")
		if err := writeCatalogCache(path, []byte("{}")); err != nil {
			t.Fatal(err)
		}
		if strings.HasSuffix(strings.ToLower(path), ".json") {
			t.Fatalf("cache file %s would be read as a credential", path)
		}
	}
}
