package store

import (
	"context"
	"encoding/xml"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/misc"
	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

const syncAuthID = "claude-sync.json"

// syncedStore is the surface of a shared-store backend that the sync tests drive.
type syncedStore interface {
	cliproxyauth.Store
	AuthSyncer
	AuthDir() string
	PersistAuthFiles(ctx context.Context, message string, paths ...string) error
}

// syncBackend is one shared store with any number of instances over it.
type syncBackend struct {
	// newInstance returns a new instance with its own spool, already started against the shared store.
	newInstance func(t *testing.T) syncedStore
	// setOutage makes every store request fail (true) or succeed again.
	setOutage func(bool)
	// failListingAfterFirstPage makes a listing fail after its first page, so the pass sees part of the store and then an error.
	failListingAfterFirstPage func(bool)
	// fetches counts credential downloads made by sync passes.
	fetches func() int64
}

func forEachSyncBackend(t *testing.T, run func(t *testing.T, backend syncBackend)) {
	t.Helper()
	t.Run("object", func(t *testing.T) { run(t, newObjectSyncBackend(t)) })
	t.Run("postgres", func(t *testing.T) { run(t, newPostgresSyncBackend(t)) })
}

// newPostgresSyncBackend shares one real PostgreSQL server between instances. An outage stops the server; downloads are counted at the credential read the sync uses.
func newPostgresSyncBackend(t *testing.T) syncBackend {
	t.Helper()
	server := startIntegrationPostgresServer(t)
	var fetches atomic.Int64
	return syncBackend{
		newInstance: func(t *testing.T) syncedStore {
			t.Helper()
			spool := t.TempDir()
			store := &PostgresStore{
				db:         server.db,
				cfg:        PostgresStoreConfig{ConfigTable: defaultConfigTable, AuthTable: defaultAuthTable, CooldownTable: defaultCooldownTable, OptionalConfig: true},
				spoolRoot:  spool,
				configPath: filepath.Join(spool, "config", "config.yaml"),
				authDir:    filepath.Join(spool, "auths"),
			}
			store.cooldownStore = &postgresCooldownStateStore{store: store}
			store.readAuthRecordFn = func(ctx context.Context, relID string) (*remoteConfigVersion, error) {
				fetches.Add(1)
				return store.readAuthRecord(ctx, relID)
			}
			if _, errBoot := store.BootstrapConfig(context.Background(), ""); errBoot != nil {
				t.Fatal(errBoot)
			}
			return store
		},
		setOutage: func(down bool) {
			if down {
				server.stop(t)
			} else {
				server.start(t)
			}
		},
		fetches: fetches.Load,
	}
}

// syncObjectServer is an S3-compatible fake for the sync tests: conditional writes, ListObjectsV2 with pagination, a switchable outage and a count of credential downloads.
type syncObjectServer struct {
	conditionalObjectServer
	outage         atomic.Bool
	failSecondPage atomic.Bool
	authGets       atomic.Int64
	pageSize       int
}

type syncListResult struct {
	XMLName               xml.Name           `xml:"ListBucketResult"`
	IsTruncated           bool               `xml:"IsTruncated"`
	NextContinuationToken string             `xml:"NextContinuationToken,omitempty"`
	Contents              []syncListContents `xml:"Contents"`
}

type syncListContents struct {
	Key  string `xml:"Key"`
	ETag string `xml:"ETag"`
}

func (s *syncObjectServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if s.outage.Load() {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	const bucket = "/test-bucket"
	if r.URL.Path == bucket || r.URL.Path == bucket+"/" {
		if r.Method == http.MethodGet && r.URL.Query().Get("list-type") == "2" {
			s.serveList(w, r)
			return
		}
		// Bucket existence checks and creation always succeed.
		w.WriteHeader(http.StatusOK)
		return
	}
	if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, bucket+"/auths/") {
		s.authGets.Add(1)
	}
	s.conditionalObjectServer.ServeHTTP(w, r)
}

func (s *syncObjectServer) serveList(w http.ResponseWriter, r *http.Request) {
	prefix := r.URL.Query().Get("prefix")
	token := r.URL.Query().Get("continuation-token")
	if token != "" && s.failSecondPage.Load() {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	s.mu.Lock()
	keys := make([]string, 0, len(s.objects))
	for path := range s.objects {
		key := strings.TrimPrefix(path, "/test-bucket/")
		if strings.HasPrefix(key, prefix) {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	start := 0
	if token != "" {
		start, _ = strconv.Atoi(token)
	}
	result := syncListResult{}
	for index := start; index < len(keys) && index < start+s.pageSize; index++ {
		result.Contents = append(result.Contents, syncListContents{Key: keys[index], ETag: objectETag(s.objects["/test-bucket/"+keys[index]])})
	}
	if start+s.pageSize < len(keys) {
		result.IsTruncated = true
		result.NextContinuationToken = strconv.Itoa(start + s.pageSize)
	}
	s.mu.Unlock()
	body, errMarshal := xml.Marshal(result)
	if errMarshal != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/xml")
	_, _ = w.Write(body)
}

func newObjectSyncBackend(t *testing.T) syncBackend {
	t.Helper()
	server := &syncObjectServer{conditionalObjectServer: conditionalObjectServer{objects: map[string][]byte{}}, pageSize: 1}
	httpServer := httptest.NewServer(server)
	t.Cleanup(httpServer.Close)
	return syncBackend{
		newInstance: func(t *testing.T) syncedStore {
			t.Helper()
			store, errNew := NewObjectTokenStore(ObjectStoreConfig{Endpoint: strings.TrimPrefix(httpServer.URL, "http://"), Bucket: "test-bucket", AccessKey: "synthetic", SecretKey: "synthetic", Region: "us-east-1", PathStyle: true, LocalRoot: t.TempDir(), OptionalConfig: true})
			if errNew != nil {
				t.Fatal(errNew)
			}
			if _, errBoot := store.BootstrapConfig(context.Background(), ""); errBoot != nil {
				t.Fatal(errBoot)
			}
			return store
		},
		setOutage:                 server.outage.Store,
		failListingAfterFirstPage: server.failSecondPage.Store,
		fetches:                   server.authGets.Load,
	}
}

func syncClaudeAuth(refreshToken string) *cliproxyauth.Auth {
	return &cliproxyauth.Auth{ID: syncAuthID, FileName: syncAuthID, Provider: "claude", Metadata: map[string]any{
		"type": "claude", "email": "user@example.com", "access_token": "access-" + refreshToken, "refresh_token": refreshToken,
	}}
}

func saveSyncAuth(t *testing.T, store syncedStore, auth *cliproxyauth.Auth) {
	t.Helper()
	if _, errSave := store.Save(cliproxyauth.WithAuthCreationIntent(context.Background()), auth); errSave != nil {
		t.Fatal(errSave)
	}
}

func syncPass(t *testing.T, store syncedStore) {
	t.Helper()
	if errSync := store.SyncAuth(context.Background()); errSync != nil {
		t.Fatalf("sync pass: %v", errSync)
	}
}

// spoolDocument returns the spooled credential, or ok=false when the file is absent.
func spoolDocument(t *testing.T, store syncedStore, name string) (ojson.Result, bool) {
	t.Helper()
	data, errRead := os.ReadFile(filepath.Join(store.AuthDir(), name))
	if os.IsNotExist(errRead) {
		return ojson.Result{}, false
	}
	if errRead != nil {
		t.Fatal(errRead)
	}
	return ojson.ParseBytes(data), true
}

func spoolRefreshToken(t *testing.T, store syncedStore, name string) string {
	t.Helper()
	doc, ok := spoolDocument(t, store, name)
	if !ok {
		t.Fatalf("spool lacks %s", name)
	}
	return doc.Get("refresh_token").String()
}

// writeLocalSpool changes a spooled credential the way a local save whose upload never reached the store would.
func writeLocalSpool(t *testing.T, store syncedStore, name string, auth *cliproxyauth.Auth) {
	t.Helper()
	auth.Metadata["disabled"] = false
	data, errMarshal := json.Marshal(auth.Metadata)
	if errMarshal != nil {
		t.Fatal(errMarshal)
	}
	if errWrite := misc.WriteFileAtomic(filepath.Join(store.AuthDir(), name), data, 0o600); errWrite != nil {
		t.Fatal(errWrite)
	}
}

func TestAuthSyncAppliesChangeFromAnotherInstance(t *testing.T) {
	forEachSyncBackend(t, func(t *testing.T, backend syncBackend) {
		first := backend.newInstance(t)
		second := backend.newInstance(t)
		saveSyncAuth(t, second, syncClaudeAuth("refresh-0"))
		if _, ok := spoolDocument(t, first, syncAuthID); ok {
			t.Fatal("first instance has the credential before any sync pass")
		}
		syncPass(t, first)
		if got := spoolRefreshToken(t, first, syncAuthID); got != "refresh-0" {
			t.Fatalf("new credential after one pass: refresh_token=%q, want refresh-0", got)
		}
		saveSyncAuth(t, second, syncClaudeAuth("refresh-1"))
		syncPass(t, first)
		if got := spoolRefreshToken(t, first, syncAuthID); got != "refresh-1" {
			t.Fatalf("changed credential after one pass: refresh_token=%q, want refresh-1", got)
		}
	})
}

func TestAuthSyncRemovesDeletedCredential(t *testing.T) {
	forEachSyncBackend(t, func(t *testing.T, backend syncBackend) {
		first := backend.newInstance(t)
		second := backend.newInstance(t)
		saveSyncAuth(t, second, syncClaudeAuth("refresh-0"))
		syncPass(t, first)
		if got := spoolRefreshToken(t, first, syncAuthID); got != "refresh-0" {
			t.Fatalf("credential before removal: refresh_token=%q, want refresh-0", got)
		}
		if errDelete := second.Delete(context.Background(), syncAuthID); errDelete != nil {
			t.Fatal(errDelete)
		}
		syncPass(t, first)
		if _, ok := spoolDocument(t, first, syncAuthID); ok {
			t.Fatal("credential removed from the store is still in the spool after a pass")
		}
	})
}

func TestAuthSyncFailedListingDeletesNothing(t *testing.T) {
	forEachSyncBackend(t, func(t *testing.T, backend syncBackend) {
		first := backend.newInstance(t)
		second := backend.newInstance(t)
		// Two credentials, so an object listing with one key per page needs a second page; the first page alone would make the other look removed.
		other := syncClaudeAuth("refresh-other")
		other.ID, other.FileName = "claude-a.json", "claude-a.json"
		saveSyncAuth(t, second, other)
		saveSyncAuth(t, second, syncClaudeAuth("refresh-0"))
		syncPass(t, first)

		for name, fail := range map[string]func(bool){"outage": backend.setOutage, "partial-listing": backend.failListingAfterFirstPage} {
			if fail == nil {
				continue
			}
			fail(true)
			if errSync := first.SyncAuth(context.Background()); errSync == nil {
				fail(false)
				t.Fatalf("%s: sync pass reported success", name)
			}
			fail(false)
			for _, id := range []string{"claude-a.json", syncAuthID} {
				if _, ok := spoolDocument(t, first, id); !ok {
					t.Fatalf("%s: failed listing deleted %s from the spool", name, id)
				}
			}
		}
	})
}

func TestAuthSyncKeepsLocallyNewerCredential(t *testing.T) {
	forEachSyncBackend(t, func(t *testing.T, backend syncBackend) {
		first := backend.newInstance(t)
		second := backend.newInstance(t)
		saveSyncAuth(t, second, syncClaudeAuth("refresh-0"))
		syncPass(t, first)

		// The first instance rotated locally and has not reached the store with it; the store has changed too. The local rotation is newer local state and stays.
		writeLocalSpool(t, first, syncAuthID, syncClaudeAuth("refresh-1"))
		saveSyncAuth(t, second, syncClaudeAuth("refresh-5"))
		syncPass(t, first)
		if got := spoolRefreshToken(t, first, syncAuthID); got != "refresh-1" {
			t.Fatalf("sync replaced a local rotation: refresh_token=%q, want refresh-1", got)
		}
		labelled := syncClaudeAuth("refresh-0")
		labelled.Metadata["label"] = "work"
		saveSyncAuth(t, second, labelled)

		// A local change that kept the refresh token gives way once the store rotates.
		third := backend.newInstance(t)
		local := syncClaudeAuth("refresh-0")
		local.Metadata["label"] = "work"
		local.Metadata["note"] = "local"
		writeLocalSpool(t, third, syncAuthID, local)
		saveSyncAuth(t, second, syncClaudeAuth("refresh-2"))
		syncPass(t, third)
		if got := spoolRefreshToken(t, third, syncAuthID); got != "refresh-2" {
			t.Fatalf("metadata-only local change kept over a store rotation: refresh_token=%q, want refresh-2", got)
		}

		// A metadata-only local change is kept while the store has not rotated.
		fourth := backend.newInstance(t)
		mine := syncClaudeAuth("refresh-2")
		mine.Metadata["note"] = "mine"
		writeLocalSpool(t, fourth, syncAuthID, mine)
		other := syncClaudeAuth("refresh-2")
		other.Metadata["label"] = "other"
		saveSyncAuth(t, second, other)
		syncPass(t, fourth)
		if doc, _ := spoolDocument(t, fourth, syncAuthID); doc.Get("note").String() != "mine" {
			t.Fatalf("metadata-only local change replaced although the store kept the refresh token: %s", doc.Raw)
		}
	})
}

func TestAuthSyncChangeCheckAvoidsDownloads(t *testing.T) {
	forEachSyncBackend(t, func(t *testing.T, backend syncBackend) {
		first := backend.newInstance(t)
		second := backend.newInstance(t)
		saveSyncAuth(t, second, syncClaudeAuth("refresh-0"))
		syncPass(t, first)

		before := backend.fetches()
		syncPass(t, first)
		syncPass(t, second)
		if got := backend.fetches() - before; got != 0 {
			t.Fatalf("passes over an unchanged store downloaded %d credentials, want 0", got)
		}
		saveSyncAuth(t, first, syncClaudeAuth("refresh-1"))
		before = backend.fetches()
		syncPass(t, first)
		if got := backend.fetches() - before; got != 0 {
			t.Fatalf("a pass after this instance's own write downloaded %d credentials, want 0", got)
		}
		syncPass(t, second)
		if got := backend.fetches() - before; got != 1 {
			t.Fatalf("a pass after another instance's write downloaded %d credentials, want 1", got)
		}
	})
}

func TestAuthSyncWriteDoesNotEchoOverNewerStoreState(t *testing.T) {
	forEachSyncBackend(t, func(t *testing.T, backend syncBackend) {
		first := backend.newInstance(t)
		second := backend.newInstance(t)
		saveSyncAuth(t, second, syncClaudeAuth("refresh-0"))
		syncPass(t, first)
		path := filepath.Join(first.AuthDir(), syncAuthID)

		// The watcher reacts to the pass's write by persisting the file. By then another instance has rotated the credential; the echo must not undo it.
		saveSyncAuth(t, second, syncClaudeAuth("refresh-1"))
		if errPersist := first.PersistAuthFiles(context.Background(), "Sync auth", path); errPersist != nil {
			t.Fatal(errPersist)
		}
		syncPass(t, second)
		if got := spoolRefreshToken(t, second, syncAuthID); got != "refresh-1" {
			t.Fatalf("watcher echo of a synced file replaced the store's rotation: refresh_token=%q", got)
		}

		// The watcher reacts to the pass's removal by persisting the deletion. By then another instance has added the credential again.
		if errDelete := second.Delete(context.Background(), syncAuthID); errDelete != nil {
			t.Fatal(errDelete)
		}
		syncPass(t, first)
		saveSyncAuth(t, second, syncClaudeAuth("refresh-2"))
		if errPersist := first.PersistAuthFiles(context.Background(), "Remove auth", path); errPersist != nil {
			t.Fatal(errPersist)
		}
		syncPass(t, first)
		if got := spoolRefreshToken(t, first, syncAuthID); got != "refresh-2" {
			t.Fatalf("watcher echo of a synced removal deleted the re-added credential: refresh_token=%q", got)
		}
	})
}
