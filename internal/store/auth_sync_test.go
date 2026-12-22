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
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/misc"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/runtime/executor"
	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	log "github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"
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
	// startInstance starts an instance on the given spool directory and reports the start-up error instead of failing the test.
	startInstance func(t *testing.T, spool string) (syncedStore, error)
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
	backend := syncBackend{
		startInstance: func(t *testing.T, spool string) (syncedStore, error) {
			t.Helper()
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
			_, errBoot := store.BootstrapConfig(context.Background(), syncExampleConfig(t))
			return store, errBoot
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
	backend.newInstance = backend.startedInstance
	return backend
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
	CommonPrefixes        []syncListGroup    `xml:"CommonPrefixes"`
}

type syncListGroup struct {
	Prefix string `xml:"Prefix"`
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
	startAfter := r.URL.Query().Get("start-after")
	delimiter := r.URL.Query().Get("delimiter")
	s.mu.Lock()
	keys := make([]string, 0, len(s.objects))
	for path := range s.objects {
		key := strings.TrimPrefix(path, "/test-bucket/")
		if strings.HasPrefix(key, prefix) && key > startAfter {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	var groups []syncListGroup
	if delimiter != "" {
		leaves := keys[:0]
		for _, key := range keys {
			head, _, grouped := strings.Cut(strings.TrimPrefix(key, prefix), delimiter)
			group := prefix + head + delimiter
			switch {
			case !grouped:
				leaves = append(leaves, key)
			case len(groups) == 0 || groups[len(groups)-1].Prefix != group:
				groups = append(groups, syncListGroup{Prefix: group})
			}
		}
		keys = leaves
	}
	start := 0
	if token != "" {
		start, _ = strconv.Atoi(token)
	}
	result := syncListResult{CommonPrefixes: groups}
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
	backend := syncBackend{
		startInstance: func(t *testing.T, spool string) (syncedStore, error) {
			t.Helper()
			store, errNew := NewObjectTokenStore(ObjectStoreConfig{Endpoint: strings.TrimPrefix(httpServer.URL, "http://"), Bucket: "test-bucket", AccessKey: "synthetic", SecretKey: "synthetic", Region: "us-east-1", PathStyle: true, LocalRoot: spool, OptionalConfig: true})
			if errNew != nil {
				t.Fatal(errNew)
			}
			_, errBoot := store.BootstrapConfig(context.Background(), syncExampleConfig(t))
			return store, errBoot
		},
		setOutage:                 server.outage.Store,
		failListingAfterFirstPage: server.failSecondPage.Store,
		fetches:                   server.authGets.Load,
	}
	backend.newInstance = backend.startedInstance
	return backend
}

// startedInstance starts an instance on a fresh spool and fails the test if it cannot.
func (b syncBackend) startedInstance(t *testing.T) syncedStore {
	t.Helper()
	store, errStart := b.startInstance(t, t.TempDir())
	if errStart != nil {
		t.Fatal(errStart)
	}
	return store
}

// syncExampleConfig is the config template the first instance publishes to the store, so every spool also holds a config.
func syncExampleConfig(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.example.yaml")
	if errWrite := os.WriteFile(path, []byte("port: 8317\n"), 0o600); errWrite != nil {
		t.Fatal(errWrite)
	}
	return path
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

// spoolServingExecutor answers requests with the access token of the credential it was given, so a test sees which copy of the credential served it. Refreshes go to the real Claude executor.
type spoolServingExecutor struct {
	*executor.ClaudeExecutor
}

func (spoolServingExecutor) Execute(_ context.Context, auth *cliproxyauth.Auth, _ cliproxyexecutor.Request, _ cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
	access, _ := auth.Metadata["access_token"].(string)
	return cliproxyexecutor.Response{Payload: []byte(access)}, nil
}

const outageModel = "claude-sonnet-4-5"

func newOutageManager(t *testing.T, store syncedStore) *cliproxyauth.Manager {
	t.Helper()
	manager := cliproxyauth.NewManager(store, nil, nil)
	manager.RegisterExecutor(spoolServingExecutor{ClaudeExecutor: executor.NewClaudeExecutor(&config.Config{})})
	if errLoad := manager.Load(context.Background()); errLoad != nil {
		t.Fatal(errLoad)
	}
	return manager
}

// servedAccessToken runs one request through the manager and returns the access token that served it.
func servedAccessToken(t *testing.T, manager *cliproxyauth.Manager) string {
	t.Helper()
	resp, errExec := manager.Execute(context.Background(), []string{"claude"}, cliproxyexecutor.Request{Model: outageModel}, cliproxyexecutor.Options{})
	if errExec != nil {
		t.Fatalf("request failed: %v", errExec)
	}
	return string(resp.Payload)
}

func countLogs(hook *logtest.Hook, level log.Level, fragment string) int {
	count := 0
	for _, entry := range hook.AllEntries() {
		if entry.Level == level && strings.Contains(entry.Message, fragment) {
			count++
		}
	}
	return count
}

func copySpool(t *testing.T, from string) string {
	t.Helper()
	to := t.TempDir()
	errWalk := filepath.WalkDir(from, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, errRel := filepath.Rel(from, path)
		if errRel != nil {
			return errRel
		}
		target := filepath.Join(to, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o700)
		}
		data, errRead := os.ReadFile(path)
		if errRead != nil {
			return errRead
		}
		return os.WriteFile(target, data, 0o600)
	})
	if errWalk != nil {
		t.Fatal(errWalk)
	}
	return to
}

func TestSpoolServesThroughStoreOutage(t *testing.T) {
	forEachSyncBackend(t, func(t *testing.T, backend syncBackend) {
		previousHooks := log.StandardLogger().ReplaceHooks(make(log.LevelHooks))
		t.Cleanup(func() { log.StandardLogger().ReplaceHooks(previousHooks) })
		hook := logtest.NewGlobal()
		registry.GetGlobalRegistry().RegisterClient(syncAuthID, "claude", []*registry.ModelInfo{{ID: outageModel}})
		t.Cleanup(func() { registry.GetGlobalRegistry().UnregisterClient(syncAuthID) })
		endpoint := newClaudeTokenEndpoint()
		close(endpoint.release)

		login := syncClaudeAuth("refresh-0")
		login.Metadata["access_token"] = "access-0"
		login.Metadata["expired"] = time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
		writer := backend.newInstance(t)
		saveSyncAuth(t, writer, login)

		spool := t.TempDir()
		running, errStart := backend.startInstance(t, spool)
		if errStart != nil {
			t.Fatal(errStart)
		}
		manager := newOutageManager(t, running)
		if got := servedAccessToken(t, manager); got != "access-0" {
			t.Fatalf("request before the outage served %q, want access-0", got)
		}

		backend.setOutage(true)
		for pass := 0; pass < 3; pass++ {
			if errSync := running.SyncAuth(context.Background()); errSync == nil {
				t.Fatalf("sync pass %d during the outage reported success", pass)
			}
		}
		if got := countLogs(hook, log.WarnLevel, "credential store unreachable"); got != 1 {
			t.Fatalf("outage logged %d warnings over three failed passes, want 1", got)
		}
		if got := spoolRefreshToken(t, running, syncAuthID); got != "refresh-0" {
			t.Fatalf("spool during the outage holds %q, want refresh-0", got)
		}
		if got := servedAccessToken(t, manager); got != "access-0" {
			t.Fatalf("request during the outage served %q, want access-0", got)
		}
		if _, errRefresh := manager.ForceRefreshAuth(endpoint.context(context.Background()), syncAuthID); errRefresh == nil {
			t.Fatal("refresh during the outage succeeded without the store's journal")
		}
		if grants := endpoint.sentGrants(); len(grants) != 0 {
			t.Fatalf("refresh during the outage sent grants %q upstream", grants)
		}

		// A restart while the store is still down starts from the spool.
		restarted, errRestart := backend.startInstance(t, copySpool(t, spool))
		if errRestart != nil {
			t.Fatalf("start-up from a usable spool with the store down: %v", errRestart)
		}
		if got := countLogs(hook, log.WarnLevel, "starting from the local spool"); got != 1 {
			t.Fatalf("start-up from the spool logged %d warnings, want 1", got)
		}
		restartedManager := newOutageManager(t, restarted)
		if got := servedAccessToken(t, restartedManager); got != "access-0" {
			t.Fatalf("request after a start-up from the spool served %q, want access-0", got)
		}
		if _, errEmpty := backend.startInstance(t, t.TempDir()); errEmpty == nil {
			t.Fatal("start-up with neither the store nor a spool succeeded")
		}

		backend.setOutage(false)
		syncPass(t, running)
		if got := countLogs(hook, log.InfoLevel, "credential store reachable again"); got != 1 {
			t.Fatalf("recovery logged %d notices, want 1", got)
		}
		refreshed, errRefresh := manager.ForceRefreshAuth(endpoint.context(context.Background()), syncAuthID)
		if errRefresh != nil {
			t.Fatalf("refresh after the store returned: %v", errRefresh)
		}
		if got, _ := refreshed.Metadata["refresh_token"].(string); got != "refresh-1" {
			t.Fatalf("refresh after the store returned holds %q, want refresh-1", got)
		}
		if grants := endpoint.sentGrants(); len(grants) != 1 || grants[0] != "refresh-0" {
			t.Fatalf("upstream grants = %q, want one exchange of refresh-0", grants)
		}

		// The instance that started from the spool catches up once the store returns.
		syncPass(t, restarted)
		if got := spoolRefreshToken(t, restarted, syncAuthID); got != "refresh-1" {
			t.Fatalf("instance started from the spool holds %q after the store returned, want refresh-1", got)
		}
	})
}

// A local change that kept the tokens gives way once the store holds other tokens, compared as the conditional saves compare them.
func TestRemoteAuthWinsComparesRefreshAndAccessTokens(t *testing.T) {
	cases := map[string]struct {
		baseline, local, remote string
		remoteWins              bool
	}{
		"store refreshed the access token only": {
			baseline:   `{"refresh_token":"refresh-0","access_token":"access-0"}`,
			local:      `{"refresh_token":"refresh-0","access_token":"access-0","note":"local"}`,
			remote:     `{"refresh_token":"refresh-0","access_token":"access-1"}`,
			remoteWins: true,
		},
		"store rotated legacy-keyed tokens": {
			baseline:   `{"refreshToken":"refresh-0","accessToken":"access-0"}`,
			local:      `{"refreshToken":"refresh-0","accessToken":"access-0","note":"local"}`,
			remote:     `{"refreshToken":"refresh-1","accessToken":"access-1"}`,
			remoteWins: true,
		},
		"local access-token-only refresh": {
			baseline:   `{"refresh_token":"refresh-0","access_token":"access-0"}`,
			local:      `{"refresh_token":"refresh-0","access_token":"access-1"}`,
			remote:     `{"refresh_token":"refresh-0","access_token":"access-0","label":"other"}`,
			remoteWins: false,
		},
		"store kept the tokens": {
			baseline:   `{"refresh_token":"refresh-0","access_token":"access-0"}`,
			local:      `{"refresh_token":"refresh-0","access_token":"access-0","note":"local"}`,
			remote:     `{"refresh_token":"refresh-0","access_token":"access-0","label":"other"}`,
			remoteWins: false,
		},
	}
	for name, tc := range cases {
		if got := remoteAuthWins([]byte(tc.local), true, authBaseline{data: []byte(tc.baseline)}, true, []byte(tc.remote)); got != tc.remoteWins {
			t.Errorf("%s: remoteAuthWins = %v, want %v", name, got, tc.remoteWins)
		}
	}
}
