package store

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/MoeForge/moego/json"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/store/replica"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/store/replica/replicatest"
)

// Every value here is made up.
const (
	madeUpLogin   = `{"type":"claude","access_token":"made-up-access-0","refresh_token":"made-up-refresh-0"}`
	madeUpRotated = `{"type":"claude","access_token":"made-up-access-1","refresh_token":"made-up-refresh-1"}`
	loginKey      = "auths/claude-someone@example.com.json"
)

func replicatedNodes(t *testing.T) ([]*replicatest.Node, string) {
	t.Helper()
	var file replica.Config
	nodes := make([]*replicatest.Node, 3)
	for i := range nodes {
		nodes[i] = replicatest.New(t)
		file.Targets = append(file.Targets, replica.CascadeConfig{
			Name: fmt.Sprintf("node%d", i+1), URL: nodes[i].Server.URL, Folder: "logins",
			Device: "test", ReadToken: "read", WriteToken: "write", ListToken: "list",
		})
	}
	data, err := json.Marshal(file)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "replicas.json")
	if err = os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return nodes, path
}

// instance is one machine's store over the shared targets.
func instance(t *testing.T, replicas string) *ObjectTokenStore {
	t.Helper()
	store, err := NewObjectTokenStore(ObjectStoreConfig{ReplicasFile: replicas, LocalRoot: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	return store
}

func readSpool(t *testing.T, store *ObjectTokenStore) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(store.AuthDir(), strings.TrimPrefix(loginKey, "auths/")))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestReplicatedLoginReadBackWithAnyOneTargetRemoved(t *testing.T) {
	ctx := context.Background()
	for lost := range 3 {
		nodes, replicas := replicatedNodes(t)
		if err := instance(t, replicas).PutShared(ctx, loginKey, []byte(madeUpLogin)); err != nil {
			t.Fatal(err)
		}
		nodes[lost].SetDown(true)

		other := instance(t, replicas)
		if err := other.syncAuthFromBucket(ctx); err != nil {
			t.Fatalf("target %d removed: %v", lost+1, err)
		}
		if got := readSpool(t, other); got != madeUpLogin {
			t.Fatalf("target %d removed: login read back as %q", lost+1, got)
		}
		// The sync pass the running service uses, and a write, work too.
		if err := other.SyncAuth(ctx); err != nil {
			t.Fatalf("target %d removed: sync: %v", lost+1, err)
		}
		if err := other.PutShared(ctx, loginKey, []byte(madeUpRotated)); err != nil {
			t.Fatalf("target %d removed: write: %v", lost+1, err)
		}
	}
}

func TestReplicatedRefreshIsClaimedOnceWithOneTargetRemoved(t *testing.T) {
	ctx := context.Background()
	for lost := range 4 {
		nodes, replicas := replicatedNodes(t)
		if lost < 3 {
			nodes[lost].SetDown(true)
		}
		for round := range 20 {
			key := fmt.Sprintf("%064d", round)
			stores := make([]*ObjectTokenStore, 4)
			for i := range stores {
				stores[i] = instance(t, replicas)
			}
			var mu sync.Mutex
			var winners []*ObjectTokenStore
			var wg sync.WaitGroup
			for _, store := range stores {
				wg.Go(func() {
					won, err := store.RefreshClaim(ctx, key)
					if err != nil {
						t.Errorf("claim: %v", err)
					}
					if won {
						mu.Lock()
						defer mu.Unlock()
						winners = append(winners, store)
					}
				})
			}
			wg.Wait()
			if len(winners) != 1 {
				t.Fatalf("removed target %d, round %d: %d instances claimed the same refresh", lost+1, round, len(winners))
			}
			receipt := `{"value":` + madeUpRotated + `}`
			if err := winners[0].RefreshComplete(ctx, key, []byte(receipt)); err != nil {
				t.Fatal(err)
			}
			got, err := instance(t, replicas).RefreshRead(ctx, key)
			if err != nil || string(got) != receipt {
				t.Fatalf("receipt read back as %q, %v", got, err)
			}
		}
	}
}

// An instance that still holds the old tokens must not replace the rotated ones, including through a target that missed the rotation.
func TestReplicatedStaleCopyDoesNotWin(t *testing.T) {
	ctx := context.Background()
	nodes, replicas := replicatedNodes(t)
	writer := instance(t, replicas)
	if err := writer.PutShared(ctx, loginKey, []byte(madeUpLogin)); err != nil {
		t.Fatal(err)
	}
	stale, err := writer.readAuthObject(ctx, loginKey)
	if err != nil {
		t.Fatal(err)
	}

	// One target misses the rotation, then returns while another is lost.
	nodes[0].SetDown(true)
	if err = writer.PutShared(ctx, loginKey, []byte(madeUpRotated)); err != nil {
		t.Fatal(err)
	}
	nodes[0].SetDown(false)
	nodes[2].SetDown(true)

	late := instance(t, replicas)
	resp, err := late.singleAttemptObjectRequest(ctx, http.MethodPut, loginKey, http.Header{"If-Match": {stale.etag}}, []byte(madeUpLogin))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusPreconditionFailed {
		t.Fatalf("a write based on the old tokens returned HTTP %d", resp.StatusCode)
	}
	got, err := late.GetShared(ctx, loginKey)
	if err != nil || string(got) != madeUpRotated {
		t.Fatalf("current login = %q, %v", got, err)
	}
	// The target that missed the write has been repaired by the read.
	held, _ := nodes[0].File(loginKey)
	var repaired struct {
		Data []byte `json:"data"`
	}
	if err = json.Unmarshal(held, &repaired); err != nil || string(repaired.Data) != madeUpRotated {
		t.Fatalf("lagging target was not repaired: %v", err)
	}
}

func TestReplicatedConcurrentWritesConverge(t *testing.T) {
	ctx := context.Background()
	nodes, replicas := replicatedNodes(t)
	var wg sync.WaitGroup
	for i := range 4 {
		store := instance(t, replicas)
		wg.Go(func() {
			if err := store.PutShared(ctx, loginKey, fmt.Appendf(nil, `{"made-up":%d}`, i)); err != nil {
				t.Errorf("write: %v", err)
			}
		})
	}
	wg.Wait()
	want, err := instance(t, replicas).GetShared(ctx, loginKey)
	if err != nil {
		t.Fatal(err)
	}
	for lost := range 3 {
		nodes[lost].SetDown(true)
		got, errGet := instance(t, replicas).GetShared(ctx, loginKey)
		if errGet != nil || string(got) != string(want) {
			t.Fatalf("with target %d removed the login reads %q, not %q: %v", lost+1, got, want, errGet)
		}
		nodes[lost].SetDown(false)
	}
}

func TestReplicatedStoreNeedsAMajority(t *testing.T) {
	ctx := context.Background()
	nodes, replicas := replicatedNodes(t)
	store := instance(t, replicas)
	nodes[0].SetDown(true)
	nodes[1].SetDown(true)
	if err := store.PutShared(ctx, loginKey, []byte(madeUpLogin)); err == nil {
		t.Fatal("a write reached one target and was reported as stored")
	}
	won, err := store.RefreshClaim(ctx, strings.Repeat("a", 64))
	if won || err == nil {
		t.Fatalf("claim with one target = %v, %v", won, err)
	}
}

func TestReplicatedListingsAndDeletion(t *testing.T) {
	ctx := context.Background()
	nodes, replicas := replicatedNodes(t)
	store := instance(t, replicas)
	keys := []string{"usage/host-a/1", "usage/host-a/2", "usage/host-a/3", "usage/host-b/1"}
	for _, key := range keys {
		if err := store.PutShared(ctx, key, []byte("made-up")); err != nil {
			t.Fatal(err)
		}
	}
	listed, err := store.ListShared(ctx, "usage/")
	if err != nil || len(listed) != len(keys) {
		t.Fatalf("listed %v, %v", listed, err)
	}
	dirs, err := store.ListSharedDirs(ctx, "usage/")
	if err != nil || strings.Join(dirs, ",") != "host-a,host-b" {
		t.Fatalf("groups %v, %v", dirs, err)
	}

	// A deletion that one target misses is not undone when it returns.
	if err = store.PutShared(ctx, loginKey, []byte(madeUpLogin)); err != nil {
		t.Fatal(err)
	}
	nodes[1].SetDown(true)
	if err = store.deleteObject(ctx, loginKey); err != nil {
		t.Fatal(err)
	}
	nodes[1].SetDown(false)
	if listed, err = store.ListShared(ctx, "auths/"); err != nil || len(listed) != 0 {
		t.Fatalf("deleted login listed: %v, %v", listed, err)
	}
	if err = store.deleteObject(ctx, keys[0]); err != nil {
		t.Fatal(err)
	}
	if listed, err = store.ListShared(ctx, "usage/"); err != nil || len(listed) != len(keys)-1 {
		t.Fatalf("after deleting one batch: %v, %v", listed, err)
	}
}
