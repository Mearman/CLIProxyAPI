package store

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
)

func newSharedTestStore(t *testing.T, prefix string) (*ObjectTokenStore, *syncObjectServer) {
	t.Helper()
	server := &syncObjectServer{conditionalObjectServer: conditionalObjectServer{objects: map[string][]byte{}}, pageSize: 1}
	httpServer := httptest.NewServer(server)
	t.Cleanup(httpServer.Close)
	store, err := NewObjectTokenStore(ObjectStoreConfig{Endpoint: strings.TrimPrefix(httpServer.URL, "http://"), Bucket: "test-bucket", AccessKey: "synthetic", SecretKey: "synthetic", Region: "us-east-1", PathStyle: true, LocalRoot: t.TempDir(), Prefix: prefix, OptionalConfig: true})
	if err != nil {
		t.Fatal(err)
	}
	return store, server
}

func TestSharedObjectsRoundTripUnderTheStorePrefix(t *testing.T) {
	store, server := newSharedTestStore(t, "pool")
	ctx := context.Background()

	if err := store.PutShared(ctx, "cooldown/host-a.json", []byte(`{"v":1}`)); err != nil {
		t.Fatalf("PutShared() error = %v", err)
	}
	if err := store.PutShared(ctx, "cooldown/host-b.json", []byte(`{"v":2}`)); err != nil {
		t.Fatalf("PutShared() error = %v", err)
	}
	if err := store.PutShared(ctx, "usage/host-a/1.jsonl", []byte("{}")); err != nil {
		t.Fatalf("PutShared() error = %v", err)
	}

	server.mu.Lock()
	_, stored := server.objects["/test-bucket/pool/cooldown/host-a.json"]
	server.mu.Unlock()
	if !stored {
		t.Fatal("object not stored under the store prefix")
	}
	got, err := store.GetShared(ctx, "cooldown/host-b.json")
	if err != nil || string(got) != `{"v":2}` {
		t.Fatalf("GetShared() = %q, %v, want the stored content", got, err)
	}
	listed, err := store.ListShared(ctx, "cooldown/")
	if err != nil {
		t.Fatalf("ListShared() error = %v", err)
	}
	if len(listed) != 2 || listed[0].Key != "cooldown/host-a.json" || listed[1].Key != "cooldown/host-b.json" {
		t.Fatalf("ListShared() = %v, want both cooldown objects with keys relative to the prefix, across pages", listed)
	}
	if listed[0].ETag == "" || listed[0].ETag == listed[1].ETag {
		t.Fatalf("ListShared() ETags = %q and %q, want distinct non-empty ones", listed[0].ETag, listed[1].ETag)
	}
}

func TestSharedObjectRepliesFailWhileTheStoreIsDown(t *testing.T) {
	store, server := newSharedTestStore(t, "")
	server.outage.Store(true)
	ctx := context.Background()

	if err := store.PutShared(ctx, "cooldown/host-a.json", []byte("{}")); err == nil {
		t.Fatal("PutShared() during an outage error = nil")
	}
	if _, err := store.GetShared(ctx, "cooldown/host-a.json"); err == nil {
		t.Fatal("GetShared() during an outage error = nil")
	}
	if _, err := store.ListShared(ctx, "cooldown/"); err == nil {
		t.Fatal("ListShared() during an outage error = nil")
	}
}

func TestSharedListingsStartAfterAKeyAndNameGroups(t *testing.T) {
	store, _ := newSharedTestStore(t, "pool")
	ctx := context.Background()
	for _, key := range []string{"usage/host-a/1.jsonl", "usage/host-a/2.jsonl", "usage/host-b/1.jsonl"} {
		if err := store.PutShared(ctx, key, []byte("{}")); err != nil {
			t.Fatalf("PutShared() error = %v", err)
		}
	}
	listed, err := store.ListSharedAfter(ctx, "usage/host-a/", "usage/host-a/1.jsonl")
	if err != nil || len(listed) != 1 || listed[0].Key != "usage/host-a/2.jsonl" {
		t.Fatalf("ListSharedAfter() = %v, %v", listed, err)
	}
	dirs, err := store.ListSharedDirs(ctx, "usage/")
	if err != nil || len(dirs) != 2 || dirs[0] != "host-a" || dirs[1] != "host-b" {
		t.Fatalf("ListSharedDirs() = %v, %v", dirs, err)
	}
}
