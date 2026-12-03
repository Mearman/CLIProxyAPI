package sharedstate

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	log "github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"
)

const (
	rulesToOne = `{"version":1,"rules":[{"path_prefix":"/work/repo-a","auth_id":"login-1"}]}`
	rulesToTwo = `{"version":1,"rules":[{"path_prefix":"/work/repo-a","auth_id":"login-2"}]}`
	repoABody  = `{"messages":[{"role":"assistant","content":[{"type":"tool_use","id":"t","name":"Write","input":{"file_path":"/work/repo-a/f"}}]}]}`
)

func routedLogin(router *cliproxyauth.SessionRouter) string {
	route, ok := router.Route("s", []byte(repoABody))
	if !ok {
		return ""
	}
	return route.Target.AuthID
}

func newTestRoutingStore(t *testing.T, dir string, remote Remote) (*RoutingStore, *cliproxyauth.SessionRouter) {
	t.Helper()
	router := cliproxyauth.NewSessionRouter(time.Now)
	store, err := NewRoutingStore(RoutingConfig{Dir: dir, Remote: remote, Router: router})
	if err != nil {
		t.Fatalf("NewRoutingStore: %v", err)
	}
	return store, router
}

func TestRoutingStoreAppliesTheSharedRulesAndTheirChangesWithoutARestart(t *testing.T) {
	ctx := context.Background()
	remote := newFakeRemote()
	store, router := newTestRoutingStore(t, t.TempDir(), remote)
	if err := store.Sync(ctx); err != nil {
		t.Fatalf("Sync with no rules object: %v", err)
	}
	if got := routedLogin(router); got != "" {
		t.Fatalf("routed to %q with no rules object, want no route", got)
	}

	remote.objects[RoutingKey] = []byte(rulesToOne)
	remote.version[RoutingKey]++
	if err := store.Sync(ctx); err != nil {
		t.Fatalf("Sync: %v", err)
	}
	if got := routedLogin(router); got != "login-1" {
		t.Fatalf("routed to %q, want login-1", got)
	}

	remote.objects[RoutingKey] = []byte(rulesToTwo)
	remote.version[RoutingKey]++
	if err := store.Sync(ctx); err != nil {
		t.Fatalf("Sync: %v", err)
	}
	if got := routedLogin(router); got != "login-2" {
		t.Fatalf("routed to %q after the rules changed, want login-2", got)
	}

	delete(remote.objects, RoutingKey)
	if err := store.Sync(ctx); err != nil {
		t.Fatalf("Sync: %v", err)
	}
	if got := routedLogin(router); got != "" {
		t.Fatalf("routed to %q after the rules object was deleted, want no route", got)
	}
}

func TestRoutingStoreDownloadsOnlyAChangedObject(t *testing.T) {
	ctx := context.Background()
	remote := newFakeRemote()
	remote.objects[RoutingKey] = []byte(rulesToOne)
	store, _ := newTestRoutingStore(t, t.TempDir(), remote)
	if err := store.Sync(ctx); err != nil {
		t.Fatalf("Sync: %v", err)
	}
	before := remote.callCount()
	if err := store.Sync(ctx); err != nil {
		t.Fatalf("Sync: %v", err)
	}
	if calls := remote.callCount() - before; calls != 1 {
		t.Fatalf("an unchanged object cost %d store calls, want 1 (the listing)", calls)
	}
}

func TestRoutingStoreKeepsServingTheLastRulesWhileTheStoreIsDown(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	remote := newFakeRemote()
	remote.objects[RoutingKey] = []byte(rulesToOne)
	store, router := newTestRoutingStore(t, dir, remote)
	if err := store.Sync(ctx); err != nil {
		t.Fatalf("Sync: %v", err)
	}
	remote.setDown(true)
	if err := store.Sync(ctx); err == nil {
		t.Fatal("Sync reported no error while the store was down")
	}
	if got := routedLogin(router); got != "login-1" {
		t.Fatalf("routed to %q while the store was down, want login-1", got)
	}

	// A restart while the store is still down starts from the local copy.
	_, restarted := newTestRoutingStore(t, dir, remote)
	if got := routedLogin(restarted); got != "login-1" {
		t.Fatalf("restarted instance routed to %q while the store was down, want login-1 from the local copy", got)
	}
}

func TestRoutingStoreRejectsAMalformedObjectLoudlyAndKeepsTheLastGoodRules(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	remote := newFakeRemote()
	remote.objects[RoutingKey] = []byte(rulesToOne)
	store, router := newTestRoutingStore(t, dir, remote)
	if err := store.Sync(ctx); err != nil {
		t.Fatalf("Sync: %v", err)
	}

	hook := logtest.NewGlobal()
	defer hook.Reset()
	remote.objects[RoutingKey] = []byte(`{"version":1,"rules":[{"path_prefix":"relative","auth_id":"login-2"}]}`)
	remote.version[RoutingKey]++
	if err := store.Sync(ctx); err != nil {
		t.Fatalf("Sync: %v", err)
	}
	if got := routedLogin(router); got != "login-1" {
		t.Fatalf("routed to %q after a malformed object, want the last good login-1", got)
	}
	var rejected []*log.Entry
	for _, entry := range hook.AllEntries() {
		if entry.Level == log.ErrorLevel && strings.Contains(entry.Message, "rules[0]") {
			rejected = append(rejected, entry)
		}
	}
	if len(rejected) != 1 {
		t.Fatalf("error log lines naming the bad rule = %d, want 1; entries: %v", len(rejected), hook.AllEntries())
	}
	// The same rejected object is not reported again on every sync.
	if err := store.Sync(ctx); err != nil {
		t.Fatalf("Sync: %v", err)
	}
	if errors := countErrorLines(hook); errors != 1 {
		t.Fatalf("error log lines after a second sync of the same object = %d, want 1", errors)
	}
	local, err := os.ReadFile(filepath.Join(dir, routingFile))
	if err != nil || string(local) != rulesToOne {
		t.Fatalf("local copy = %q, %v; want the last good rules", local, err)
	}
}

func countErrorLines(hook *logtest.Hook) int {
	n := 0
	for _, entry := range hook.AllEntries() {
		if entry.Level == log.ErrorLevel {
			n++
		}
	}
	return n
}

func TestRoutingStoreIgnoresAMalformedLocalCopyLoudly(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, routingFile), []byte(`{"version":7}`), 0o600); err != nil {
		t.Fatalf("write local copy: %v", err)
	}
	hook := logtest.NewGlobal()
	defer hook.Reset()
	_, router := newTestRoutingStore(t, dir, newFakeRemote())
	if got := routedLogin(router); got != "" {
		t.Fatalf("routed to %q from a malformed local copy, want no route", got)
	}
	if countErrorLines(hook) != 1 {
		t.Fatalf("error log lines = %d, want 1", countErrorLines(hook))
	}
}
