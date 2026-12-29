package sharedstate

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/quota"
)

func TestWatermarkReplication(t *testing.T) {
	now := time.Now()
	remote := newFakeRemote()
	var a, b quota.History
	a.Add(now, true, quota.Sample{Account: "a", Observed: now, Kind: "weekly", Reset: now.Add(time.Hour), Used: 45})
	{
		w := watermarks{remote: remote, run: "writer", seen: map[string]string{}}
		if err := w.sync(context.Background(), &a, now); err != nil {
			t.Fatal(err)
		}
	}
	reader := watermarks{remote: remote, run: "reader", seen: map[string]string{}}
	for range 2 {
		if err := reader.sync(context.Background(), &b, now); err != nil {
			t.Fatal(err)
		}
	}
	windows := b.Windows("a", "", now)
	if len(windows) != 1 || windows[0].Used != 45 || len(b.Local(now)) != 0 {
		t.Fatal(windows)
	}
}

func TestWatermarkPersistenceIsNeverAnAuthFile(t *testing.T) {
	now := time.Now().UTC()
	remote := newFakeRemote()
	w := watermarks{dir: t.TempDir(), remote: remote, run: "writer", seen: map[string]string{}}
	var h quota.History
	h.Add(now, true, quota.Sample{Account: "a", Observed: now, Kind: "weekly", Reset: now.Add(time.Hour), Used: 45})
	for range 2 {
		if err := w.sync(context.Background(), &h, now); err != nil {
			t.Fatal(err)
		}
	}
	entries, err := os.ReadDir(w.dir)
	if err != nil || len(entries) != 1 || strings.HasSuffix(entries[0].Name(), ".json") {
		t.Fatalf("credential scanner would read quota data: %v %v", entries, err)
	}
	for _, version := range remote.version {
		if version != 1 {
			t.Fatalf("rewrote unchanged batch %d times", version)
		}
	}
}
