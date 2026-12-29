package sharedstate

import (
	"context"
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
