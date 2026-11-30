package store

import (
	"context"
	"errors"
	"testing"
	"time"
)

// countingSyncer records each pass and the deadline it was given.
type countingSyncer struct {
	passes    chan time.Time
	failUntil int
	calls     int
}

func (c *countingSyncer) SyncAuth(ctx context.Context) error {
	c.calls++
	deadline, _ := ctx.Deadline()
	c.passes <- deadline
	if c.calls <= c.failUntil {
		return errors.New("store unreachable")
	}
	return nil
}

func TestRunAuthSyncPassesOncePerTickAndRetriesAfterFailure(t *testing.T) {
	ticks := make(chan time.Time)
	syncer := &countingSyncer{passes: make(chan time.Time, 4), failUntil: 1}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		runAuthSync(ctx, syncer, ticks, time.Hour)
		close(done)
	}()

	select {
	case <-syncer.passes:
		t.Fatal("a pass ran before the first tick")
	default:
	}
	for tick := 0; tick < 2; tick++ {
		ticks <- time.Time{}
		if deadline := <-syncer.passes; deadline.IsZero() {
			t.Fatalf("pass %d ran without a deadline", tick)
		}
	}
	cancel()
	<-done
	if syncer.calls != 2 {
		t.Fatalf("two ticks ran %d passes, want 2 (a failed pass is retried on the next tick)", syncer.calls)
	}
}

func TestParseAuthSyncInterval(t *testing.T) {
	for value, want := range map[string]time.Duration{"": DefaultAuthSyncInterval, "  ": DefaultAuthSyncInterval, "30s": 30 * time.Second, "5m": 5 * time.Minute, "0": 0, "off": 0, "OFF": 0, "false": 0, "disabled": 0, "0s": 0} {
		got, errParse := ParseAuthSyncInterval(value)
		if errParse != nil || got != want {
			t.Fatalf("ParseAuthSyncInterval(%q) = %v, %v; want %v", value, got, errParse, want)
		}
	}
	for _, value := range []string{"soon", "-1m", "10"} {
		if _, errParse := ParseAuthSyncInterval(value); errParse == nil {
			t.Fatalf("ParseAuthSyncInterval(%q) accepted an invalid interval", value)
		}
	}
}
