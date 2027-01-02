package quota

import (
	"context"
	"net/http"
	"testing"
	"time"
)

func TestUsageCacheSharesBackoffAndObservation(t *testing.T) {
	ctx := context.Background()
	store := &memoryUsageStore{}
	first, second := &UsageCache{}, &UsageCache{}
	now := time.Unix(1000, 0)
	const body = `{"five_hour":{"utilization":20}}`
	calls := 0
	fetch := func(context.Context) (UsageFetch, error) {
		calls++
		if calls == 2 {
			return UsageFetch{Status: http.StatusTooManyRequests, RetryAfter: "2700"}, nil
		}
		return UsageFetch{Status: http.StatusOK, Body: []byte(body)}, nil
	}
	read := func(cache *UsageCache, at time.Time, status int, observed time.Time, wantCalls int) UsageReading {
		t.Helper()
		got, err := cache.Read(ctx, store, "account", at, FreshFor, fetch)
		if err != nil || got.Status != status || !got.Observed.Equal(observed) || calls != wantCalls {
			t.Fatalf("status=%d observed=%s calls=%d error=%v", got.Status, got.Observed, calls, err)
		}
		return got
	}
	read(first, now, http.StatusOK, now, 1)
	read(second, now.Add(time.Minute), http.StatusOK, now, 1)
	rejectedAt := now.Add(FreshFor)
	got := read(second, rejectedAt, http.StatusTooManyRequests, now, 2)
	if string(got.Body) != body || !got.RetryAt.Equal(rejectedAt.Add(45*time.Minute)) {
		t.Fatal("429 lost the last good observation or its Retry-After")
	}
	read(first, rejectedAt.Add(44*time.Minute), http.StatusTooManyRequests, now, 2)
	resumedAt := rejectedAt.Add(45 * time.Minute)
	read(first, resumedAt, http.StatusOK, resumedAt, 3)
}

func TestUsageCacheReservesUpstreamReadAcrossInstances(t *testing.T) {
	ctx := t.Context()
	store := &memoryUsageStore{}
	first, second := &UsageCache{}, &UsageCache{}
	now := time.Unix(1000, 0)
	started, finish := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		_, err := first.Read(ctx, store, "account-a", now, FreshFor, func(context.Context) (UsageFetch, error) {
			close(started)
			<-finish
			return UsageFetch{Status: http.StatusOK, Body: []byte(`{"five_hour":{}}`)}, nil
		})
		done <- err
	}()
	<-started
	defer func() {
		close(finish)
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	result, err := second.Read(ctx, store, "account-a", now, FreshFor, func(context.Context) (UsageFetch, error) {
		t.Fatal("a second process made a concurrent upstream read")
		return UsageFetch{}, nil
	})
	if err != nil || result.Status != http.StatusServiceUnavailable {
		t.Fatalf("waiting reader got HTTP %d, error %v", result.Status, err)
	}
	other, err := second.Read(ctx, store, "account-b", now, FreshFor, func(context.Context) (UsageFetch, error) {
		return UsageFetch{Status: http.StatusOK, Body: []byte(`{"seven_day":{}}`)}, nil
	})
	if err != nil || string(other.Body) != `{"seven_day":{}}` {
		t.Fatalf("other account got body %s, error %v", other.Body, err)
	}
}
