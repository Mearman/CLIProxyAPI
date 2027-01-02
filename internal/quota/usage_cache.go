package quota

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/MoeForge/moego/json"
)

// UsageStore atomically replaces one account's reading. An empty version denotes a missing key.
type UsageStore interface {
	ReadQuotaUsage(context.Context, string) ([]byte, string, error)
	WriteQuotaUsage(context.Context, string, string, []byte) (string, error)
}

var ErrUsageConflict = errors.New("quota reading changed")

type UsageFetch struct {
	Body       []byte
	Status     int
	RetryAfter string
	Received   time.Time
}

type UsageReading struct {
	Body     []byte    `json:"body,omitempty"`
	Status   int       `json:"status"`
	Observed time.Time `json:"observed_at,omitempty"`
	RetryAt  time.Time `json:"retry_at"`
	Failures int       `json:"failures,omitempty"`
	Fetched  bool      `json:"-"`
}

// UsageCache shares one refresh lease per account and retains the last successful body on errors.
type UsageCache struct{ local memoryUsageStore }

func (c *UsageCache) Read(ctx context.Context, store UsageStore, key string, now time.Time, freshFor time.Duration, fetch func(context.Context) (UsageFetch, error)) (UsageReading, error) {
	if store == nil {
		store = &c.local
	}
	for {
		var reading UsageReading
		data, version, err := store.ReadQuotaUsage(ctx, key)
		if err != nil {
			return reading, err
		}
		if len(data) > 0 {
			if err = json.Unmarshal(data, &reading); err != nil {
				return reading, err
			}
		}
		if reading.RetryAt.After(now) {
			return reading, nil
		}
		// Publish the lease before starting I/O. A dead worker cannot invite immediate duplicate reads.
		claim := reading
		claim.Status = http.StatusServiceUnavailable
		claim.RetryAt = now.Add(freshFor)
		claimedVersion, err := writeReading(ctx, store, key, version, claim)
		if errors.Is(err, ErrUsageConflict) {
			continue
		}
		if err != nil {
			return reading, err
		}
		result, fetchErr := fetch(ctx)
		next := reading
		next.Status = result.Status
		if result.Status == http.StatusOK && fetchErr == nil {
			next.Body, next.Observed, next.Failures = result.Body, now, 0
			next.RetryAt = claim.RetryAt
		} else {
			if fetchErr != nil || result.Status == 0 {
				next.Status = http.StatusBadGateway
			}
			next.Failures = min(reading.Failures+1, 3)
			next.RetryAt = now.Add(freshFor)
			if result.Status == http.StatusTooManyRequests {
				next.RetryAt = now.Add(freshFor << (next.Failures - 1))
				received := now
				if result.Received.After(received) {
					received = result.Received
				}
				if retryAt := usageRetryAt(received, result.RetryAfter); retryAt.After(next.RetryAt) {
					next.RetryAt = retryAt
				}
			}
		}
		saveCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		_, err = writeReading(saveCtx, store, key, claimedVersion, next)
		cancel()
		next.Fetched = true
		return next, err
	}
}

func usageRetryAt(now time.Time, value string) time.Time {
	value = strings.TrimSpace(value)
	if seconds, err := strconv.ParseInt(value, 10, 64); err == nil && seconds >= 0 && seconds <= int64((time.Duration(1<<63-1))/time.Second) {
		return now.Add(time.Duration(seconds) * time.Second)
	}
	date, _ := http.ParseTime(value)
	return date
}

func writeReading(ctx context.Context, store UsageStore, key, version string, reading UsageReading) (string, error) {
	data, err := json.Marshal(reading)
	if err != nil {
		return "", err
	}
	return store.WriteQuotaUsage(ctx, key, version, data)
}

type memoryUsageRecord struct {
	data    []byte
	version string
}

type memoryUsageStore struct {
	mu      sync.Mutex
	next    uint64
	records map[string]memoryUsageRecord
}

func (s *memoryUsageStore) ReadQuotaUsage(_ context.Context, key string) ([]byte, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	record := s.records[key]
	return record.data, record.version, nil
}

func (s *memoryUsageStore) WriteQuotaUsage(_ context.Context, key, version string, data []byte) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.records[key].version != version {
		return "", ErrUsageConflict
	}
	if s.records == nil {
		s.records = make(map[string]memoryUsageRecord)
	}
	s.next++
	next := strconv.FormatUint(s.next, 10)
	s.records[key] = memoryUsageRecord{data, next}
	return next, nil
}
