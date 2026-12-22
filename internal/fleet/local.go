// Package fleet reads what every instance stored in the shared object store and lays this instance's live telemetry on top of it, so one instance can report on the whole fleet, including instances that are offline.
package fleet

import (
	"sync"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/logsync"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/sharedstate"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/usagesync"
	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

// Where a reported item came from. A future peer stream reports SourceLive for the hosts it reaches, without changing the contract.
const (
	SourceLive  = "live"
	SourceStore = "store"
)

// Local holds the live sources of this instance. Each is bound while the server starts and is nil when the matching feature is off. It is safe for concurrent use.
type Local struct {
	mu       sync.RWMutex
	inFlight func() cliproxyauth.InFlightSnapshot
	health   func() sharedstate.Health
	usage    func() (usagesync.Unsynced, error)
	logs     func(since time.Time) (logsync.Unsynced, error)
}

// BindInFlight sets the count of executing requests.
func (l *Local) BindInFlight(source func() cliproxyauth.InFlightSnapshot) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.inFlight = source
}

// SetHealth sets the live health record.
func (l *Local) SetHealth(source func() sharedstate.Health) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.health = source
}

// SetUsage sets the reader of usage not yet in the store.
func (l *Local) SetUsage(source func() (usagesync.Unsynced, error)) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.usage = source
}

// SetLogs sets the reader of log lines not yet in the store. It may leave out lines written before since.
func (l *Local) SetLogs(source func(since time.Time) (logsync.Unsynced, error)) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.logs = source
}

// InFlight counts the requests executing now, or returns nil before a source is bound.
func (l *Local) InFlight() *sharedstate.InFlight {
	l.mu.RLock()
	source := l.inFlight
	l.mu.RUnlock()
	if source == nil {
		return nil
	}
	snapshot := source()
	out := &sharedstate.InFlight{Total: snapshot.InFlight, ByProvider: snapshot.ByProvider}
	if out.ByProvider == nil {
		out.ByProvider = map[string]int64{}
	}
	return out
}

func (l *Local) sources() (health func() sharedstate.Health, usage func() (usagesync.Unsynced, error), logs func(since time.Time) (logsync.Unsynced, error)) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.health, l.usage, l.logs
}
