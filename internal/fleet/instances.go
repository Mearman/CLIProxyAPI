package fleet

import (
	"context"
	"sort"
	"strings"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/sharedstate"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/util"
)

// SessionCounts counts the sessions session routing saw since the instance started.
type SessionCounts struct {
	Routed   int64 `json:"routed"`
	Unrouted int64 `json:"unrouted"`
	Unserved int64 `json:"unserved"`
}

// Instance describes one instance. Fields the instance never recorded are null.
type Instance struct {
	Host             string                           `json:"host"`
	Source           string                           `json:"source"`
	Version          string                           `json:"version"`
	StartedAt        *time.Time                       `json:"started_at"`
	Heartbeat        *time.Time                       `json:"heartbeat"`
	HeartbeatEvery   int64                            `json:"heartbeat_every_seconds"`
	LastSuccess      *time.Time                       `json:"last_success"`
	Errors           int64                            `json:"errors"`
	LastError        string                           `json:"last_error"`
	LastErrorAt      *time.Time                       `json:"last_error_at"`
	CatalogsDegraded bool                             `json:"catalogs_degraded"`
	Catalogs         map[string]registry.CatalogState `json:"catalogs"`
	SessionCounts    SessionCounts                    `json:"session_counts"`
	InFlight         *sharedstate.InFlight            `json:"in_flight"`
}

// Instances is the answer to an instances query. Errors lists records that could not be read, so a partial answer is visible as one.
type Instances struct {
	Configured bool       `json:"configured"`
	Instances  []Instance `json:"instances"`
	Errors     []string   `json:"errors"`
}

func instanceFrom(record sharedstate.Health, source string) Instance {
	out := Instance{
		Host: record.Host, Source: source, Version: record.BinaryVersion,
		Heartbeat: record.HeartbeatAt, HeartbeatEvery: record.HeartbeatEverySeconds,
		LastSuccess: record.LastSuccessAt, Errors: record.ErrorCount, LastError: util.RedactLogText(record.LastError), LastErrorAt: record.LastErrorAt,
		CatalogsDegraded: record.CatalogsDegraded, Catalogs: record.Catalogs,
		SessionCounts: SessionCounts{Routed: record.RoutedSessions, Unrouted: record.UnroutedSessions, Unserved: record.UnservedSessions},
		InFlight:      record.InFlight,
	}
	if !record.StartedAt.IsZero() {
		out.StartedAt = &record.StartedAt
	}
	return out
}

// healthRecords reads every stored health record.
func (s *Service) healthRecords(ctx context.Context) (map[string]sharedstate.Health, []string, error) {
	prefix := sharedstate.HealthKeyPrefix + "/"
	listing, err := s.cached("objects "+prefix, func() (cachedListing, error) {
		objects, errList := s.cfg.Store.ListSharedAfter(ctx, prefix, "")
		return cachedListing{objects: objects}, errList
	})
	if err != nil {
		return nil, nil, err
	}
	records := map[string]sharedstate.Health{}
	problems := []string{}
	for _, object := range listing.objects {
		host, ok := strings.CutSuffix(strings.TrimPrefix(object.Key, prefix), ".json")
		if !ok {
			continue
		}
		// A health record is rewritten in place, so its ETag is part of the cache key.
		entry, errGet := s.cached("health "+object.Key+" "+object.ETag, func() (cachedListing, error) {
			data, errData := s.cfg.Store.GetShared(ctx, object.Key)
			return cachedListing{data: data}, errData
		})
		if errGet != nil {
			problems = append(problems, problem(host, "health record could not be read", errGet))
			continue
		}
		var record sharedstate.Health
		if errDecode := json.Unmarshal(entry.data, &record); errDecode != nil {
			problems = append(problems, problem(host, "health record is not valid", errDecode))
			continue
		}
		record.Host = host
		records[host] = record
	}
	return records, problems, nil
}

// Instances reports every instance that stored a health record, with this one taken from its live state.
func (s *Service) Instances(ctx context.Context) (Instances, error) {
	records, problems, err := s.healthRecords(ctx)
	if err != nil {
		return Instances{}, err
	}
	health, _, _ := s.cfg.Local.sources()
	own := records[s.cfg.Host]
	if health != nil {
		live := health()
		// The live record has not been written, so it carries the time of the last write.
		live.HeartbeatAt = own.HeartbeatAt
		own = live
	} else {
		// The stored record is an earlier write, possibly of an earlier run, so only its time is kept.
		own = sharedstate.Health{HeartbeatAt: own.HeartbeatAt}
		own.InFlight = s.cfg.Local.InFlight()
		catalogs := registry.ModelCatalogStates()
		own.Catalogs, own.CatalogsDegraded = catalogs, false
		for _, state := range catalogs {
			own.CatalogsDegraded = own.CatalogsDegraded || state.Degraded
		}
	}
	own.Host, own.BinaryVersion = s.cfg.Host, s.cfg.Version
	out := Instances{Configured: true, Instances: []Instance{instanceFrom(own, SourceLive)}, Errors: problems}
	for host, record := range records {
		if host != s.cfg.Host {
			out.Instances = append(out.Instances, instanceFrom(record, SourceStore))
		}
	}
	sort.Slice(out.Instances, func(i, j int) bool { return out.Instances[i].Host < out.Instances[j].Host })
	return out, nil
}
