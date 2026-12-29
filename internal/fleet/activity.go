package fleet

import (
	"context"
	"sort"
	"strconv"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/usagesync"
)

// Counters adds up requests.
type Counters struct {
	Demand              *Demand `json:"demand,omitempty"`
	Requests            int64   `json:"requests"`
	Failed              int64   `json:"failed"`
	LatencyMillis       int64   `json:"latency_ms"`
	InputTokens         int64   `json:"input_tokens"`
	OutputTokens        int64   `json:"output_tokens"`
	ReasoningTokens     int64   `json:"reasoning_tokens"`
	CachedTokens        int64   `json:"cached_tokens"`
	CacheReadTokens     int64   `json:"cache_read_tokens"`
	CacheCreationTokens int64   `json:"cache_creation_tokens"`
	TotalTokens         int64   `json:"total_tokens"`
}

func (c *Counters) add(r usagesync.Record) {
	c.Requests++
	if r.Failed {
		c.Failed++
	}
	c.LatencyMillis += r.LatencyMillis
	c.InputTokens += r.InputTokens
	c.OutputTokens += r.OutputTokens
	c.ReasoningTokens += r.ReasoningTokens
	c.CachedTokens += r.CachedTokens
	c.CacheReadTokens += r.CacheReadTokens
	c.CacheCreationTokens += r.CacheCreationTokens
	c.TotalTokens += r.TotalTokens
}

// Bucket counts the requests that started within one interval.
type Bucket struct {
	Start time.Time `json:"start"`
	Counters
}

// ModelUsage counts the requests one provider served with one model.
type ModelUsage struct {
	Provider string `json:"provider"`
	Model    string `json:"model"`
	Counters
}

// Demand counts observed tokens within the query window, independently of shared account utilisation.
type Demand struct {
	Recent  int64     `json:"tokens_1h"`
	Day     int64     `json:"tokens_24h"`
	Week    int64     `json:"tokens_7d"`
	Hour    [24]int64 `json:"tokens_by_utc_hour"`
	Weekday [7]int64  `json:"tokens_by_utc_weekday"`
}

func (d *Demand) add(r usagesync.Record, until time.Time) {
	at := r.RequestedAt.UTC()
	age := until.Sub(at)
	if age < 0 || age >= 7*24*time.Hour {
		return
	}
	if age < time.Hour {
		d.Recent += r.TotalTokens
	}
	if age < 24*time.Hour {
		d.Day += r.TotalTokens
	}
	d.Week += r.TotalTokens
	d.Hour[at.Hour()] += r.TotalTokens
	d.Weekday[at.Weekday()] += r.TotalTokens
}

// Usage is usage added up: in total, over time and by model. Buckets with no request are left out.
type Usage struct {
	ByAuthID  map[string]*Counters `json:"by_auth_id"`
	ByRepo    map[string]*Counters `json:"by_repo"`
	ByProject map[string]*Counters `json:"by_project"`
	Totals    Counters             `json:"totals"`
	Buckets   []Bucket             `json:"buckets"`
	Models    []ModelUsage         `json:"models"`
}

// InstanceActivity is one instance's usage. Source is SourceLive when it includes records read from the instance itself.
type InstanceActivity struct {
	Host   string `json:"host"`
	Source string `json:"source"`
	Usage
}

// Activity is the answer to an activity query. The embedded Usage is the sum over Instances.
type Activity struct {
	Configured    bool      `json:"configured"`
	Since         time.Time `json:"since"`
	Until         time.Time `json:"until"`
	BucketSeconds int64     `json:"bucket_seconds"`
	Usage
	Instances []InstanceActivity `json:"instances"`
	Errors    []string           `json:"errors"`
}

type modelKey struct{ provider, model string }

type tally struct {
	until                    time.Time
	authIDs, repos, projects map[string]*Counters
	totals                   Counters
	buckets                  map[time.Time]*Counters
	models                   map[modelKey]*Counters
}

func newTally(until time.Time) *tally {
	return &tally{until: until, authIDs: map[string]*Counters{}, repos: map[string]*Counters{}, projects: map[string]*Counters{}, buckets: map[time.Time]*Counters{}, models: map[modelKey]*Counters{}}
}

func (t *tally) add(r usagesync.Record, width time.Duration) {
	t.totals.add(r)
	addGroup := func(groups map[string]*Counters, label string) {
		if groups[label] == nil {
			groups[label] = &Counters{Demand: &Demand{}}
		}
		groups[label].add(r)
		groups[label].Demand.add(r, t.until)
	}
	addGroup(t.authIDs, r.AuthID)
	addGroup(t.repos, r.Repo)
	addGroup(t.projects, r.Project)
	start := r.RequestedAt.UTC().Truncate(width)
	if t.buckets[start] == nil {
		t.buckets[start] = &Counters{}
	}
	t.buckets[start].add(r)
	key := modelKey{r.Provider, r.Model}
	if t.models[key] == nil {
		t.models[key] = &Counters{}
	}
	t.models[key].add(r)
}

func (t *tally) usage() Usage {
	out := Usage{ByAuthID: t.authIDs, ByRepo: t.repos, ByProject: t.projects, Totals: t.totals, Buckets: []Bucket{}, Models: []ModelUsage{}}
	for start, counters := range t.buckets {
		out.Buckets = append(out.Buckets, Bucket{Start: start, Counters: *counters})
	}
	sort.Slice(out.Buckets, func(i, j int) bool { return out.Buckets[i].Start.Before(out.Buckets[j].Start) })
	for key, counters := range t.models {
		out.Models = append(out.Models, ModelUsage{Provider: key.provider, Model: key.model, Counters: *counters})
	}
	sort.Slice(out.Models, func(i, j int) bool {
		a, b := out.Models[i], out.Models[j]
		if a.Provider != b.Provider {
			return a.Provider < b.Provider
		}
		return a.Model < b.Model
	})
	return out
}

// bucketWidth keeps the number of buckets in a window in the tens.
func bucketWidth(window time.Duration) time.Duration {
	switch {
	case window <= 6*time.Hour:
		return 5 * time.Minute
	case window <= 48*time.Hour:
		return time.Hour
	default:
		return 6 * time.Hour
	}
}

// Activity adds up the usage of the requests started in the past window by host, or by every instance when host is empty.
func (s *Service) Activity(ctx context.Context, host string, window time.Duration) (Activity, error) {
	until := s.cfg.Now().UTC()
	since := until.Add(-window)
	width := bucketWidth(window)
	out := Activity{Configured: true, Since: since, Until: until, BucketSeconds: int64(width / time.Second), Instances: []InstanceActivity{}, Errors: []string{}}
	hosts, err := s.hosts(ctx, usagesync.KeyPrefix, host)
	if err != nil {
		return Activity{}, err
	}
	fleet := newTally(until)
	_, unsynced, _ := s.cfg.Local.sources()
	for _, name := range hosts {
		own := newTally(until)
		source := SourceStore
		add := func(records []usagesync.Record) {
			for _, record := range records {
				if record.RequestedAt.Before(since) {
					continue
				}
				own.add(record, width)
				fleet.add(record, width)
			}
		}
		// The local data is read before the listing, so a batch uploaded in between is skipped there and counted once.
		var local usagesync.Unsynced
		if name == s.cfg.Host && unsynced != nil {
			if local, err = unsynced(); err != nil {
				out.Errors = append(out.Errors, problem(name, "local usage could not be read", err))
				local = usagesync.Unsynced{}
			} else {
				source = SourceLive
				add(local.Records)
			}
		}
		objects, errList := s.batches(ctx, usagesync.KeyPrefix, name, since)
		if errList != nil {
			out.Errors = append(out.Errors, problem(name, "usage could not be listed", errList))
		}
		if source == SourceLive {
			kept := objects[:0:0]
			for _, object := range objects {
				if inStoreOnly(object.Key, ".jsonl", local.Batches, local.At) {
					kept = append(kept, object)
				}
			}
			objects = kept
		}
		// A few batches are held at a time, so memory does not grow with the window.
		unread := 0
		var errUnread error
		for start := 0; start < len(objects); start += fetchParallel {
			if err = ctx.Err(); err != nil {
				return Activity{}, err
			}
			for _, result := range s.fetch(ctx, objects[start:min(start+fetchParallel, len(objects))]) {
				records, errRead := []usagesync.Record(nil), result.err
				if errRead == nil {
					records, errRead = usagesync.Decode(result.data)
				}
				if errRead != nil {
					unread, errUnread = unread+1, errRead
					continue
				}
				add(records)
			}
		}
		if unread > 0 {
			out.Errors = append(out.Errors, problem(name, strconv.Itoa(unread)+" usage batches could not be read", errUnread))
		}
		out.Instances = append(out.Instances, InstanceActivity{Host: name, Source: source, Usage: own.usage()})
	}
	out.Usage = fleet.usage()
	return out, nil
}
