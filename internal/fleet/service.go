package fleet

import (
	"context"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/sharedstate"
	log "github.com/sirupsen/logrus"
)

const (
	// MaxWindow is the furthest back a query may reach.
	MaxWindow = 7 * 24 * time.Hour
	// CacheTTL is how long a listing or a health record read from the store is reused.
	CacheTTL = 15 * time.Second
	// maxCacheBytes bounds the memory held by cached batch objects.
	maxCacheBytes = 64 << 20
	// fetchParallel is the number of batch objects downloaded at once.
	fetchParallel = 8
)

// Store is the part of the shared object store this package reads. Keys are relative to the store's own prefix.
type Store interface {
	GetShared(ctx context.Context, key string) ([]byte, error)
	// ListSharedAfter returns the objects under prefix whose key sorts after startAfter.
	ListSharedAfter(ctx context.Context, prefix, startAfter string) ([]sharedstate.Object, error)
	// ListSharedDirs returns the names of the groups directly under prefix.
	ListSharedDirs(ctx context.Context, prefix string) ([]string, error)
}

// Config configures a Service.
type Config struct {
	Store Store
	// Local holds this instance's live sources.
	Local *Local
	// Host is this instance's name in the store's keys.
	Host string
	// Version is the version of the running binary.
	Version string
	// Now supplies the time windows end at. Zero means time.Now.
	Now func() time.Time
}

// Service answers fleet queries. Batch objects never change once stored, so they are cached until memory is needed; listings and health records are cached for CacheTTL.
type Service struct {
	cfg Config

	// maxBatches is maxScanBatches, lowered by tests.
	maxBatches int

	mu          sync.Mutex
	listings    map[string]cachedListing
	objects     map[string][]byte
	objectOrder []string
	objectBytes int
}

type cachedListing struct {
	at      time.Time
	objects []sharedstate.Object
	dirs    []string
	data    []byte
}

// NewService returns a service reading cfg.Store.
func NewService(cfg Config) *Service {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Local == nil {
		cfg.Local = &Local{}
	}
	return &Service{cfg: cfg, maxBatches: maxScanBatches, listings: map[string]cachedListing{}, objects: map[string][]byte{}}
}

// cached returns the listing stored under id if it is younger than CacheTTL, else loads and stores it.
func (s *Service) cached(id string, load func() (cachedListing, error)) (cachedListing, error) {
	now := s.cfg.Now()
	s.mu.Lock()
	entry, ok := s.listings[id]
	s.mu.Unlock()
	if ok && now.Sub(entry.at) < CacheTTL {
		return entry, nil
	}
	entry, err := load()
	if err != nil {
		return cachedListing{}, err
	}
	entry.at = now
	s.mu.Lock()
	defer s.mu.Unlock()
	// Ids carry a moving window start, so expired entries are dropped as new ones arrive.
	for key, old := range s.listings {
		if now.Sub(old.at) >= CacheTTL {
			delete(s.listings, key)
		}
	}
	s.listings[id] = entry
	return entry, nil
}

// batches lists the batch objects of one host that were sealed at or after since, oldest first. Every record or line in a batch predates its sealing, so an older batch holds nothing newer than since. This host's own listing is never cached: it must be read after the unsynced local data it is paired with.
func (s *Service) batches(ctx context.Context, kind, host string, since time.Time) ([]sharedstate.Object, error) {
	prefix := kind + "/" + host + "/"
	// Batch names start with the zero-padded sealing time, rounded down to the minute here so that queries made close together share a listing.
	after := prefix + batchTimeName(since.Truncate(time.Minute))
	load := func() (cachedListing, error) {
		objects, err := s.cfg.Store.ListSharedAfter(ctx, prefix, after)
		sort.Slice(objects, func(i, j int) bool { return objects[i].Key < objects[j].Key })
		return cachedListing{objects: objects}, err
	}
	if host == s.cfg.Host {
		entry, err := load()
		return entry.objects, err
	}
	entry, err := s.cached("objects "+after, load)
	return entry.objects, err
}

// hosts names the instances to report on: the one asked for, or every instance that stored anything of the given kind, and this one.
func (s *Service) hosts(ctx context.Context, kind, host string) ([]string, error) {
	if host != "" {
		return []string{host}, nil
	}
	entry, err := s.cached("dirs "+kind, func() (cachedListing, error) {
		dirs, err := s.cfg.Store.ListSharedDirs(ctx, kind+"/")
		return cachedListing{dirs: dirs}, err
	})
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{s.cfg.Host: true}
	for _, name := range entry.dirs {
		seen[name] = true
	}
	out := make([]string, 0, len(seen))
	for name := range seen {
		out = append(out, name)
	}
	sort.Strings(out)
	return out, nil
}

// object returns the content of an immutable batch object.
func (s *Service) object(ctx context.Context, key string) ([]byte, error) {
	s.mu.Lock()
	data, ok := s.objects[key]
	s.mu.Unlock()
	if ok {
		return data, nil
	}
	data, err := s.cfg.Store.GetShared(ctx, key)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok = s.objects[key]; !ok {
		s.objects[key] = data
		s.objectOrder = append(s.objectOrder, key)
		s.objectBytes += len(data)
		for s.objectBytes > maxCacheBytes && len(s.objectOrder) > 0 {
			oldest := s.objectOrder[0]
			s.objectOrder = s.objectOrder[1:]
			s.objectBytes -= len(s.objects[oldest])
			delete(s.objects, oldest)
		}
	}
	return data, nil
}

type fetched struct {
	data []byte
	err  error
}

// fetch downloads the objects, a few at a time, in the order given.
func (s *Service) fetch(ctx context.Context, objects []sharedstate.Object) []fetched {
	out := make([]fetched, len(objects))
	limit := make(chan struct{}, fetchParallel)
	var wg sync.WaitGroup
	for i := range objects {
		if err := ctx.Err(); err != nil {
			out[i].err = err
			continue
		}
		wg.Add(1)
		limit <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-limit }()
			out[i].data, out[i].err = s.object(ctx, objects[i].Key)
		}()
	}
	wg.Wait()
	return out
}

// batchTimeName is the leading part of the name of a batch sealed at t.
func batchTimeName(t time.Time) string {
	nanos := t.UnixNano()
	if nanos < 0 {
		nanos = 0
	}
	digits := make([]byte, 20)
	for i := len(digits) - 1; i >= 0; i-- {
		digits[i] = byte('0' + nanos%10)
		nanos /= 10
	}
	return string(digits)
}

// inStoreOnly reports whether the stored batch must be read besides the unsynced local data: it is neither one of the batches still held locally nor sealed after the local data was read.
func inStoreOnly(key, suffix string, held map[string]bool, readAt time.Time) bool {
	name := strings.TrimSuffix(key[strings.LastIndexByte(key, '/')+1:], suffix)
	return !held[name] && name <= batchTimeName(readAt)+"~"
}

// problem records why part of an answer is missing. The cause, which can name local paths and object keys, goes to this instance's log only.
func problem(host, what string, err error) string {
	log.Warnf("fleet: %s: %s: %v", host, what, err)
	return host + ": " + what
}
