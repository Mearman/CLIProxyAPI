package sharedstate

import (
	"context"
	"errors"
	"sort"
	"strings"
	"sync"
)

// fakeRemote is an in-memory object store whose availability a test controls.
type fakeRemote struct {
	mu      sync.Mutex
	objects map[string][]byte
	version map[string]int
	down    bool
	calls   int
}

func newFakeRemote() *fakeRemote {
	return &fakeRemote{objects: map[string][]byte{}, version: map[string]int{}}
}

var errStoreDown = errors.New("store unreachable")

func (f *fakeRemote) setDown(down bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.down = down
}

func (f *fakeRemote) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func (f *fakeRemote) PutShared(_ context.Context, key string, data []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.down {
		return errStoreDown
	}
	f.objects[key] = append([]byte(nil), data...)
	f.version[key]++
	return nil
}

func (f *fakeRemote) GetShared(_ context.Context, key string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.down {
		return nil, errStoreDown
	}
	data, ok := f.objects[key]
	if !ok {
		return nil, errors.New("not found")
	}
	return append([]byte(nil), data...), nil
}

func (f *fakeRemote) ListShared(_ context.Context, prefix string) ([]Object, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.down {
		return nil, errStoreDown
	}
	var out []Object
	for key := range f.objects {
		if strings.HasPrefix(key, prefix) {
			out = append(out, Object{Key: key, ETag: string(rune('a' + f.version[key]))})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out, nil
}
