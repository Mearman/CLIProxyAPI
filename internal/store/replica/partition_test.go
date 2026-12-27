package replica

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"
)

// memory is one target's content, shared by every client of it.
type memory struct {
	mu      sync.Mutex
	objects map[string][]byte
	tags    map[string]int
}

// view is one client's way to a target, which may be cut while other clients still reach it.
type view struct {
	name string
	mem  *memory
	cut  func() bool
}

var errCut = errors.New("unreachable")

// lag delays a request by a little, so that the clients' requests interleave as they would over a network.
func lag() { time.Sleep(time.Duration(rand.IntN(200)) * time.Microsecond) }

func (v view) Name() string { return v.name }

func (v view) Read(_ context.Context, key string) ([]byte, string, bool, error) {
	lag()
	if v.cut() {
		return nil, "", false, errCut
	}
	v.mem.mu.Lock()
	defer v.mem.mu.Unlock()
	data, found := v.mem.objects[key]
	if !found {
		return nil, "", false, nil
	}
	return slices.Clone(data), strconv.Itoa(v.mem.tags[key]), true, nil
}

func (v view) Write(_ context.Context, key string, data []byte, tag string) (bool, error) {
	lag()
	if v.cut() {
		return false, errCut
	}
	v.mem.mu.Lock()
	defer v.mem.mu.Unlock()
	_, found := v.mem.objects[key]
	if (tag == "" && found) || (tag != "" && (!found || tag != strconv.Itoa(v.mem.tags[key]))) {
		return false, nil
	}
	v.mem.objects[key] = slices.Clone(data)
	v.mem.tags[key]++
	return true, nil
}

func (v view) List(context.Context, string) ([]string, error) { return nil, nil }

func (v view) Remove(context.Context, string) error { return nil }

// Clients that each reach a different majority increment one counter with conditional writes. No write reported as made may be lost, and none reported as refused may take effect.
func TestConditionalWritesStayLinearUnderPartialPartitions(t *testing.T) {
	ctx := context.Background()
	for round := range 100 {
		memories := make([]*memory, 3)
		for i := range memories {
			memories[i] = &memory{objects: map[string][]byte{}, tags: map[string]int{}}
		}
		client := func(cut func(target int) bool) *Store {
			targets := make([]Target, len(memories))
			for i, mem := range memories {
				targets[i] = view{name: fmt.Sprintf("t%d", i), mem: mem, cut: func() bool { return cut(i) }}
			}
			store, err := New(targets, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			return store
		}
		whole := client(func(int) bool { return false })
		if _, err := whole.Put(ctx, "counter", "text/plain", []byte("0"), Condition{}); err != nil {
			t.Fatal(err)
		}

		var mu sync.Mutex
		made, unknown := 0, 0
		var wg sync.WaitGroup
		for c := range 4 {
			// Client 0 reaches everything; each other one has lost its way to one target, and every request may be dropped now and then.
			store := client(func(target int) bool { return (c > 0 && target == c-1) || rand.IntN(40) == 0 })
			wg.Go(func() {
				for range 8 {
					object, found, err := store.Get(ctx, "counter")
					if err != nil || !found {
						continue
					}
					n, err := strconv.Atoi(string(object.Data))
					if err != nil {
						t.Error(err)
						return
					}
					_, err = store.Put(ctx, "counter", "text/plain", []byte(strconv.Itoa(n+1)), Condition{ETag: object.ETag})
					mu.Lock()
					switch {
					case err == nil:
						made++
					case !errors.Is(err, ErrPrecondition):
						unknown++
					}
					mu.Unlock()
				}
			})
		}
		wg.Wait()
		object, found, err := whole.Get(ctx, "counter")
		if err != nil || !found {
			t.Fatalf("round %d: final read: %v", round, err)
		}
		final, err := strconv.Atoi(string(object.Data))
		if err != nil {
			t.Fatal(err)
		}
		if final < made || final > made+unknown {
			t.Fatalf("round %d: counter is %d after %d writes reported made and %d of unknown outcome", round, final, made, unknown)
		}
	}
}
