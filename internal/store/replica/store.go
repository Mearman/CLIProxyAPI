// Package replica keeps one set of objects on several independent targets, so that the store keeps working, claims included, when one of them is lost.
//
// A write is a success only once a majority of the targets hold it, and a read asks them all and needs a majority to answer. Any two majorities share a target, so a read that succeeds has seen every successful write. Writers change the targets one at a time in their configured order and stop at the first one that holds something they did not expect, which orders concurrent writers. A read that finds the newest version on only some targets copies it to the others before returning it.
//
// The targets need only an atomic create-if-absent and replace-if-unchanged; nothing expires and no target talks to another.
package replica

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/MoeForge/moego/json"
	log "github.com/sirupsen/logrus"
)

// Target is one independent copy of the objects.
type Target interface {
	// Name identifies the target in logs and errors.
	Name() string
	// Read returns the content at key and a tag that changes whenever the content does. A missing key is found == false with no error.
	Read(ctx context.Context, key string) (data []byte, tag string, found bool, err error)
	// Write stores data at key only if key still holds tag, or, with an empty tag, only if it holds nothing. written is false when it held something else.
	Write(ctx context.Context, key string, data []byte, tag string) (written bool, err error)
	// List returns every key under prefix, in no particular order.
	List(ctx context.Context, prefix string) ([]string, error)
	// Remove deletes key. A missing key is not an error.
	Remove(ctx context.Context, key string) error
}

// Mirror takes an extra copy of every successful write. It is never read, so it cannot make an old copy win.
type Mirror interface {
	Put(ctx context.Context, key, contentType string, data []byte) error
	Remove(ctx context.Context, key string) error
}

var (
	// ErrPrecondition reports a conditional write whose condition no longer held. Nothing the caller wrote became current.
	ErrPrecondition = errors.New("replicated store: precondition failed")
	// ErrNoMajority reports that too few targets answered or accepted, so the outcome of a write is unknown and a read has no answer.
	ErrNoMajority = errors.New("replicated store: no majority of targets")
)

// unconditionalAttempts bounds how often an unconditional write restarts after losing a race to another writer.
const unconditionalAttempts = 8

// repairAttempts bounds how often one read tries to bring lagging targets up to date.
const repairAttempts = 3

// Object is the current content of a key.
type Object struct {
	Data        []byte
	ContentType string
	ETag        string
	Modified    time.Time
}

// envelope is what a target stores for a key: the content with a version that orders every write of it.
type envelope struct {
	Version  uint64 `json:"v"`
	Writer   string `json:"w"`
	Deleted  bool   `json:"deleted,omitempty"`
	Type     string `json:"type,omitempty"`
	Modified int64  `json:"modified"`
	Data     []byte `json:"data,omitempty"`
}

func (e *envelope) same(o *envelope) bool {
	return e != nil && o != nil && e.Version == o.Version && e.Writer == o.Writer
}

func (e *envelope) etag() string { return fmt.Sprintf("v%d-%s", e.Version, e.Writer) }

func (e *envelope) object() Object {
	return Object{Data: e.Data, ContentType: e.Type, ETag: e.etag(), Modified: time.UnixMilli(e.Modified)}
}

// Condition restricts a write. The zero value writes unconditionally.
type Condition struct {
	// Absent requires that the key holds nothing.
	Absent bool
	// ETag, when set, requires that the key still holds that version.
	ETag string
}

// Store is one set of objects kept on several targets.
type Store struct {
	targets []Target
	mirror  Mirror
	// immutable names the key prefixes whose objects are written once under a unique key, so a listing may remember what it read of them.
	immutable []string

	mu      sync.Mutex
	behind  map[string]bool
	listing map[string]Object
}

// New returns a store over targets, which must be at least three so that a majority survives the loss of one. mirror may be nil.
func New(targets []Target, mirror Mirror, immutablePrefixes []string) (*Store, error) {
	if len(targets) < 3 {
		return nil, fmt.Errorf("replicated store: %d targets configured, and fewer than 3 leave no majority when one is lost", len(targets))
	}
	return &Store{targets: targets, mirror: mirror, immutable: immutablePrefixes, behind: map[string]bool{}, listing: map[string]Object{}}, nil
}

// Mirror returns the extra copy's writer, or nil.
func (s *Store) Mirror() Mirror { return s.mirror }

func (s *Store) majority() int { return len(s.targets)/2 + 1 }

// copyState is what one target answered for a key.
type copyState struct {
	target Target
	tag    string
	env    *envelope
}

// report logs a target becoming unreachable or recovering, once per change.
func (s *Store) report(t Target, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	name := t.Name()
	switch {
	case err != nil && !s.behind[name]:
		s.behind[name] = true
		log.Errorf("replicated store: target %s is failing, so new writes are not reaching it: %v", name, err)
	case err == nil && s.behind[name]:
		delete(s.behind, name)
		log.Infof("replicated store: target %s answers again", name)
	}
}

func decode(data []byte) (*envelope, error) {
	var env envelope
	if err := json.Unmarshal(data, &env); err != nil || env.Version == 0 {
		return nil, fmt.Errorf("replicated store: a target holds content that is not a versioned object")
	}
	return &env, nil
}

func (s *Store) readOne(ctx context.Context, t Target, key string) (copyState, error) {
	data, tag, found, err := t.Read(ctx, key)
	s.report(t, err)
	if err != nil {
		return copyState{}, err
	}
	state := copyState{target: t, tag: tag}
	if found {
		if state.env, err = decode(data); err != nil {
			return copyState{}, fmt.Errorf("%s: %s: %w", t.Name(), key, err)
		}
	}
	return state, nil
}

// readAll asks every target and returns the answers in target order, or ErrNoMajority.
func (s *Store) readAll(ctx context.Context, key string) ([]copyState, error) {
	states := make([]copyState, len(s.targets))
	errs := make([]error, len(s.targets))
	var wg sync.WaitGroup
	for i, t := range s.targets {
		wg.Go(func() { states[i], errs[i] = s.readOne(ctx, t, key) })
	}
	wg.Wait()
	answered := make([]copyState, 0, len(states))
	for i := range states {
		if errs[i] == nil {
			answered = append(answered, states[i])
		}
	}
	if len(answered) < s.majority() {
		return nil, fmt.Errorf("%w: %d of %d answered for %s: %w", ErrNoMajority, len(answered), len(s.targets), key, errors.Join(errs...))
	}
	return answered, nil
}

// newest returns the current version among the answers: the highest, and between two of the same version, which only an interrupted race can leave, the one more targets hold.
func newest(states []copyState) (*envelope, int) {
	var best *envelope
	held := 0
	for _, candidate := range states {
		if candidate.env == nil {
			continue
		}
		count := 0
		for _, other := range states {
			if candidate.env.same(other.env) {
				count++
			}
		}
		if best == nil || candidate.env.Version > best.Version ||
			(candidate.env.Version == best.Version && (count > held || (count == held && candidate.env.Writer > best.Writer))) {
			best, held = candidate.env, count
		}
	}
	return best, held
}

// current returns the current version of key, having made sure every answering target it can reach holds it, or nil when the key has never been written.
//
// A repair can lose to the writer whose version it is copying, or to a newer one, so it looks again until a majority holds the newest version.
func (s *Store) current(ctx context.Context, key string) (*envelope, []copyState, error) {
	for attempt := 1; ; attempt++ {
		states, err := s.readAll(ctx, key)
		if err != nil {
			return nil, nil, err
		}
		env, held := newest(states)
		if env == nil || held == len(states) {
			return env, states, nil
		}
		// Some answering target lags. Once the repairs below have had their turn, a majority is enough: a target that refuses every repair must not stop reads.
		if attempt > repairAttempts {
			if held >= s.majority() {
				return env, states, nil
			}
			return nil, nil, fmt.Errorf("%w: %s could not be repaired", ErrNoMajority, key)
		}
		log.Debugf("replicated store: %s is on %d of %d answering targets; repairing", key, held, len(states))
		data, err := json.Marshal(env)
		if err != nil {
			return nil, nil, err
		}
		for _, state := range states {
			if env.same(state.env) {
				continue
			}
			_, errWrite := state.target.Write(ctx, key, data, state.tag)
			s.report(state.target, errWrite)
		}
		select {
		case <-ctx.Done():
			return nil, nil, ctx.Err()
		case <-time.After(time.Duration(attempt-1) * 10 * time.Millisecond):
		}
	}
}

// Get returns the current content of key, with found false when it holds nothing.
func (s *Store) Get(ctx context.Context, key string) (Object, bool, error) {
	env, _, err := s.current(ctx, key)
	if err != nil || env == nil || env.Deleted {
		return Object{}, false, err
	}
	return env.object(), true, nil
}

func writerID() (string, error) {
	nonce := make([]byte, 12)
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	return hex.EncodeToString(nonce), nil
}

// Put writes data at key if cond holds, and returns the new version.
func (s *Store) Put(ctx context.Context, key, contentType string, data []byte, cond Condition) (Object, error) {
	env, err := s.change(ctx, key, cond, envelope{Type: contentType, Data: data})
	if err != nil {
		return Object{}, err
	}
	if s.mirror != nil {
		if errMirror := s.mirror.Put(ctx, key, contentType, data); errMirror != nil {
			log.Warnf("replicated store: the extra copy of %s was not written: %v", key, errMirror)
		}
	}
	return env.object(), nil
}

// Delete removes key. A write-once object is removed from the targets; any other is replaced by a deleted version, which a target that missed the deletion cannot undo.
func (s *Store) Delete(ctx context.Context, key string) error {
	if s.writeOnce(key) {
		removed := 0
		var failures []error
		for _, t := range s.targets {
			if err := t.Remove(ctx, key); err != nil {
				s.report(t, err)
				failures = append(failures, err)
				continue
			}
			removed++
		}
		s.mu.Lock()
		delete(s.listing, key)
		s.mu.Unlock()
		if removed < s.majority() {
			return fmt.Errorf("%w: %s was removed from %d targets: %w", ErrNoMajority, key, removed, errors.Join(failures...))
		}
	} else if _, err := s.change(ctx, key, Condition{}, envelope{Deleted: true}); err != nil {
		return err
	}
	if s.mirror != nil {
		if errMirror := s.mirror.Remove(ctx, key); errMirror != nil {
			log.Warnf("replicated store: the extra copy of %s was not removed: %v", key, errMirror)
		}
	}
	return nil
}

func (s *Store) change(ctx context.Context, key string, cond Condition, next envelope) (*envelope, error) {
	var err error
	for attempt := 0; attempt < unconditionalAttempts; attempt++ {
		var env *envelope
		var conflicted bool
		env, conflicted, err = s.tryChange(ctx, key, cond, next)
		if !conflicted {
			return env, err
		}
		if cond.Absent || cond.ETag != "" {
			return nil, ErrPrecondition
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(time.Duration(attempt+1) * 20 * time.Millisecond):
		}
	}
	return nil, fmt.Errorf("replicated store: %s kept changing under %d attempts to write it", key, unconditionalAttempts)
}

// tryChange makes one attempt. conflicted means another writer got there first and nothing of this attempt is current.
func (s *Store) tryChange(ctx context.Context, key string, cond Condition, next envelope) (_ *envelope, conflicted bool, _ error) {
	found, states, err := s.current(ctx, key)
	if err != nil {
		return nil, false, err
	}
	exists := found != nil && !found.Deleted
	if (cond.Absent && exists) || (cond.ETag != "" && (!exists || found.etag() != cond.ETag)) {
		return nil, false, ErrPrecondition
	}
	next.Version = 1
	if found != nil {
		next.Version = found.Version + 1
	}
	if next.Writer, err = writerID(); err != nil {
		return nil, false, err
	}
	next.Modified = time.Now().UnixMilli()
	data, err := json.Marshal(&next)
	if err != nil {
		return nil, false, err
	}
	var accepted []Target
	var failures []error
	for _, state := range states {
		written, errWrite := state.target.Write(ctx, key, data, state.tag)
		s.report(state.target, errWrite)
		if errWrite == nil && written {
			accepted = append(accepted, state.target)
			continue
		}
		// The target may hold this very version: the write landed and its answer was lost, or a reader repaired it there first.
		now, errRead := s.readOne(ctx, state.target, key)
		switch {
		case errRead != nil:
			failures = append(failures, errors.Join(errWrite, errRead))
		case next.same(now.env):
			accepted = append(accepted, state.target)
		case errWrite != nil:
			failures = append(failures, errWrite)
		default:
			s.withdraw(ctx, key, accepted, &next, now.env)
			return nil, true, nil
		}
	}
	if len(accepted) < s.majority() {
		if cond.Absent {
			// A claim that was not made must not be completed later by a repair.
			s.withdraw(ctx, key, accepted, &next, &envelope{Version: next.Version + 1, Writer: next.Writer, Deleted: true, Modified: next.Modified})
		}
		return nil, false, fmt.Errorf("%w: %s was written to %d targets: %w", ErrNoMajority, key, len(accepted), errors.Join(failures...))
	}
	return &next, false, nil
}

// withdraw replaces this writer's own unfinished version on the targets that took it.
func (s *Store) withdraw(ctx context.Context, key string, accepted []Target, mine, with *envelope) {
	if with == nil || len(accepted) == 0 {
		return
	}
	data, err := json.Marshal(with)
	if err != nil {
		log.Errorf("replicated store: encode the withdrawal of %s: %v", key, err)
		return
	}
	for _, t := range accepted {
		state, errRead := s.readOne(ctx, t, key)
		if errRead != nil || !mine.same(state.env) {
			continue
		}
		_, errWrite := t.Write(ctx, key, data, state.tag)
		s.report(t, errWrite)
	}
}

func (s *Store) writeOnce(key string) bool {
	return slices.ContainsFunc(s.immutable, func(prefix string) bool { return strings.HasPrefix(key, prefix) })
}

// Entry is one key of a listing.
type Entry struct {
	Key      string
	ETag     string
	Modified time.Time
	Size     int
}

// keys returns the union of what the answering targets hold under prefix, needing a majority of them.
func (s *Store) keys(ctx context.Context, prefix string) ([]string, []map[string]bool, error) {
	held := make([]map[string]bool, len(s.targets))
	errs := make([]error, len(s.targets))
	var wg sync.WaitGroup
	for i, t := range s.targets {
		wg.Go(func() {
			keys, err := t.List(ctx, prefix)
			s.report(t, err)
			if err != nil {
				errs[i] = err
				return
			}
			held[i] = make(map[string]bool, len(keys))
			for _, key := range keys {
				held[i][key] = true
			}
		})
	}
	wg.Wait()
	answered := 0
	union := map[string]bool{}
	for i := range held {
		if errs[i] != nil {
			continue
		}
		answered++
		for key := range held[i] {
			union[key] = true
		}
	}
	if answered < s.majority() {
		return nil, nil, fmt.Errorf("%w: %d of %d listed %s: %w", ErrNoMajority, answered, len(s.targets), prefix, errors.Join(errs...))
	}
	keys := make([]string, 0, len(union))
	for key := range union {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	return keys, held, nil
}

// List returns the objects under prefix in key order. Reading each one repairs any a target has missed.
func (s *Store) List(ctx context.Context, prefix string) ([]Entry, error) {
	keys, held, err := s.keys(ctx, prefix)
	if err != nil {
		return nil, err
	}
	entries := make([]Entry, 0, len(keys))
	for _, key := range keys {
		s.mu.Lock()
		object, known := s.listing[key]
		s.mu.Unlock()
		// A remembered write-once object still needs reading while a target lacks it, so that it gets repaired.
		if known && slices.ContainsFunc(held, func(on map[string]bool) bool { return on != nil && !on[key] }) {
			known = false
		}
		if !known {
			found := false
			if object, found, err = s.Get(ctx, key); err != nil {
				return nil, err
			}
			if !found {
				continue
			}
			if s.writeOnce(key) {
				remembered := object
				remembered.Data = make([]byte, 0)
				s.mu.Lock()
				s.listing[key] = remembered
				s.mu.Unlock()
				entries = append(entries, Entry{Key: key, ETag: object.ETag, Modified: object.Modified, Size: len(object.Data)})
				continue
			}
		}
		entries = append(entries, Entry{Key: key, ETag: object.ETag, Modified: object.Modified, Size: len(object.Data)})
	}
	return entries, nil
}

// Probe reports whether a majority of the targets answers.
func (s *Store) Probe(ctx context.Context) error {
	_, err := s.readAll(ctx, "probe")
	return err
}

// Seed creates key with data unless it already holds something, for copying an existing store onto the targets. created is false when it was already there.
func (s *Store) Seed(ctx context.Context, key, contentType string, data []byte) (created bool, _ error) {
	if _, err := s.change(ctx, key, Condition{Absent: true}, envelope{Type: contentType, Data: data}); err != nil {
		if errors.Is(err, ErrPrecondition) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}
