// Package replica keeps one set of objects on several independent targets, so that the store keeps working, claims included, when one of them is lost.
//
// Each key is a CASPaxos register (https://arxiv.org/abs/1802.07000) whose acceptors are the targets. A change first has a majority promise to refuse anything older than its ballot, takes the value accepted under the highest ballot among them, and has a majority accept the result under its own ballot. Any two majorities share a target, so every change starts from the one before it, whichever targets each writer can reach. A read returns what a majority holds under one ballot, and runs such a round, changing nothing, when no majority agrees.
//
// The targets need only an atomic create-if-absent and replace-if-unchanged; nothing expires and no target talks to another.
package replica

import (
	"context"
	crand "crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"math/rand/v2"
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

// roundAttempts bounds how often a round restarts after another writer's ballot overtook it.
const roundAttempts = 32

// backoffStep scales the random pause before a round restarts, so that writers who collided do not collide again.
const backoffStep = 2 * time.Millisecond

// casAttempts bounds how often one request to a target is repeated because the target changed between being read and written.
const casAttempts = 4

// Object is the current content of a key.
type Object struct {
	Data        []byte
	ContentType string
	ETag        string
	Modified    time.Time
}

// ballot orders the rounds that change a key.
type ballot struct {
	Round    uint64 `json:"r"`
	Proposer string `json:"p"`
}

func (b ballot) less(o ballot) bool {
	return b.Round < o.Round || (b.Round == o.Round && b.Proposer < o.Proposer)
}

// envelope is what a target stores for a key: the ballot it has promised, the ballot under which it accepted its value, and the value. Version counts the values the key has had; zero means the target holds only a promise.
type envelope struct {
	Promised ballot `json:"promised"`
	Accepted ballot `json:"b"`
	Version  uint64 `json:"v"`
	Writer   string `json:"w"`
	Deleted  bool   `json:"deleted,omitempty"`
	Type     string `json:"type,omitempty"`
	Modified int64  `json:"modified"`
	Data     []byte `json:"data,omitempty"`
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
	// immutable names the key prefixes whose objects are written once under a unique key and only ever removed.
	immutable []string

	mu     sync.Mutex
	behind map[string]bool
}

// New returns a store over targets, which must be at least three so that a majority survives the loss of one. mirror may be nil.
func New(targets []Target, mirror Mirror, immutablePrefixes []string) (*Store, error) {
	if len(targets) < 3 {
		return nil, fmt.Errorf("replicated store: %d targets configured, and fewer than 3 leave no majority when one is lost", len(targets))
	}
	return &Store{targets: targets, mirror: mirror, immutable: immutablePrefixes, behind: map[string]bool{}}, nil
}

// Mirror returns the extra copy's writer, or nil.
func (s *Store) Mirror() Mirror { return s.mirror }

func (s *Store) majority() int { return len(s.targets)/2 + 1 }

// copyState is what one target answered for a key. env is the zero value when the target holds nothing.
type copyState struct {
	target Target
	tag    string
	env    envelope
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

func decode(data []byte) (envelope, error) {
	var env envelope
	if err := json.Unmarshal(data, &env); err != nil || env.Promised.Round == 0 {
		return env, fmt.Errorf("replicated store: a target holds content that is not a versioned object")
	}
	return env, nil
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

// errOvertaken reports that another round's ballot got in the way, so this one must start again with a higher ballot.
var errOvertaken = errors.New("replicated store: overtaken by another writer")

// update replaces what one target holds for key with what change makes of it. change returns false to refuse.
func (s *Store) update(ctx context.Context, t Target, key string, change func(envelope) (envelope, bool)) (held envelope, sent bool, _ error) {
	for range casAttempts {
		state, err := s.readOne(ctx, t, key)
		if err != nil {
			return envelope{}, sent, err
		}
		next, ok := change(state.env)
		if !ok {
			return state.env, sent, errOvertaken
		}
		data, err := json.Marshal(&next)
		if err != nil {
			return envelope{}, sent, err
		}
		written, err := t.Write(ctx, key, data, state.tag)
		s.report(t, err)
		if err != nil {
			// The write may have landed all the same.
			return envelope{}, true, err
		}
		if written {
			return next, true, nil
		}
	}
	return envelope{}, sent, errOvertaken
}

type answer struct {
	held envelope
	sent bool
	err  error
}

func (s *Store) updateAll(ctx context.Context, key string, change func(envelope) (envelope, bool)) []answer {
	answers := make([]answer, len(s.targets))
	var wg sync.WaitGroup
	for i, t := range s.targets {
		wg.Go(func() { answers[i].held, answers[i].sent, answers[i].err = s.update(ctx, t, key, change) })
	}
	wg.Wait()
	return answers
}

// shortfall explains why fewer than a majority of answers succeeded: overtaken, which a higher ballot may overcome, or unreachable.
func (s *Store) shortfall(key string, answers []answer, seen *uint64) error {
	reachable := 0
	var failures []error
	for _, a := range answers {
		if a.err == nil || errors.Is(a.err, errOvertaken) {
			reachable++
		} else {
			failures = append(failures, a.err)
		}
		*seen = max(*seen, a.held.Promised.Round)
	}
	if reachable < s.majority() {
		return fmt.Errorf("%w: %d of %d answered for %s: %w", ErrNoMajority, reachable, len(s.targets), key, errors.Join(failures...))
	}
	return errOvertaken
}

// runRound is one CASPaxos round under b: change is given the current value and returns the one to keep. sent reports that some target may hold the returned value even when the round failed.
func (s *Store) runRound(ctx context.Context, key string, b ballot, seen *uint64, change func(envelope) envelope) (result envelope, sent bool, _ error) {
	promises := s.updateAll(ctx, key, func(held envelope) (envelope, bool) {
		if !held.Promised.less(b) {
			return held, false
		}
		held.Promised = b
		return held, true
	})
	promised := 0
	var current envelope
	for _, a := range promises {
		if a.err != nil {
			continue
		}
		promised++
		if current.Accepted.less(a.held.Accepted) {
			current = a.held
		}
	}
	if promised < s.majority() {
		return envelope{}, false, s.shortfall(key, promises, seen)
	}
	next := change(current)
	// Nothing was ever written and nothing is to be: the promises alone keep any older round from writing.
	if next.Version == 0 {
		return next, false, nil
	}
	next.Promised, next.Accepted = b, b
	accepts := s.updateAll(ctx, key, func(held envelope) (envelope, bool) {
		if b.less(held.Promised) {
			return held, false
		}
		return next, true
	})
	accepted := 0
	for _, a := range accepts {
		sent = sent || a.sent
		if a.err == nil {
			accepted++
		}
	}
	if accepted < s.majority() {
		return next, sent, s.shortfall(key, accepts, seen)
	}
	return next, sent, nil
}

// rounds runs rounds with rising ballots until one is not overtaken. after is told how each attempt that failed ended.
func (s *Store) rounds(ctx context.Context, key string, seen uint64, change func(envelope) envelope, after func(next envelope, sent bool)) (envelope, error) {
	proposer, err := randomID()
	if err != nil {
		return envelope{}, err
	}
	for attempt := 1; attempt <= roundAttempts; attempt++ {
		next, sent, err := s.runRound(ctx, key, ballot{Round: seen + 1, Proposer: proposer}, &seen, change)
		if err == nil {
			return next, nil
		}
		after(next, sent)
		if !errors.Is(err, errOvertaken) {
			return envelope{}, err
		}
		seen++
		select {
		case <-ctx.Done():
			return envelope{}, ctx.Err()
		case <-time.After(rand.N(time.Duration(attempt) * backoffStep)):
		}
	}
	return envelope{}, fmt.Errorf("%w: %s kept changing under %d attempts", ErrNoMajority, key, roundAttempts)
}

// current returns the value of key, the zero value when it has never been written.
func (s *Store) current(ctx context.Context, key string) (envelope, error) {
	states, err := s.readAll(ctx, key)
	if err != nil {
		return envelope{}, err
	}
	var seen uint64
	for _, candidate := range states {
		seen = max(seen, candidate.env.Promised.Round)
		agreeing := 0
		for _, other := range states {
			if other.env.Accepted == candidate.env.Accepted {
				agreeing++
			}
		}
		if agreeing >= s.majority() {
			s.catchUp(ctx, key, states, candidate.env)
			return candidate.env, nil
		}
	}
	return s.rounds(ctx, key, seen, func(current envelope) envelope { return current }, func(envelope, bool) {})
}

// catchUp gives the targets that missed a chosen value that value, as the delivery of a delayed accept would. A target that has promised a later round keeps what it has.
func (s *Store) catchUp(ctx context.Context, key string, states []copyState, chosen envelope) {
	for _, state := range states {
		if !state.env.Accepted.less(chosen.Accepted) {
			continue
		}
		log.Debugf("replicated store: target %s is behind on %s; repairing", state.target.Name(), key)
		_, _, _ = s.update(ctx, state.target, key, func(held envelope) (envelope, bool) {
			if chosen.Accepted.less(held.Promised) || !held.Accepted.less(chosen.Accepted) {
				return held, false
			}
			next := chosen
			next.Promised = chosen.Accepted
			return next, true
		})
	}
}

// Get returns the current content of key, with found false when it holds nothing.
func (s *Store) Get(ctx context.Context, key string) (Object, bool, error) {
	env, err := s.current(ctx, key)
	if err != nil || env.Version == 0 || env.Deleted {
		return Object{}, false, err
	}
	return env.object(), true, nil
}

func randomID() (string, error) {
	nonce := make([]byte, 12)
	if _, err := crand.Read(nonce); err != nil {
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

// change writes next at key if cond holds.
//
// A round that failed may still have left next on some targets, where a later round can adopt it. Each value of a key has the next version number, so a current value of the same version that is not this one proves this one was never chosen; only a later version leaves that unknown.
func (s *Store) change(ctx context.Context, key string, cond Condition, next envelope) (*envelope, error) {
	id, err := randomID()
	if err != nil {
		return nil, err
	}
	next.Writer, next.Modified = id, time.Now().UnixMilli()
	var exposed uint64 // the version under which next may be on some target
	var outcome error
	result, err := s.rounds(ctx, key, 0, func(current envelope) envelope {
		outcome = nil
		if current.Writer == id {
			return current
		}
		exists := current.Version != 0 && !current.Deleted
		if (cond.Absent && exists) || (cond.ETag != "" && (!exists || current.etag() != cond.ETag)) {
			outcome = ErrPrecondition
			if exposed != 0 && current.Version > exposed {
				outcome = fmt.Errorf("%w: whether %s was written before being replaced is unknown", ErrNoMajority, key)
			}
			return current
		}
		written := next
		written.Version = current.Version + 1
		return written
	}, func(attempted envelope, sent bool) {
		if sent && attempted.Writer == id {
			exposed = attempted.Version
		}
	})
	if err != nil {
		if cond.Absent && exposed != 0 {
			// A claim reported as failed must not be completed by a later round.
			s.abandon(ctx, key, id)
		}
		return nil, err
	}
	if outcome != nil {
		return nil, outcome
	}
	return &result, nil
}

// abandon deletes key again if it holds the value named id, as far as the targets can be reached.
func (s *Store) abandon(ctx context.Context, key, id string) {
	_, err := s.rounds(ctx, key, 0, func(current envelope) envelope {
		if current.Writer != id {
			return current
		}
		current.Version++
		current.Writer, current.Deleted, current.Data = id+"-abandoned", true, nil
		return current
	}, func(envelope, bool) {})
	if err != nil {
		log.Warnf("replicated store: could not withdraw the unfinished claim of %s: %v", key, err)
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

// List returns the objects under prefix in key order. Reading each one repairs any a target has missed. A write-once object held everywhere is listed by name alone, without its version's time or size, since there can be very many and nothing compares their versions.
func (s *Store) List(ctx context.Context, prefix string) ([]Entry, error) {
	keys, held, err := s.keys(ctx, prefix)
	if err != nil {
		return nil, err
	}
	entries := make([]Entry, 0, len(keys))
	for _, key := range keys {
		missing := slices.ContainsFunc(held, func(on map[string]bool) bool { return on != nil && !on[key] })
		if s.writeOnce(key) && !missing {
			entries = append(entries, Entry{Key: key, ETag: "once", Modified: time.Unix(0, 0)})
			continue
		}
		object, found, err := s.Get(ctx, key)
		if err != nil {
			return nil, err
		}
		if found {
			entries = append(entries, Entry{Key: key, ETag: object.ETag, Modified: object.Modified, Size: len(object.Data)})
		}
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
