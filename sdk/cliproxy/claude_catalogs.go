package cliproxy

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	claudeauth "github.com/router-for-me/CLIProxyAPI/v8/internal/claudecatalog"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/runtime/executor/helps"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	log "github.com/sirupsen/logrus"
)

const (
	claudeCatalogRetryDelay       = 5 * time.Minute
	claudeCatalogDeniedRetryDelay = 1 * time.Hour
	claudeCatalogWorkers          = 4
)

var errClaudeCatalogSuperseded = errors.New("claude: catalog refresh superseded")

// claudeCatalogRefresher polls Anthropic's GET /v1/models per Claude OAuth credential
// on a dedicated worker pool so /v1/messages is never blocked synchronously on model
// discovery and stalled requests cannot consume the shared token refresh pool.
type claudeCatalogRefresher struct {
	coreauth.NoopHook
	service    *Service
	cancel     context.CancelFunc
	done       chan struct{}
	wake       chan struct{}
	jobs       chan *claudeCatalogJob
	results    chan *claudeCatalogJob
	removeHook func()
	now        func() time.Time
	pending    sync.Map // Auth IDs dirtied by lifecycle hooks.
	// Only the scheduler goroutine accesses the following state.
	waiting  []*claudeCatalogJob
	states   map[string]*claudeCatalogState
	inFlight map[string]*claudeCatalogJob
}

type claudeCatalogIdentity struct {
	epoch, credentialVersion         uint64
	base, token, refreshToken, proxy string
}

func claudeCatalogIdentityFor(auth *coreauth.Auth) claudeCatalogIdentity {
	base := claudeCatalogBaseURL(auth)
	token, _ := auth.Metadata["access_token"].(string)
	refreshToken, _ := auth.Metadata["refresh_token"].(string)
	return claudeCatalogIdentity{
		epoch:             auth.RegistrationEpoch,
		credentialVersion: auth.CredentialVersion,
		base:              base,
		token:             token,
		refreshToken:      refreshToken,
		proxy:             auth.ProxyURL,
	}
}

func claudeCatalogBaseURL(auth *coreauth.Auth) string {
	if auth != nil {
		if base, _ := auth.Metadata["base_url"].(string); strings.TrimSpace(base) != "" {
			return strings.TrimRight(strings.TrimSpace(base), "/")
		}
		if base := strings.TrimSpace(auth.Attributes["base_url"]); base != "" {
			return strings.TrimRight(base, "/")
		}
	}
	return claudeauth.DefaultModelsBaseURL
}

func isClaudeOAuthCatalogAuth(auth *coreauth.Auth, now time.Time) bool {
	if auth == nil || auth.Disabled || auth.Status == coreauth.StatusDisabled {
		return false
	}
	if !strings.EqualFold(strings.TrimSpace(auth.Provider), "claude") {
		return false
	}
	if auth.AuthKind() == coreauth.AuthKindAPIKey {
		return false
	}
	token, _ := auth.Metadata["access_token"].(string)
	token = strings.TrimSpace(token)
	if token == "" || (auth.RejectedAccessToken != "" && auth.RejectedAccessToken == token) {
		return false
	}
	return auth.HasValidAccessToken(now)
}

type claudeCatalogState struct {
	identity claudeCatalogIdentity
	catalog  *claudeauth.Catalog
	disabled bool
	refresh  bool
	retryAt  time.Time
}

type claudeCatalogJob struct {
	ctx      context.Context
	cancel   context.CancelFunc
	auth     *coreauth.Auth
	identity claudeCatalogIdentity
	retryAt  time.Duration
}

func (s *Service) startClaudeCatalogRefresh(ctx context.Context) *claudeCatalogRefresher {
	if s == nil || s.coreManager == nil {
		return nil
	}
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	if s.claudeCatalogs != nil {
		return s.claudeCatalogs
	}
	ctx, cancel := context.WithCancel(ctx)
	r := &claudeCatalogRefresher{
		service:  s,
		cancel:   cancel,
		done:     make(chan struct{}),
		wake:     make(chan struct{}, 1),
		jobs:     make(chan *claudeCatalogJob, 1),
		results:  make(chan *claudeCatalogJob, 1),
		now:      time.Now,
		states:   make(map[string]*claudeCatalogState),
		inFlight: make(map[string]*claudeCatalogJob),
	}
	r.removeHook = s.coreManager.AddHook(r)
	s.claudeCatalogs = r
	go r.run(ctx)
	return r
}

func (r *claudeCatalogRefresher) currentTime() time.Time {
	if r != nil && r.now != nil {
		return r.now()
	}
	return time.Now()
}

func (s *Service) claudeCatalogNow() time.Time {
	if s == nil {
		return time.Now()
	}
	s.cfgMu.RLock()
	r := s.claudeCatalogs
	s.cfgMu.RUnlock()
	if r != nil {
		return r.currentTime()
	}
	return time.Now()
}

// The catalog refresher observes credential changes only.
func (*claudeCatalogRefresher) NeedsOriginalRequestOnResult() bool { return false }

func (r *claudeCatalogRefresher) OnAuthRegistered(ctx context.Context, auth *coreauth.Auth) {
	r.OnAuthUpdated(ctx, auth)
}

func (r *claudeCatalogRefresher) OnAuthUpdated(_ context.Context, auth *coreauth.Auth) {
	if auth == nil || !strings.EqualFold(strings.TrimSpace(auth.Provider), "claude") || auth.AuthKind() == coreauth.AuthKindAPIKey {
		return
	}
	r.pending.Store(auth.ID, struct{}{})
	select {
	case r.wake <- struct{}{}:
	default:
	}
}

func (r *claudeCatalogRefresher) run(ctx context.Context) {
	var workers sync.WaitGroup
	for range claudeCatalogWorkers {
		workers.Go(func() {
			for {
				select {
				case <-ctx.Done():
					return
				case job := <-r.jobs:
					_ = r.fetch(job)
					job.cancel()
					select {
					case r.results <- job:
					case <-ctx.Done():
						return
					}
				}
			}
		})
	}
	defer func() {
		r.removeHook()
		r.cancel()
		workers.Wait()
		close(r.done)
	}()
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	r.reconcile(ctx, r.currentTime())
	for {
		var jobs chan *claudeCatalogJob
		var next *claudeCatalogJob
		if len(r.waiting) != 0 {
			jobs, next = r.jobs, r.waiting[0]
		}
		select {
		case <-ctx.Done():
			return
		case jobs <- next:
			r.waiting[0] = nil
			r.waiting = r.waiting[1:]
		case <-r.wake:
			r.pending.Range(func(key, _ any) bool {
				r.pending.Delete(key)
				r.reconcileID(ctx, key.(string), r.currentTime())
				return ctx.Err() == nil
			})
		case <-ticker.C:
			r.reconcile(ctx, r.currentTime())
		case job := <-r.results:
			now := r.currentTime()
			r.finish(job, now)
			r.reconcileID(ctx, job.auth.ID, now)
		}
	}
}

func (r *claudeCatalogRefresher) finish(job *claudeCatalogJob, now time.Time) {
	if r.inFlight[job.auth.ID] != job {
		return
	}
	delete(r.inFlight, job.auth.ID)
	if state := r.states[job.auth.ID]; state != nil && state.identity == job.identity {
		delay := job.retryAt
		if delay <= 0 {
			delay = claudeCatalogRetryDelay
		}
		state.retryAt = now.Add(delay)
	}
}

func (r *claudeCatalogRefresher) cancelJob(id string) {
	job := r.inFlight[id]
	if job == nil {
		return
	}
	job.cancel()
	if i := slices.Index(r.waiting, job); i >= 0 {
		r.waiting = slices.Delete(r.waiting, i, i+1)
		delete(r.inFlight, id)
	}
}

func (r *claudeCatalogRefresher) reconcile(ctx context.Context, now time.Time) {
	seen := make(map[string]bool)
	for _, id := range r.service.coreManager.IDsByProvider("claude") {
		if ctx.Err() != nil {
			return
		}
		seen[id] = true
		r.reconcileID(ctx, id, now)
	}
	for id := range r.states {
		if !seen[id] {
			delete(r.states, id)
			r.cancelJob(id)
		}
	}
}

func (r *claudeCatalogRefresher) reconcileID(ctx context.Context, id string, now time.Time) {
	auth, found := r.service.coreManager.GetByID(id)
	if !found || !strings.EqualFold(strings.TrimSpace(auth.Provider), "claude") || auth.AuthKind() == coreauth.AuthKindAPIKey {
		delete(r.states, id)
		r.cancelJob(id)
		return
	}
	identity := claudeCatalogIdentityFor(auth)
	disabled := auth.Disabled || auth.Status == coreauth.StatusDisabled
	catalog := auth.ActiveClaudeCatalog(now)
	state := r.states[auth.ID]
	publish := state == nil || state.identity.epoch != identity.epoch || state.disabled != disabled || !state.catalog.SameModels(catalog)
	if state == nil {
		state = &claudeCatalogState{identity: identity}
		r.states[auth.ID] = state
	} else if state.identity != identity {
		state.identity, state.refresh, state.retryAt = identity, true, time.Time{}
	}
	state.catalog, state.disabled = catalog, disabled
	if publish {
		r.service.refreshModelRegistrationForAuthWithContext(ctx, auth, nil)
	}
	if job := r.inFlight[auth.ID]; job != nil {
		if disabled || identity != job.identity {
			job.cancel()
		}
		return
	}
	if !isClaudeOAuthCatalogAuth(auth, now) || now.Before(state.retryAt) {
		return
	}
	if !state.refresh && catalog != nil {
		if catalog.Denied() {
			if now.Before(catalog.FetchedAt().Add(claudeCatalogDeniedRetryDelay)) {
				return
			}
		} else if now.Before(catalog.ExpiresAt().Add(-claudeauth.CatalogMaxAge / 2)) {
			return
		}
	}
	jobCtx, cancel := context.WithCancel(ctx)
	job := &claudeCatalogJob{ctx: jobCtx, cancel: cancel, auth: auth, identity: identity, retryAt: claudeCatalogRetryDelay}
	select {
	case r.jobs <- job:
	default:
		r.waiting = append(r.waiting, job)
	}
	r.inFlight[auth.ID] = job
	state.refresh = false
}

func (r *claudeCatalogRefresher) fetch(job *claudeCatalogJob) error {
	if err := job.ctx.Err(); err != nil {
		return err
	}
	now := r.currentTime()
	ctx := r.service.coreManager.WithAuthTransport(job.ctx, job.auth)
	client := helps.NewProxyAwareHTTPClient(ctx, r.service.currentConfig(), job.auth, 0)
	catalog, errFetch := claudeauth.FetchCatalog(ctx, client, job.identity.base, job.identity.token, now)
	if errFetch != nil {
		var statusErr claudeauth.HTTPError
		if errors.As(errFetch, &statusErr) && (statusErr.Code == http.StatusUnauthorized || statusErr.Code == http.StatusForbidden) {
			// Record an authoritative denial in memory only so we do not disable or
			// remove the credential and do not re-poll it aggressively.
			catalog = claudeauth.NewDeniedCatalog(now)
			job.retryAt = claudeCatalogDeniedRetryDelay
			log.Debugf("claude models: auth %s denied /v1/models (HTTP %d); backing off for %s", job.auth.ID, statusErr.Code, claudeCatalogDeniedRetryDelay)
		} else {
			job.retryAt = claudeCatalogRetryDelay
			log.Debugf("claude models: listing models for %s failed: %v", job.auth.ID, errFetch)
			return errFetch
		}
	} else {
		job.retryAt = claudeCatalogRetryDelay
	}
	_, _, errCommit := r.service.coreManager.Modify(coreauth.WithSkipPersist(job.ctx), job.auth.ID, job.identity.epoch, func(current *coreauth.Auth) error {
		if !strings.EqualFold(strings.TrimSpace(current.Provider), "claude") ||
			current.Disabled ||
			current.Status == coreauth.StatusDisabled ||
			claudeCatalogIdentityFor(current) != job.identity ||
			current.ClaudeCatalog != job.auth.ClaudeCatalog {
			return errClaudeCatalogSuperseded
		}
		current.ClaudeCatalog = catalog
		return nil
	})
	return errCommit
}
