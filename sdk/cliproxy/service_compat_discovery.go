package cliproxy

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/config"
	log "github.com/sirupsen/logrus"
)

const (
	// compatDiscoveryInterval is how often the served models of discover-models providers are read.
	compatDiscoveryInterval = 5 * time.Second
	// compatDiscoveryTimeout bounds one read, so a route that drops packets is withdrawn within an interval and this while another route serves its models.
	compatDiscoveryTimeout = 3 * time.Second
	// compatDiscoveryBodyLimit bounds the listing read from a server.
	compatDiscoveryBodyLimit = 1 << 20
)

// compatDiscovery holds the models each discover-models provider served at its latest read, by lower-cased provider name.
type compatDiscovery struct {
	mu     sync.RWMutex
	served map[string][]string
}

func (d *compatDiscovery) models(name string) []string {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.served[strings.ToLower(strings.TrimSpace(name))]
}

// set records a provider's served models and reports whether they changed.
func (d *compatDiscovery) set(name string, models []string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	key := strings.ToLower(strings.TrimSpace(name))
	if slices.Equal(d.served[key], models) {
		return false
	}
	if d.served == nil {
		d.served = map[string][]string{}
	}
	d.served[key] = models
	return true
}

// openAICompatModels returns the models to register for a provider: the configured ones, or for a discover-models provider the ones its server serves now.
func (s *Service) openAICompatModels(compat *config.OpenAICompatibility) []*ModelInfo {
	if !compat.DiscoverModels {
		return buildOpenAICompatibilityConfigModels(compat)
	}
	served := *compat
	served.Models = nil
	for _, name := range s.compatDiscovered.models(compat.Name) {
		// Nothing is declared for a model known only by its listing, so "none" is allowed: otherwise a request to turn reasoning off is sent on as the lowest level.
		model := config.OpenAICompatibilityModel{Name: name, Alias: name, Thinking: &registry.ThinkingSupport{Levels: []string{"none", "low", "medium", "high"}}}
		for _, configured := range compat.Models {
			if configured.Name == name {
				model = configured
				break
			}
		}
		served.Models = append(served.Models, model)
	}
	return buildOpenAICompatibilityConfigModels(&served)
}

func (s *Service) startCompatDiscovery(ctx context.Context) {
	go func() {
		ticker := time.NewTicker(compatDiscoveryInterval)
		defer ticker.Stop()
		for {
			s.discoverCompatModels(ctx)
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
}

// compatRead is the outcome of one read of a discover-models provider's listing.
type compatRead struct {
	name   string
	served []string
	err    error
}

// discoverCompatModels reads every discover-models provider once, concurrently, and registers again the credentials of those whose models changed.
//
// A failed read withdraws a provider's models only when another provider answered this round for all of them. A read fails as readily on a loaded host or a busy server as on a dead one, and withdrawing a model's last route turns its requests into "unknown provider" errors that clients do not retry. A route that is really down then answers requests with its connection error instead.
func (s *Service) discoverCompatModels(ctx context.Context) {
	cfg := s.currentConfig()
	if cfg == nil {
		return
	}
	var reads []*compatRead
	var wg sync.WaitGroup
	for i := range cfg.OpenAICompatibility {
		compat := cfg.OpenAICompatibility[i]
		if compat.Disabled || !compat.DiscoverModels {
			continue
		}
		read := &compatRead{name: compat.Name}
		reads = append(reads, read)
		wg.Add(1)
		go func() {
			defer wg.Done()
			read.served, read.err = readServedModels(ctx, &compat)
		}()
	}
	wg.Wait()
	if ctx.Err() != nil {
		return
	}
	answered := map[string]bool{}
	for _, read := range reads {
		for _, model := range read.served {
			answered[model] = true
		}
	}
	for _, read := range reads {
		if read.err != nil && slices.ContainsFunc(s.compatDiscovered.models(read.name), func(model string) bool { return !answered[model] }) {
			log.Debugf("openai-compatibility %s: keeping the last listing, no other route answers for its models: %v", read.name, read.err)
			continue
		}
		if !s.compatDiscovered.set(read.name, read.served) {
			continue
		}
		if read.err != nil {
			log.Warnf("openai-compatibility %s: models withdrawn: %v", read.name, read.err)
		} else {
			log.Infof("openai-compatibility %s: serves %v", read.name, read.served)
		}
		s.registerCompatProviderAgain(ctx, read.name)
	}
}

func (s *Service) registerCompatProviderAgain(ctx context.Context, name string) {
	if s.coreManager == nil {
		return
	}
	for _, auth := range s.coreManager.List() {
		if _, compatName, ok := openAICompatInfoFromAuth(auth); ok && strings.EqualFold(compatName, name) {
			s.completeModelRegistrationForAuth(ctx, auth)
		}
	}
}

// readServedModels returns the sorted model ids of the provider's /models listing.
func readServedModels(ctx context.Context, compat *config.OpenAICompatibility) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, compatDiscoveryTimeout)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSuffix(strings.TrimSpace(compat.BaseURL), "/")+"/models", nil)
	if err != nil {
		return nil, err
	}
	for key, value := range compat.Headers {
		if !strings.HasPrefix(value, "$") {
			request.Header.Set(key, value)
		}
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.DisableKeepAlives = true
	if len(compat.APIKeyEntries) > 0 {
		if key := strings.TrimSpace(compat.APIKeyEntries[0].APIKey); key != "" {
			request.Header.Set("Authorization", "Bearer "+key)
		}
		if transport, err = discoveryTransport(transport, compat.APIKeyEntries[0].ProxyURL); err != nil {
			return nil, err
		}
	}
	response, err := (&http.Client{Transport: transport}).Do(request)
	if err != nil {
		return nil, err
	}
	defer func() {
		if errClose := response.Body.Close(); errClose != nil {
			log.Debugf("openai-compatibility %s: close model listing: %v", compat.Name, errClose)
		}
	}()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("model listing answered %s", response.Status)
	}
	var listing struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err = json.NewDecoder(io.LimitReader(response.Body, compatDiscoveryBodyLimit)).Decode(&listing); err != nil {
		return nil, fmt.Errorf("model listing: %w", err)
	}
	var served []string
	for _, entry := range listing.Data {
		if id := strings.TrimSpace(entry.ID); id != "" {
			served = append(served, id)
		}
	}
	slices.Sort(served)
	return slices.Compact(served), nil
}
