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

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/config"
	log "github.com/sirupsen/logrus"
)

const (
	// compatDiscoveryInterval is how often the served models of discover-models providers are read.
	compatDiscoveryInterval = 5 * time.Second
	// compatDiscoveryTimeout bounds one read, so a route that drops packets is withdrawn within an interval and this.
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
		model := config.OpenAICompatibilityModel{Name: name, Alias: name}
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

// discoverCompatModels reads every discover-models provider once, concurrently, and registers again the credentials of those whose models changed.
func (s *Service) discoverCompatModels(ctx context.Context) {
	cfg := s.currentConfig()
	if cfg == nil {
		return
	}
	var wg sync.WaitGroup
	for i := range cfg.OpenAICompatibility {
		compat := cfg.OpenAICompatibility[i]
		if compat.Disabled || !compat.DiscoverModels {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			served, err := readServedModels(ctx, &compat)
			if ctx.Err() != nil || !s.compatDiscovered.set(compat.Name, served) {
				return
			}
			if err != nil {
				log.Warnf("openai-compatibility %s: models withdrawn: %v", compat.Name, err)
			} else {
				log.Infof("openai-compatibility %s: serves %v", compat.Name, served)
			}
			s.registerCompatProviderAgain(ctx, compat.Name)
		}()
	}
	wg.Wait()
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
		if err = applyDiscoveryProxy(transport, compat.APIKeyEntries[0].ProxyURL); err != nil {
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
