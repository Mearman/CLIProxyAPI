package cliproxy

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync/atomic"
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/config"
)

func TestReadServedModels(t *testing.T) {
	status := http.StatusOK
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/models" || r.Header.Get("Authorization") != "Bearer secret" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{"data":[{"id":"b"},{"id":""},{"id":"a"},{"id":"b"}]}`))
	}))
	defer server.Close()
	compat := &config.OpenAICompatibility{Name: "route", BaseURL: server.URL + "/v1", DiscoverModels: true, APIKeyEntries: []config.OpenAICompatibilityAPIKey{{APIKey: "secret"}}}

	served, err := readServedModels(context.Background(), compat)
	if err != nil || !slices.Equal(served, []string{"a", "b"}) {
		t.Fatalf("served = %v, %v", served, err)
	}
	status = http.StatusServiceUnavailable
	if served, err = readServedModels(context.Background(), compat); err == nil || served != nil {
		t.Fatalf("an unhealthy server served %v, %v", served, err)
	}
}

func TestOpenAICompatModelsFollowDiscovery(t *testing.T) {
	s := &Service{}
	compat := &config.OpenAICompatibility{Name: "Route", DiscoverModels: true, Models: []config.OpenAICompatibilityModel{{Name: "a", Alias: "alias-a"}, {Name: "gone", Alias: "gone"}}}
	ids := func() (out []string) {
		for _, model := range s.openAICompatModels(compat) {
			out = append(out, model.ID)
		}
		return out
	}
	if got := ids(); got != nil {
		t.Fatalf("before a read: %v", got)
	}
	if !s.compatDiscovered.set("route", []string{"a", "b"}) || s.compatDiscovered.set("route", []string{"a", "b"}) {
		t.Fatal("a change is reported once")
	}
	if got := ids(); !slices.Equal(got, []string{"alias-a", "b"}) {
		t.Fatalf("served: %v", got)
	}
	s.compatDiscovered.set("route", nil)
	if got := ids(); got != nil {
		t.Fatalf("withdrawn: %v", got)
	}
}

func TestFailedReadKeepsTheLastRouteOfAModel(t *testing.T) {
	var lanDown, tailnetDown atomic.Bool
	listing := func(down *atomic.Bool) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if down.Load() {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			_, _ = w.Write([]byte(`{"data":[{"id":"m"}]}`))
		}))
	}
	lan, tailnet := listing(&lanDown), listing(&tailnetDown)
	defer lan.Close()
	defer tailnet.Close()
	s := &Service{cfg: &config.Config{OpenAICompatibility: []config.OpenAICompatibility{
		{Name: "lan", BaseURL: lan.URL, DiscoverModels: true},
		{Name: "tailnet", BaseURL: tailnet.URL, DiscoverModels: true},
	}}}
	check := func(step string, wantLan, wantTailnet []string) {
		t.Helper()
		s.discoverCompatModels(context.Background())
		if got := s.compatDiscovered.models("lan"); !slices.Equal(got, wantLan) {
			t.Fatalf("%s: lan serves %v, want %v", step, got, wantLan)
		}
		if got := s.compatDiscovered.models("tailnet"); !slices.Equal(got, wantTailnet) {
			t.Fatalf("%s: tailnet serves %v, want %v", step, got, wantTailnet)
		}
	}
	m := []string{"m"}
	check("both answer", m, m)
	lanDown.Store(true)
	check("one route down is withdrawn", nil, m)
	tailnetDown.Store(true)
	check("the last route is kept", nil, m)
	lanDown.Store(false)
	check("a recovered route lets the failing one go", m, nil)
	tailnetDown.Store(false)
	check("both back", m, m)
	lanDown.Store(true)
	tailnetDown.Store(true)
	check("both failing at once keeps both", m, m)
}
