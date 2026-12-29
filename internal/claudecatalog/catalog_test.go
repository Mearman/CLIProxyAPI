package claudecatalog

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"
)

func TestFetchCatalog_MythosCVPEntitlement(t *testing.T) {
	var seenAuth, seenVersion, seenBeta, seenUA string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenAuth = r.Header.Get("Authorization")
		seenVersion = r.Header.Get("Anthropic-Version")
		seenBeta = r.Header.Get("Anthropic-Beta")
		seenUA = r.Header.Get("User-Agent")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"data": [
				{
					"id": "claude-mythos-5-2",
					"type": "model",
					"display_name": "Claude Mythos 5.2",
					"line": "mythos",
					"created_at": "2026-11-09T18:30:00Z",
					"max_input_tokens": 1000000,
					"max_tokens": 128000,
					"capabilities": {
						"image_input": {"supported": true},
						"effort": {
							"supported": true,
							"low": {"supported": true},
							"medium": {"supported": true},
							"high": {"supported": true},
							"xhigh": {"supported": true},
							"max": {"supported": true}
						},
						"server_tools": {"web_search": {"supported": true}},
						"thinking": {
							"supported": true,
							"types": {
								"adaptive": {"supported": true},
								"disabled": {"supported": false}
							}
						}
					}
				},
				{
					"id": "claude-mythos-5-1",
					"type": "model",
					"display_name": "Claude Mythos 5.1",
					"line": "mythos",
					"created_at": "2026-09-01T00:00:00Z",
					"max_input_tokens": 1000000,
					"max_tokens": 128000,
					"capabilities": {
						"image_input": {"supported": true},
						"effort": {
							"supported": true,
							"low": {"supported": true},
							"medium": {"supported": true},
							"high": {"supported": true},
							"xhigh": {"supported": true},
							"max": {"supported": true}
						},
						"thinking": {
							"supported": true,
							"types": {
								"adaptive": {"supported": true},
								"disabled": {"supported": false}
							}
						}
					}
				}
			],
			"has_more": false
		}`))
	}))
	defer srv.Close()

	now := time.Date(2026, 12, 29, 1, 0, 0, 0, time.UTC)
	cat, err := FetchCatalog(context.Background(), srv.Client(), srv.URL, "sk-ant-oat-test", now)
	if err != nil {
		t.Fatalf("FetchCatalog() error = %v", err)
	}
	if seenAuth != "Bearer sk-ant-oat-test" || seenVersion != modelsAnthropicVersion || seenBeta != modelsAnthropicBeta || seenUA != modelsUserAgent {
		t.Fatalf("unexpected headers: auth=%q version=%q beta=%q ua=%q", seenAuth, seenVersion, seenBeta, seenUA)
	}
	if !cat.CVPEntitled() {
		t.Fatal("CVPEntitled() = false, want true")
	}
	if !cat.HasModel("claude-mythos-5-2") || !cat.HasModel("CLAUDE-MYTHOS-5-1") {
		t.Fatal("expected both Mythos models in catalog")
	}
	models := cat.Models()
	if len(models) != 2 {
		t.Fatalf("len(Models()) = %d, want 2", len(models))
	}
	m52 := models[0]
	if m52.ID != "claude-mythos-5-2" || m52.DisplayName != "Claude Mythos 5.2" || m52.Created != 1794249000 {
		t.Fatalf("unexpected mythos 5.2 identity: %+v", m52)
	}
	if m52.ContextLength != 1000000 || m52.MaxCompletionTokens != 128000 {
		t.Fatalf("unexpected mythos 5.2 limits: ctx=%d max=%d", m52.ContextLength, m52.MaxCompletionTokens)
	}
	wantLevels := []string{"low", "medium", "high", "xhigh", "max"}
	if m52.Thinking == nil || m52.Thinking.ZeroAllowed || !m52.Thinking.DynamicAllowed || !slices.Equal(m52.Thinking.Levels, wantLevels) {
		t.Fatalf("unexpected mythos 5.2 thinking: %+v", m52.Thinking)
	}
	if m52.NativeCapabilities == nil || m52.NativeCapabilities.WebSearch == nil || !*m52.NativeCapabilities.WebSearch {
		t.Fatalf("expected mythos 5.2 web_search capability")
	}
	if cat.Active(now.Add(CatalogMaxAge-time.Second)) == nil {
		t.Fatal("expected catalog active just before expiry")
	}
	if cat.Active(now.Add(CatalogMaxAge)) != nil {
		t.Fatal("expected catalog inactive at expiry")
	}
}

func TestFetchCatalog_NonCVPPaginationAndErrors(t *testing.T) {
	pages := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pages++
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Query().Get("after_id") == "" {
			_, _ = w.Write([]byte(`{"data":[{"id":"claude-sonnet-5-6","display_name":"Claude Sonnet 5.6"}],"has_more":true,"last_id":"claude-sonnet-5-6"}`))
			return
		}
		if got := r.URL.Query().Get("after_id"); got != "claude-sonnet-5-6" {
			t.Errorf("after_id = %q, want claude-sonnet-5-6", got)
		}
		_, _ = w.Write([]byte(`{"data":[{"id":"claude-haiku-5-5","display_name":"Claude Haiku 5.5"}],"has_more":false}`))
	}))
	defer srv.Close()

	now := time.Date(2026, 12, 29, 1, 0, 0, 0, time.UTC)
	cat, err := FetchCatalog(context.Background(), srv.Client(), srv.URL, "sk-ant-oat-non-cvp", now)
	if err != nil {
		t.Fatalf("FetchCatalog() error = %v", err)
	}
	if pages != 2 {
		t.Fatalf("pages = %d, want 2", pages)
	}
	if cat.CVPEntitled() {
		t.Fatal("CVPEntitled() = true, want false")
	}
	if !cat.HasModel("claude-sonnet-5-6") || !cat.HasModel("claude-haiku-5-5") {
		t.Fatal("expected paginated models to be merged")
	}

	deniedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"error":{"type":"permission_error","message":"oauth_not_allowed_for_organization"}}`, http.StatusForbidden)
	}))
	defer deniedSrv.Close()

	_, err = FetchCatalog(context.Background(), deniedSrv.Client(), deniedSrv.URL, "sk-ant-oat-denied", now)
	var statusErr HTTPError
	if !errors.As(err, &statusErr) || statusErr.Code != http.StatusForbidden {
		t.Fatalf("expected HTTPError 403, got %v", err)
	}
}

func TestCatalogSameModelsAndIsMythosModelID(t *testing.T) {
	now := time.Date(2026, 12, 29, 1, 0, 0, 0, time.UTC)
	a := NewCatalog(nil, false, now)
	b := NewDeniedCatalog(now)
	if a.SameModels(b) {
		t.Fatal("empty catalog must differ from denied catalog")
	}
	if !b.Denied() || b.CVPEntitled() {
		t.Fatal("denied catalog flags unexpected")
	}
	for _, tc := range []struct {
		id   string
		want bool
	}{
		{"claude-mythos-5-2", true},
		{"claude-mythos-5-1[1m]", true},
		{"anthropic/claude-mythos-5-2(high)", true},
		{"mythos-5-2", true},
		{"claude-fable-5-2", false},
		{"claude-sonnet-5-6", false},
	} {
		if got := IsMythosModelID(tc.id); got != tc.want {
			t.Errorf("IsMythosModelID(%q) = %v, want %v", tc.id, got, tc.want)
		}
	}
}
