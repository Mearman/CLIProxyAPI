package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/quota"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func TestQuotaEndpoint(t *testing.T) {
	server := newTestServer(t)
	manager := server.handlers.AuthManager
	a, err := manager.Register(context.Background(), &auth.Auth{ID: "private-login.json", Index: "opaque", Provider: "claude"})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	for _, kind := range []string{"session", "weekly"} {
		manager.History.Add(now, true, quota.Sample{Account: a.ID, Kind: kind, Observed: now, Reset: now.Add(time.Hour), Used: 25})
	}
	for _, key := range []string{"", "test-key"} {
		req := httptest.NewRequest(http.MethodGet, "/v1/quota", nil)
		if key != "" {
			req.Header.Set("Authorization", "Bearer "+key)
		}
		req.Header.Set("X-Workload-Project", "synthetic")
		rec := httptest.NewRecorder()
		server.engine.ServeHTTP(rec, req)
		if key == "" {
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("missing auth: %d", rec.Code)
			}
			continue
		}
		var result auth.QuotaResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" || result.Version != 1 || len(result.Accounts) != 1 || len(result.Accounts[0].Windows) != 2 || strings.Contains(rec.Body.String(), a.ID) || req.Header.Get("X-Workload-Project") != "" {
			t.Fatalf("unexpected response %d %s", rec.Code, rec.Body.String())
		}
		t.Logf("quota-v1 %s", rec.Body.String())
	}
}
