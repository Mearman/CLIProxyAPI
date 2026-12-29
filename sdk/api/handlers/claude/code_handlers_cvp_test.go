package claude

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	claudeauth "github.com/router-for-me/CLIProxyAPI/v8/internal/claudecatalog"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/api/handlers"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func TestClaudeBootstrap_ProgramBadges(t *testing.T) {
	gin.SetMode(gin.TestMode)
	manager := coreauth.NewManager(nil, nil, nil)
	now := time.Now()
	cvpBadge := claudeauth.ProgramBadge{Message: "CVP: Defense Access", Variant: "neutral"}
	sonnet := &registry.ModelInfo{ID: "claude-sonnet-5-6", Type: "claude", OwnedBy: "anthropic"}
	sonnetCVP := &registry.ModelInfo{ID: "claude-sonnet-5-6-cvp", SourceModelID: "claude-sonnet-5-6", Type: "claude", OwnedBy: "anthropic"}
	sonnetNonCVP := &registry.ModelInfo{ID: "claude-sonnet-5-6-non-cvp", SourceModelID: "claude-sonnet-5-6", Type: "claude", OwnedBy: "anthropic"}
	mythos := &registry.ModelInfo{ID: "claude-mythos-5-2", Type: "claude", OwnedBy: "anthropic"}

	cvpCat := claudeauth.NewCatalogWithProgramBadges([]*registry.ModelInfo{sonnet, mythos}, map[string]claudeauth.ProgramBadge{
		"claude-sonnet-5-6": cvpBadge,
		"claude-mythos-5-2": cvpBadge,
	}, true, false, now)
	stdCat := claudeauth.NewCatalogWithProgramBadges([]*registry.ModelInfo{sonnet}, nil, true, false, now)

	ctx := context.Background()
	cvpAuth, err := manager.Register(ctx, &coreauth.Auth{ID: "boot-cvp", Provider: "claude", ClaudeCatalog: cvpCat})
	if err != nil {
		t.Fatalf("register cvp auth: %v", err)
	}
	stdAuth, err := manager.Register(ctx, &coreauth.Auth{ID: "boot-std", Provider: "claude", ClaudeCatalog: stdCat})
	if err != nil {
		t.Fatalf("register std auth: %v", err)
	}
	_, _, _ = manager.Modify(coreauth.WithSkipPersist(ctx), cvpAuth.ID, cvpAuth.RegistrationEpoch, func(cur *coreauth.Auth) error {
		cur.ClaudeCatalog = cvpCat
		return nil
	})
	_, _, _ = manager.Modify(coreauth.WithSkipPersist(ctx), stdAuth.ID, stdAuth.RegistrationEpoch, func(cur *coreauth.Auth) error {
		cur.ClaudeCatalog = stdCat
		return nil
	})

	reg := registry.GetGlobalRegistry()
	reg.RegisterClient(cvpAuth.ID, "claude", []*registry.ModelInfo{sonnet, sonnetCVP, mythos})
	reg.RegisterClient(stdAuth.ID, "claude", []*registry.ModelInfo{sonnet, sonnetNonCVP})
	t.Cleanup(func() {
		reg.UnregisterClient(cvpAuth.ID)
		reg.UnregisterClient(stdAuth.ID)
	})

	handler := NewClaudeCodeAPIHandler(&handlers.BaseAPIHandler{AuthManager: manager})
	engine := gin.New()
	engine.GET("/api/claude_cli/bootstrap", handler.ClaudeBootstrap)

	// Missing required query params returns empty JSON without program_badge_models.
	recNoParam := httptest.NewRecorder()
	engine.ServeHTTP(recNoParam, httptest.NewRequest(http.MethodGet, "/api/claude_cli/bootstrap?entrypoint=sdk-cli&program_badges=1", nil))
	if recNoParam.Code != http.StatusOK || recNoParam.Body.String() != "{}" {
		t.Fatalf("unexpected non-cli bootstrap response: %d %s", recNoParam.Code, recNoParam.Body.String())
	}

	rec := httptest.NewRecorder()
	engine.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/claude_cli/bootstrap?entrypoint=cli&program_badges=1", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var payload struct {
		ProgramBadgeModels []struct {
			ID           string                   `json:"id"`
			Section      string                   `json:"section"`
			ProgramBadge *claudeauth.ProgramBadge `json:"program_badge"`
		} `json:"program_badge_models"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	byID := make(map[string]*claudeauth.ProgramBadge, len(payload.ProgramBadgeModels))
	for _, item := range payload.ProgramBadgeModels {
		byID[item.ID] = item.ProgramBadge
	}
	if b := byID["claude-sonnet-5-6-cvp"]; b == nil || *b != cvpBadge {
		t.Fatalf("expected CVP badge on claude-sonnet-5-6-cvp, got %+v", b)
	}
	if b := byID["claude-mythos-5-2"]; b == nil || *b != cvpBadge {
		t.Fatalf("expected CVP badge on claude-mythos-5-2, got %+v", b)
	}
	if b, ok := byID["claude-sonnet-5-6"]; !ok || b != nil {
		t.Fatalf("expected bare mixed route present with nil badge, ok=%v b=%+v", ok, b)
	}
	if b, ok := byID["claude-sonnet-5-6-non-cvp"]; !ok || b != nil {
		t.Fatalf("expected -non-cvp route present with nil badge, ok=%v b=%+v", ok, b)
	}
}
