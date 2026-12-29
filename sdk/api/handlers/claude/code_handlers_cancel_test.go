package claude

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/claudeconnectors"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/logging"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/api/handlers"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	coreexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	sdkconfig "github.com/router-for-me/CLIProxyAPI/v8/sdk/config"
	log "github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"
)

type blockingStreamExecutor struct {
	started chan struct{}
}

func (e *blockingStreamExecutor) Identifier() string { return "claude" }

func (e *blockingStreamExecutor) Execute(context.Context, *coreauth.Auth, coreexecutor.Request, coreexecutor.Options) (coreexecutor.Response, error) {
	return coreexecutor.Response{}, nil
}

func (e *blockingStreamExecutor) ExecuteStream(ctx context.Context, _ *coreauth.Auth, _ coreexecutor.Request, _ coreexecutor.Options) (*coreexecutor.StreamResult, error) {
	chunks := make(chan coreexecutor.StreamChunk)
	go func() {
		defer close(chunks)
		close(e.started)
		<-ctx.Done()
	}()
	return &coreexecutor.StreamResult{Chunks: chunks}, nil
}

func (e *blockingStreamExecutor) CountTokens(context.Context, *coreauth.Auth, coreexecutor.Request, coreexecutor.Options) (coreexecutor.Response, error) {
	return coreexecutor.Response{}, nil
}

func (e *blockingStreamExecutor) Refresh(_ context.Context, auth *coreauth.Auth) (*coreauth.Auth, error) {
	return auth, nil
}

func (e *blockingStreamExecutor) HttpRequest(context.Context, *coreauth.Auth, *http.Request) (*http.Response, error) {
	return nil, nil
}

func TestClaudeMessagesLogs499WhenCancelledBeforeHeaders(t *testing.T) {
	gin.SetMode(gin.TestMode)
	logger := log.StandardLogger()
	previousHooks := logger.ReplaceHooks(make(log.LevelHooks))
	previousLevel := logger.GetLevel()
	hook := logtest.NewLocal(logger)
	logger.SetLevel(log.InfoLevel)
	t.Cleanup(func() { logger.ReplaceHooks(previousHooks); logger.SetLevel(previousLevel) })

	const model = "cancel-499-claude-model"
	authID := "cancel-499-claude-auth"
	manager := coreauth.NewManager(nil, nil, nil)
	started := make(chan struct{})
	manager.RegisterExecutor(&blockingStreamExecutor{started: started})
	if _, err := manager.Register(context.Background(), &coreauth.Auth{ID: authID, Provider: "claude"}); err != nil {
		t.Fatal(err)
	}
	registry.GetGlobalRegistry().RegisterClient(authID, "claude", []*registry.ModelInfo{{ID: model, Name: model}})
	t.Cleanup(func() { registry.GetGlobalRegistry().UnregisterClient(authID) })

	cfg := &sdkconfig.SDKConfig{}
	base := handlers.NewBaseAPIHandlers(cfg, manager)
	handler := NewClaudeCodeAPIHandler(base)
	handler.OAuthConnectors = claudeconnectors.New(manager, func() *sdkconfig.SDKConfig { return cfg })

	t.Run("cancelled_before_prepare_local_finishes", func(t *testing.T) {
		hook.Reset()
		engine := gin.New()
		engine.Use(logging.GinLogrusLogger())
		engine.POST("/v1/messages", func(c *gin.Context) {
			c.Set("accessProvider", "api-key")
			c.Set("userApiKey", "key")
			ctx, cancel := context.WithCancel(c.Request.Context())
			cancel()
			c.Request = c.Request.WithContext(ctx)
			handler.ClaudeMessages(c)
		})
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/v1/messages", bytes.NewReader([]byte(`{"model":"`+model+`","stream":true,"messages":[{"role":"user","content":"hi"}]}`)))
		engine.ServeHTTP(rec, req)
		entries := hook.AllEntries()
		if len(entries) != 1 {
			t.Fatalf("entries = %d, want 1", len(entries))
		}
		if entries[0].Level != log.WarnLevel || !strings.HasPrefix(entries[0].Message, "499 |") {
			t.Fatalf("log = level:%v msg:%q, want warn starting with 499 |", entries[0].Level, entries[0].Message)
		}
	})

	t.Run("cancelled_while_waiting_for_first_stream_chunk", func(t *testing.T) {
		hook.Reset()
		engine := gin.New()
		engine.Use(logging.GinLogrusLogger())
		engine.POST("/v1/messages", handler.ClaudeMessages)
		ctx, cancel := context.WithCancel(context.Background())
		req := httptest.NewRequest(http.MethodPost, "/v1/messages", bytes.NewReader([]byte(`{"model":"`+model+`","stream":true,"messages":[{"role":"user","content":"hi"}]}`))).WithContext(ctx)
		rec := httptest.NewRecorder()
		done := make(chan struct{})
		go func() {
			defer close(done)
			engine.ServeHTTP(rec, req)
		}()
		<-started
		cancel()
		<-done
		entries := hook.AllEntries()
		if len(entries) != 1 {
			t.Fatalf("entries = %d, want 1", len(entries))
		}
		if entries[0].Level != log.WarnLevel || !strings.HasPrefix(entries[0].Message, "499 |") {
			t.Fatalf("log = level:%v msg:%q, want warn starting with 499 |", entries[0].Level, entries[0].Message)
		}
	})
}
