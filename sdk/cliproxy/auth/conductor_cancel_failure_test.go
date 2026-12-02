package auth

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
)

// cancelThenErrorExecutor streams one payload chunk and, once the consumer has cancelled the request, reports err, so the error always reaches the conductor after the cancellation.
type cancelThenErrorExecutor struct {
	err error
	// neverClose leaves the channel open after the error, as an executor that ignores cancellation would.
	neverClose bool
	// release closes the channel of a neverClose executor once the test is over, so no goroutine outlives it.
	release chan struct{}
	// cancelled is closed by the consumer right after it cancelled the request, so the executor reports only afterwards.
	cancelled chan struct{}
}

func (*cancelThenErrorExecutor) Identifier() string { return "cancelthenerror" }

func (*cancelThenErrorExecutor) Execute(context.Context, *Auth, cliproxyexecutor.Request, cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
	return cliproxyexecutor.Response{}, errors.New("not implemented")
}

func (e *cancelThenErrorExecutor) ExecuteStream(context.Context, *Auth, cliproxyexecutor.Request, cliproxyexecutor.Options) (*cliproxyexecutor.StreamResult, error) {
	chunks := make(chan cliproxyexecutor.StreamChunk, 1)
	chunks <- cliproxyexecutor.StreamChunk{Payload: []byte(`{"type":"response.created"}`)}
	go func() {
		defer func() {
			if e.neverClose {
				<-e.release
			}
			close(chunks)
		}()
		<-e.cancelled
		if e.err != nil {
			chunks <- cliproxyexecutor.StreamChunk{Err: e.err}
		}
	}()
	return &cliproxyexecutor.StreamResult{Chunks: chunks}, nil
}

func (*cancelThenErrorExecutor) Refresh(_ context.Context, auth *Auth) (*Auth, error) {
	return auth, nil
}

func (*cancelThenErrorExecutor) CountTokens(context.Context, *Auth, cliproxyexecutor.Request, cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
	return cliproxyexecutor.Response{}, errors.New("not implemented")
}

func (*cancelThenErrorExecutor) HttpRequest(context.Context, *Auth, *http.Request) (*http.Response, error) {
	return nil, errors.New("not implemented")
}

type resultSignal struct {
	NoopHook
	authID  string
	results chan Result
}

func (h *resultSignal) OnResult(_ context.Context, result Result) {
	if result.AuthID != h.authID {
		return
	}
	select {
	case h.results <- result:
	default:
	}
}

// cancelledStream runs one stream whose upstream error follows the client's cancellation and returns what the conductor recorded, waiting for it through the result hook, never by sleeping. A stream that must record nothing reports through quiet instead of waiting.
func cancelledStream(t *testing.T, executor *cancelThenErrorExecutor, wantResult bool) (consumerDone <-chan struct{}, recorded <-chan Result, manager *Manager, authID string) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	model := "cancel-then-error-model-" + uuid.NewString()
	authID = "cancel-then-error-auth-" + uuid.NewString()
	auth := &Auth{ID: authID, Provider: "cancelthenerror", Status: StatusActive}
	hook := &resultSignal{authID: authID, results: make(chan Result, 4)}
	manager = NewManager(nil, nil, hook)
	manager.SetRetryConfig(0, 0, 0)
	executor.cancelled = make(chan struct{})
	manager.RegisterExecutor(executor)
	registry.GetGlobalRegistry().RegisterClient(authID, auth.Provider, []*registry.ModelInfo{{ID: model}})
	t.Cleanup(func() { registry.GetGlobalRegistry().UnregisterClient(authID) })
	if _, errRegister := manager.Register(context.Background(), auth); errRegister != nil {
		t.Fatalf("Register() error = %v", errRegister)
	}
	result, errStream := manager.ExecuteStream(ctx, []string{"cancelthenerror"}, cliproxyexecutor.Request{Model: model}, cliproxyexecutor.Options{})
	if errStream != nil {
		t.Fatalf("ExecuteStream() error = %v", errStream)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		var once sync.Once
		for range result.Chunks {
			once.Do(func() {
				cancel()
				close(executor.cancelled)
			})
		}
		// A stream that carried no chunk still has to release the executor.
		once.Do(func() {
			cancel()
			close(executor.cancelled)
		})
	}()
	return done, hook.results, manager, authID
}

func TestAnUpstreamFailureReportedAfterTheClientCancelledIsStillRecorded(t *testing.T) {
	for i := 0; i < 200; i++ {
		upstream := &Error{HTTPStatus: http.StatusBadGateway, Code: ErrorCodeTransientTransport, Message: "upstream returned a malformed call"}
		done, recorded, manager, authID := cancelledStream(t, &cancelThenErrorExecutor{err: upstream}, true)
		<-done
		select {
		case result := <-recorded:
			if result.Success || result.Error == nil || result.Error.HTTPStatus != http.StatusBadGateway {
				t.Fatalf("run %d: recorded %+v, want the upstream 502 failure", i, result)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("run %d: no result recorded for a 502 that followed the client's cancellation", i)
		}
		if current, ok := manager.GetByID(authID); !ok || current.Failed != 1 {
			t.Fatalf("run %d: auth failures = %v, want 1", i, current)
		}
	}
}

func TestACancellationErrorAfterTheClientCancelledIsNotRecorded(t *testing.T) {
	for i := 0; i < 200; i++ {
		done, recorded, manager, authID := cancelledStream(t, &cancelThenErrorExecutor{err: context.Canceled}, false)
		<-done
		// The error is the last thing the executor sends and its channel closes straight after, so once the consumer is done nothing is left to record.
		select {
		case result := <-recorded:
			t.Fatalf("run %d: recorded %+v for a plain cancellation, want nothing", i, result)
		default:
		}
		if current, ok := manager.GetByID(authID); !ok || current.Failed != 0 {
			t.Fatalf("run %d: auth failures = %v for a plain cancellation, want 0", i, current)
		}
	}
}

func TestACancelledStreamClosesForTheConsumerWhileTheExecutorKeepsItsChannelOpen(t *testing.T) {
	executor := &cancelThenErrorExecutor{neverClose: true, release: make(chan struct{})}
	t.Cleanup(func() { close(executor.release) })

	done, _, _, _ := cancelledStream(t, executor, false)

	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the consumer is still waiting for the stream after the client cancelled, because the executor never closed its channel")
	}
}

func TestAFailureSentLateByAnExecutorThatKeepsItsChannelOpenIsStillRecorded(t *testing.T) {
	executor := &cancelThenErrorExecutor{neverClose: true, release: make(chan struct{}), err: &Error{HTTPStatus: http.StatusBadGateway, Code: ErrorCodeTransientTransport, Message: "late upstream failure"}}
	t.Cleanup(func() { close(executor.release) })

	done, recorded, _, _ := cancelledStream(t, executor, true)

	<-done
	select {
	case result := <-recorded:
		if result.Success || result.Error == nil || result.Error.HTTPStatus != http.StatusBadGateway {
			t.Fatalf("recorded %+v, want the late 502 failure", result)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("a failure sent after the cancellation was never recorded")
	}
}
