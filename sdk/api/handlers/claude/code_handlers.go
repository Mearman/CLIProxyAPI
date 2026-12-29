// Package claude provides HTTP handlers for Claude API code-related functionality.
// This package implements Claude-compatible streaming chat completions with sophisticated
// client rotation and quota management systems to ensure high availability and optimal
// resource utilization across multiple backend clients. It handles request translation
// between Claude API format and the underlying Gemini backend, providing seamless
// API compatibility while maintaining robust error handling and connection management.
package claude

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/claudeconnectors"
	claudemodels "github.com/router-for-me/CLIProxyAPI/v8/internal/client/claude/models"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/clienterror"
	. "github.com/router-for-me/CLIProxyAPI/v8/internal/constant"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/interfaces"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/logging"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/runtime/executor/helps"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/util"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/api/handlers"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	coreusage "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/usage"
	log "github.com/sirupsen/logrus"
)

// ClaudeCodeAPIHandler contains the handlers for Claude API endpoints.
// It holds a pool of clients to interact with the backend service.
type ClaudeCodeAPIHandler struct {
	*handlers.BaseAPIHandler
	OAuthConnectors *claudeconnectors.Gateway
}

// NewClaudeCodeAPIHandler creates a new Claude API handlers instance.
// It takes an BaseAPIHandler instance as input and returns a ClaudeCodeAPIHandler.
//
// Parameters:
//   - apiHandlers: The base API handler instance.
//
// Returns:
//   - *ClaudeCodeAPIHandler: A new Claude code API handler instance.
func NewClaudeCodeAPIHandler(apiHandlers *handlers.BaseAPIHandler) *ClaudeCodeAPIHandler {
	return &ClaudeCodeAPIHandler{
		BaseAPIHandler: apiHandlers,
	}
}

// HandlerType returns the identifier for this handler implementation.
func (h *ClaudeCodeAPIHandler) HandlerType() string {
	return Claude
}

// Models returns a list of models supported by this handler.
func (h *ClaudeCodeAPIHandler) Models() []map[string]any {
	// Get dynamic models from the global registry
	modelRegistry := registry.GetGlobalRegistry()
	return modelRegistry.GetAvailableModels("claude")
}

// ClaudeMessages handles Claude-compatible streaming chat completions.
// This function implements a sophisticated client rotation and quota management system
// to ensure high availability and optimal resource utilization across multiple backend clients.
//
// Parameters:
//   - c: The Gin context for the request.
func (h *ClaudeCodeAPIHandler) ClaudeMessages(c *gin.Context) {
	// Extract raw JSON data from the incoming request, decoding any supported Content-Encoding.
	rawJSON, err := handlers.ReadRequestBody(c)
	// If data retrieval fails, return a 400 Bad Request error.
	if err != nil {
		c.JSON(clienterror.HTTPStatusFromErrorOr(err, http.StatusBadRequest), handlers.ErrorResponse{
			Error: handlers.ErrorDetail{
				Message: fmt.Sprintf("Invalid request: %v", err),
				Type:    "invalid_request_error",
			},
		})
		return
	}

	// Decode claude-fable-5-dd-<reversed> model IDs back to the real model name for routing.
	rawJSON = rewriteClaudeDDModelInBody(rawJSON)
	rawJSON = routeSessionModel(h.AuthManager.SessionRouter(), c.Request.Header, rawJSON)

	var local *claudeconnectors.LocalTools
	if h.OAuthConnectors != nil && coreusage.IsNativeAccessProvider(c.GetString("accessProvider")) && !claudeconnectors.DeclinesInjectedTools(c.Request.Header) {
		rawJSON, local = h.OAuthConnectors.PrepareLocal(c.Request.Context(), c.GetString("userApiKey"), rawJSON)
		if ctxErr := c.Request.Context().Err(); ctxErr != nil {
			if !c.Writer.Written() {
				c.Status(clienterror.HTTPStatusFromErrorOr(ctxErr, clienterror.StatusClientClosedRequest))
			}
			return
		}
		if local != nil {
			local.SetCaller(claudeconnectors.Caller{
				Session: helps.ExtractClaudeCodeSessionID(c.Request.Context(), rawJSON, c.Request.Header),
				Agent:   helps.ExtractClaudeCodeAgentID(c.Request.Context(), c.Request.Header),
			})
			rawJSON = local.ResumeUndelivered(rawJSON)
		}
	}

	rawJSON = claudeconnectors.RepairServerBlocks(claudeconnectors.ExpandCallRecords(rawJSON))

	// Check if the client requested a streaming response.
	streamResult := ojson.GetBytesNoCopy(rawJSON, "stream")
	if !streamResult.Exists() || streamResult.Type == ojson.False {
		h.handleNonStreamingResponse(c, rawJSON, local)
	} else if local != nil {
		h.handleConnectorStream(c, rawJSON, local)
	} else {
		h.handleStreamingResponse(c, rawJSON)
	}
}

// ClaudeOAuthConnectorMCP exposes the same catalog to authenticated MCP clients.
func (h *ClaudeCodeAPIHandler) ClaudeOAuthConnectorMCP(c *gin.Context) {
	if h.OAuthConnectors == nil || !coreusage.IsNativeAccessProvider(c.GetString("accessProvider")) {
		c.Status(http.StatusForbidden)
		return
	}
	h.OAuthConnectors.ServeClient(c.Writer, c.Request, c.GetString("userApiKey"))
}

// ClaudeMessages handles Claude-compatible streaming chat completions.
// This function implements a sophisticated client rotation and quota management system
// to ensure high availability and optimal resource utilization across multiple backend clients.
//
// Parameters:
//   - c: The Gin context for the request.
func (h *ClaudeCodeAPIHandler) ClaudeCountTokens(c *gin.Context) {
	// Extract raw JSON data from the incoming request, decoding any supported Content-Encoding.
	rawJSON, err := handlers.ReadRequestBody(c)
	// If data retrieval fails, return a 400 Bad Request error.
	if err != nil {
		c.JSON(clienterror.HTTPStatusFromErrorOr(err, http.StatusBadRequest), handlers.ErrorResponse{
			Error: handlers.ErrorDetail{
				Message: fmt.Sprintf("Invalid request: %v", err),
				Type:    "invalid_request_error",
			},
		})
		return
	}

	// Decode claude-fable-5-dd-<reversed> model IDs back to the real model name for routing.
	rawJSON = rewriteClaudeDDModelInBody(rawJSON)
	rawJSON = claudeconnectors.RepairServerBlocks(claudeconnectors.ExpandCallRecords(rawJSON))
	rawJSON = routeSessionModel(h.AuthManager.SessionRouter(), c.Request.Header, rawJSON)

	c.Header("Content-Type", "application/json")

	alt := h.GetAlt(c)
	cliCtx, cliCancel := h.GetContextWithCancel(h, c, context.Background())

	modelName := strings.Clone(ojson.GetBytesNoCopy(rawJSON, "model").String())

	resp, upstreamHeaders, errMsg := h.ExecuteCountWithAuthManager(cliCtx, h.HandlerType(), modelName, rawJSON, alt)
	if errMsg != nil {
		h.WriteErrorResponse(c, errMsg)
		cliCancel(errMsg.Error)
		return
	}
	handlers.WriteUpstreamHeaders(c.Writer.Header(), upstreamHeaders)
	_, _ = c.Writer.Write(resp)
	cliCancel()
}

// rewriteClaudeDDModelInBody decodes model IDs of the form claude-fable-5-dd-<reversed>
// back into the original model name used for routing and upstream requests.
func rewriteClaudeDDModelInBody(rawJSON []byte) []byte {
	modelName := ojson.GetBytesNoCopy(rawJSON, "model").String()
	resolved := claudemodels.ResolveClaudeModelIDPrefix(modelName)
	if resolved == modelName {
		return rawJSON
	}
	updated, errSet := ojson.SetBytes(rawJSON, "model", resolved)
	if errSet != nil {
		return rawJSON
	}
	return updated
}

// ClaudeModels handles the Claude models listing endpoint.
// It returns a JSON response containing available Claude models and their specifications.
//
// Parameters:
//   - c: The Gin context for the request.
func (h *ClaudeCodeAPIHandler) ClaudeModels(c *gin.Context) {
	cfg := h.CurrentConfig()
	disableCloaking := cfg != nil && cfg.ClaudeCode.DisableCloakingModelList
	h.WriteModelListResponse(c, h.HandlerType(), claudemodels.BuildResponse(h.Models(), disableCloaking))
}

// ClaudeBootstrap serves GET /api/claude_cli/bootstrap for Claude Code clients.
// When entrypoint=cli and program_badges=1, it returns program_badge_models with a CVP badge
// only on routes where every active serving credential covers the base model under CVP.
func (h *ClaudeCodeAPIHandler) ClaudeBootstrap(c *gin.Context) {
	if c.Query("entrypoint") != "cli" || c.Query("program_badges") != "1" {
		c.JSON(http.StatusOK, gin.H{})
		return
	}
	cfg := h.CurrentConfig()
	disableCloaking := cfg != nil && cfg.ClaudeCode.DisableCloakingModelList
	now := time.Now()
	available := h.Models()
	items := make([]map[string]any, 0, len(available))
	for _, model := range available {
		rawID, _ := model["id"].(string)
		rawID = strings.TrimSpace(rawID)
		if rawID == "" {
			continue
		}
		displayID := rawID
		if !disableCloaking {
			displayID = claudemodels.EnsureClaudeModelIDPrefix(rawID)
		}
		entry := map[string]any{
			"id":      displayID,
			"section": "main",
		}
		if h.AuthManager != nil {
			if badge, ok := h.AuthManager.ClaudeProgramBadgeForRoute(c.Request.Context(), rawID, now); ok {
				entry["program_badge"] = map[string]any{
					"message": badge.Message,
					"variant": badge.Variant,
				}
			}
		}
		items = append(items, entry)
	}
	c.JSON(http.StatusOK, gin.H{
		"program_badge_models": items,
	})
}

// handleNonStreamingResponse handles non-streaming content generation requests for Claude models.
// This function processes the request synchronously and returns the complete generated
// response in a single API call. It supports various generation parameters and
// response formats.
//
// Parameters:
//   - c: The Gin context for the request
//   - modelName: The name of the Gemini model to use for content generation
//   - rawJSON: The raw JSON request body containing generation parameters and content
func (h *ClaudeCodeAPIHandler) handleNonStreamingResponse(c *gin.Context, rawJSON []byte, local *claudeconnectors.LocalTools) {
	c.Header("Content-Type", "application/json")
	alt := h.GetAlt(c)
	cliCtx, cliCancel := h.GetContextWithCancel(h, c, context.Background())
	stopKeepAlive := h.StartNonStreamingKeepAlive(c, cliCtx)

	modelName := strings.Clone(ojson.GetBytesNoCopy(rawJSON, "model").String())

	resp, upstreamHeaders, errMsg := h.executeConnectorMessages(cliCtx, modelName, rawJSON, alt, local)
	stopKeepAlive()
	if errMsg != nil {
		local.KeepUndelivered()
		h.WriteErrorResponse(c, errMsg)
		cliCancel(errMsg.Error)
		return
	}
	handlers.WriteUpstreamHeaders(c.Writer.Header(), upstreamHeaders)
	if _, errWrite := c.Writer.Write(resp); errWrite != nil || c.Request.Context().Err() != nil {
		local.KeepUndelivered()
	}
	cliCancel()
}

// handleStreamingResponse streams Claude-compatible responses backed by Gemini.
// It sets up SSE, selects a backend client with rotation/quota logic,
// forwards chunks, and translates them to Claude CLI format.
//
// Parameters:
//   - c: The Gin context for the request.
//   - rawJSON: The raw JSON request body.
func (h *ClaudeCodeAPIHandler) handleStreamingResponse(c *gin.Context, rawJSON []byte) {
	// Get the http.Flusher interface to manually flush the response.
	// This is crucial for streaming as it allows immediate sending of data chunks
	flusher, ok := c.Writer.(http.Flusher)
	if !ok {
		c.JSON(http.StatusInternalServerError, handlers.ErrorResponse{
			Error: handlers.ErrorDetail{
				Message: "Streaming not supported",
				Type:    "server_error",
			},
		})
		return
	}

	modelName := strings.Clone(ojson.GetBytesNoCopy(rawJSON, "model").String())

	// Create a cancellable context for the backend client request
	// This allows proper cleanup and cancellation of ongoing requests
	cliCtx, cliCancel := h.GetContextWithCancel(h, c, context.Background())

	setSSEHeaders := func() {
		c.Header("Content-Type", "text/event-stream")
		c.Header("Cache-Control", "no-cache")
		c.Header("Connection", "keep-alive")
		c.Header("Access-Control-Allow-Origin", "*")
	}
	var upstreamHeaders http.Header
	committed := false
	commitSSE := func() {
		if committed {
			return
		}
		setSSEHeaders()
		handlers.WriteUpstreamHeaders(c.Writer.Header(), upstreamHeaders)
		committed = true
	}
	writeKeepAlive := func() bool {
		commitSSE()
		_, _ = c.Writer.Write([]byte(": keep-alive\n\n"))
		flusher.Flush()
		return true
	}
	keepAliveC, stopKeepAlive := handlers.NewPreFirstTokenKeepAliveTicker(h.CurrentConfig())
	defer stopKeepAlive()

	dataChan, resolvedHeaders, errChan, okBootstrap := h.ExecuteStreamWithPreFTKeepAlive(
		c, cliCtx, func(err error) { cliCancel(err) }, h.HandlerType(), modelName, rawJSON, "", keepAliveC, writeKeepAlive,
	)
	if !okBootstrap {
		return
	}
	upstreamHeaders = resolvedHeaders
	waitKeepAliveC, canWriteWaitKeepAlive, stopWaitKeepAlive := h.StartContinuityWaitKeepAliveForPeek(c, keepAliveC)
	defer stopWaitKeepAlive()

	// Peek at the first chunk to determine success or failure before setting headers
	for {
		select {
		case <-c.Request.Context().Done():
			if !c.Writer.Written() {
				c.Status(clienterror.HTTPStatusFromErrorOr(c.Request.Context().Err(), clienterror.StatusClientClosedRequest))
			}
			cliCancel(c.Request.Context().Err())
			return
		case errMsg, ok := <-errChan:
			if !ok {
				// Err channel closed cleanly; wait for data channel.
				errChan = nil
				continue
			}
			if committed {
				stopKeepAlive()
				stopWaitKeepAlive()
				pendingErrors := make(chan *interfaces.ErrorMessage, 1)
				pendingErrors <- errMsg
				close(pendingErrors)
				h.forwardClaudeStream(c, flusher, func(err error) { cliCancel(err) }, make(chan []byte), pendingErrors)
				return
			}
			// Upstream failed immediately. Return proper error status and JSON.
			h.WriteErrorResponse(c, errMsg)
			if errMsg != nil {
				cliCancel(errMsg.Error)
			} else {
				cliCancel(nil)
			}
			return
		case chunk, ok := <-dataChan:
			if !ok {
				stopKeepAlive()
				stopWaitKeepAlive()
				if errMsg, hasPendingError := handlers.PendingStreamError(errChan); hasPendingError {
					if committed {
						pendingErrors := make(chan *interfaces.ErrorMessage, 1)
						pendingErrors <- errMsg
						close(pendingErrors)
						h.forwardClaudeStream(c, flusher, func(err error) { cliCancel(err) }, make(chan []byte), pendingErrors)
						return
					}
					h.WriteErrorResponse(c, errMsg)
					if errMsg != nil {
						cliCancel(errMsg.Error)
					} else {
						cliCancel(nil)
					}
					return
				}
				// Stream closed without data: delegate to forwardClaudeStream with the closed dataChan to surface missing message_stop.
				commitSSE()
				h.forwardClaudeStream(c, flusher, func(err error) { cliCancel(err) }, dataChan, errChan)
				return
			}

			// Success! Set headers now.
			stopKeepAlive()
			stopWaitKeepAlive()
			commitSSE()

			// Write the first chunk
			var streamState claudeSSEStreamState
			streamState.trailingNewlines = 2
			streamState.ObserveChunk(chunk)
			if streamState.policyRefusalErr != nil && !streamState.loggedTerminalError {
				h.LoggingAPIResponseError(c, streamState.policyRefusalErr)
				streamState.loggedTerminalError = true
			}
			if len(chunk) > 0 {
				_, _ = c.Writer.Write(chunk)
				flusher.Flush()
			}

			// Continue streaming the rest
			h.forwardClaudeStreamWithState(c, flusher, func(err error) { cliCancel(err) }, dataChan, errChan, &streamState)
			return
		case <-waitKeepAliveC:
			if canWriteWaitKeepAlive() && !writeKeepAlive() {
				return
			}
		case <-keepAliveC:
			if !writeKeepAlive() {
				return
			}
		}
	}
}

type claudeSSEStreamState struct {
	sawErrorEvent       bool
	sawMessageStop      bool
	sawBareMessageJSON  bool
	loggedTerminalError bool
	policyRefusalErr    *interfaces.ErrorMessage
	trailingNewlines    int
	currentEvent        string
	eventData           [][]byte
	lineBuf             bytes.Buffer
}

func (s *claudeSSEStreamState) ObserveChunk(chunk []byte) {
	if len(chunk) == 0 {
		return
	}
	s.trailingNewlines = advanceClaudeSSENewlineCount(s.trailingNewlines, chunk)
	for _, b := range chunk {
		if b == '\n' {
			s.observeLine(s.lineBuf.Bytes())
			s.lineBuf.Reset()
			continue
		}
		s.lineBuf.WriteByte(b)
	}
}

func (s *claudeSSEStreamState) FlushPendingLine() {
	if s.lineBuf.Len() > 0 {
		s.observeLine(s.lineBuf.Bytes())
		s.lineBuf.Reset()
	}
	s.flushEventData()
}

func (s *claudeSSEStreamState) flushEventData() {
	if len(s.eventData) > 0 {
		joined := bytes.TrimSpace(bytes.Join(s.eventData, []byte("\n")))
		s.eventData = s.eventData[:0]
		if len(joined) > 0 && ojson.ValidBytes(joined) {
			s.observeJSONPayload(joined, true)
		}
	}
}

func (s *claudeSSEStreamState) ensureSSEEventBoundary(w io.Writer) {
	if s.sawBareMessageJSON {
		return
	}
	switch s.trailingNewlines {
	case 0:
		_, _ = w.Write([]byte("\n\n"))
	case 1:
		_, _ = w.Write([]byte("\n"))
	}
	s.trailingNewlines = 2
}

func (s *claudeSSEStreamState) observeLine(line []byte) {
	trimmed := bytes.TrimSpace(line)
	if len(trimmed) == 0 {
		s.flushEventData()
		s.currentEvent = ""
		return
	}
	if bytes.HasPrefix(trimmed, []byte("event:")) {
		s.currentEvent = strings.TrimSpace(string(trimmed[len("event:"):]))
		return
	}
	if bytes.HasPrefix(trimmed, []byte("data:")) {
		payload := bytes.TrimSpace(trimmed[len("data:"):])
		if len(payload) > 0 {
			s.eventData = append(s.eventData, append([]byte(nil), payload...))
		}
		return
	}
	if !bytes.HasPrefix(trimmed, []byte("{")) || !ojson.ValidBytes(trimmed) {
		return
	}
	s.observeJSONPayload(trimmed, false)
}

func (s *claudeSSEStreamState) observeJSONPayload(payload []byte, hasDataPrefix bool) {
	if s.policyRefusalErr == nil {
		if refusalMsg, blocked := clienterror.ClaudePolicyRefusalMessage(payload); blocked {
			s.policyRefusalErr = &interfaces.ErrorMessage{
				StatusCode: http.StatusBadRequest,
				Error:      errors.New(refusalMsg),
			}
		}
	}
	root := util.ParseGJSONBytesNoCopy(payload)
	switch root.Get("type").String() {
	case "message_stop":
		s.sawMessageStop = true
	case "error":
		s.sawErrorEvent = true
	case "message":
		if !hasDataPrefix && strings.TrimSpace(root.Get("stop_reason").String()) != "" {
			s.sawMessageStop = true
			s.sawBareMessageJSON = true
		}
	default:
		if hasDataPrefix && s.currentEvent == "error" && root.Get("error").Exists() {
			s.sawErrorEvent = true
		}
	}
}

func advanceClaudeSSENewlineCount(prev int, chunk []byte) int {
	count := prev
	for _, b := range chunk {
		switch b {
		case '\r':
			continue
		case '\n':
			if count < 2 {
				count++
			}
		default:
			count = 0
		}
	}
	return count
}

func (h *ClaudeCodeAPIHandler) forwardClaudeStream(c *gin.Context, flusher http.Flusher, cancel func(error), data <-chan []byte, errs <-chan *interfaces.ErrorMessage, initialErrorWritten ...bool) {
	state := &claudeSSEStreamState{
		sawErrorEvent:    len(initialErrorWritten) > 0 && initialErrorWritten[0],
		trailingNewlines: 2,
	}
	h.forwardClaudeStreamWithState(c, flusher, cancel, data, errs, state)
}

func (h *ClaudeCodeAPIHandler) forwardClaudeStreamWithState(c *gin.Context, flusher http.Flusher, cancel func(error), data <-chan []byte, errs <-chan *interfaces.ErrorMessage, state *claudeSSEStreamState) {
	if state == nil {
		state = &claudeSSEStreamState{trailingNewlines: 2}
	}
	h.ForwardStream(c, flusher, cancel, data, errs, handlers.StreamForwardOptions{
		WriteChunk: func(chunk []byte) {
			if len(chunk) == 0 {
				return
			}
			state.ObserveChunk(chunk)
			if state.policyRefusalErr != nil && !state.loggedTerminalError {
				h.LoggingAPIResponseError(c, state.policyRefusalErr)
				state.loggedTerminalError = true
			}
			_, _ = c.Writer.Write(chunk)
		},
		WriteTerminalError: func(errMsg *interfaces.ErrorMessage) {
			state.FlushPendingLine()
			if errMsg == nil {
				return
			}
			if !state.loggedTerminalError {
				h.LoggingAPIResponseError(c, errMsg)
				state.loggedTerminalError = true
			}
			if state.sawErrorEvent || (state.sawMessageStop && clienterror.IsClaudePolicyRefusalError(errMsg.Error)) {
				state.ensureSSEEventBoundary(c.Writer)
				return
			}
			state.ensureSSEEventBoundary(c.Writer)

			errorBytes, _ := json.Marshal(h.toClaudeError(errMsg))
			_, _ = fmt.Fprintf(c.Writer, "event: error\ndata: %s\n\n", errorBytes)
		},
		CloseError: func() *interfaces.ErrorMessage {
			state.FlushPendingLine()
			if state.sawMessageStop || state.sawErrorEvent {
				return nil
			}
			return &interfaces.ErrorMessage{
				StatusCode: http.StatusBadGateway,
				Error:      fmt.Errorf("upstream stream closed before message_stop"),
			}
		},
		WriteDone: func() {
			state.FlushPendingLine()
			if state.sawMessageStop || state.sawErrorEvent {
				state.ensureSSEEventBoundary(c.Writer)
			}
		},
	})
}

type claudeErrorDetail struct {
	Type    string              `json:"type"`
	Message string              `json:"message"`
	Details *claudeErrorDetails `json:"details,omitempty"`
}

type claudeErrorDetails struct {
	ErrorCode string `json:"error_code"`
}

type claudeErrorResponse struct {
	Type  string            `json:"type"`
	Error claudeErrorDetail `json:"error"`
}

func (h *ClaudeCodeAPIHandler) toClaudeError(msg *interfaces.ErrorMessage) claudeErrorResponse {
	var retryAfter string
	if msg != nil && msg.Error != nil {
		retryAfter = coreauth.SafeResponseHeaders(msg.Error).Get("Retry-After")
	}
	return h.toClaudeErrorWithRetryAfter(msg, retryAfter)
}

func (h *ClaudeCodeAPIHandler) toClaudeErrorWithRetryAfter(msg *interfaces.ErrorMessage, retryAfter string) claudeErrorResponse {
	rawStatus := http.StatusInternalServerError
	var errCause error
	if msg != nil {
		if msg.StatusCode > 0 {
			rawStatus = msg.StatusCode
		}
		errCause = msg.Error
	}
	status, statusOverridden := h.ResolveCooldownStatusCode(rawStatus, errCause)
	return h.toClaudeErrorWithResolvedStatus(msg, rawStatus, status, statusOverridden, retryAfter)
}

func (h *ClaudeCodeAPIHandler) toClaudeErrorWithResolvedStatus(msg *interfaces.ErrorMessage, rawStatus, status int, statusOverridden bool, retryAfter string) claudeErrorResponse {
	errText := http.StatusText(rawStatus)
	var errCause error
	if msg != nil {
		errCause = msg.Error
		if msg.Error != nil {
			if v := strings.TrimSpace(claudeErrorText(msg.Error)); v != "" {
				errText = v
			}
		}
		if msg.DirectResponse && len(bytes.TrimSpace(msg.Body)) > 0 {
			if errCause == nil || !hasResponseBody(errCause) {
				errText = strings.TrimSpace(string(msg.Body))
			}
		}
	}
	errType, message := claudeErrorDetailFromText(status, errText)
	if statusOverridden {
		errType = claudeErrorTypeFromStatus(status)
	}
	if rawStatus == http.StatusTooManyRequests && errCause != nil {
		var cooldown interface{ IsModelCooldown() bool }
		if errors.As(errCause, &cooldown) && cooldown != nil && cooldown.IsModelCooldown() {
			if seconds, errParse := strconv.ParseInt(retryAfter, 10, 64); errParse == nil && seconds > 0 {
				delay := retryAfter + "s"
				if seconds <= (1<<63-1)/int64(time.Second) {
					delay = (time.Duration(seconds) * time.Second).String()
				}
				message += " (retry after " + delay + ")"
			}
		}
	}
	response := claudeErrorResponse{
		Type: "error",
		Error: claudeErrorDetail{
			Type:    errType,
			Message: message,
		},
	}
	if clienterror.IsClaudeThreadNotFound(status, errors.New(errText)) {
		response.Error.Details = &claudeErrorDetails{ErrorCode: "thread_not_found"}
	}
	return response
}

func hasResponseBody(err error) bool {
	if err == nil {
		return false
	}
	type responseBodyProvider interface {
		ResponseBody() []byte
	}
	var responseBody responseBodyProvider
	return errors.As(err, &responseBody) && responseBody != nil && len(responseBody.ResponseBody()) > 0
}

func (h *ClaudeCodeAPIHandler) WriteErrorResponse(c *gin.Context, msg *interfaces.ErrorMessage) {
	rawStatus := http.StatusInternalServerError
	var errCause error
	if msg != nil {
		if msg.StatusCode > 0 {
			rawStatus = msg.StatusCode
		}
		errCause = msg.Error
	}
	status, statusOverridden := h.ResolveCooldownStatusCode(rawStatus, errCause)
	if msg != nil && msg.DirectResponse && !statusOverridden {
		for key, values := range handlers.FilterUpstreamHeaders(msg.Headers) {
			if len(values) == 0 || handlers.IsCPAReservedResponseHeader(key) {
				continue
			}
			c.Writer.Header().Del(key)
			for _, value := range values {
				c.Writer.Header().Add(key, value)
			}
		}
		body := bytes.Clone(msg.Body)
		if clienterror.IsClaudeThreadNotFound(status, errors.New(string(body))) {
			if markedBody, errMarshal := json.Marshal(h.toClaudeError(&interfaces.ErrorMessage{
				StatusCode: status,
				Error:      errors.New(string(body)),
			})); errMarshal == nil {
				body = markedBody
			}
		}
		appendClaudeAPIResponse(c, body)
		if !c.Writer.Written() && c.Writer.Header().Get("Content-Type") == "" {
			c.Writer.Header().Set("Content-Type", "application/json")
		}
		c.Status(status)
		_, _ = c.Writer.Write(body)
		return
	}
	var retryAfter string
	if msg != nil && msg.Error != nil {
		safeHeaders := coreauth.SafeResponseHeaders(msg.Error)
		retryAfter = safeHeaders.Get("Retry-After")
		for _, value := range safeHeaders.Values("Retry-After") {
			c.Writer.Header().Add("Retry-After", value)
		}
	}
	if msg != nil && handlers.PassthroughHeadersEnabled(h.CurrentConfig()) {
		writeHeaders := func(headers http.Header, skipContentType bool) {
			for key, values := range headers {
				if len(values) == 0 || handlers.IsCPAReservedResponseHeader(key) {
					continue
				}
				canonicalKey := http.CanonicalHeaderKey(key)
				if skipContentType && canonicalKey == "Content-Type" {
					continue
				}
				// A locally trusted cooldown deadline outranks the raw upstream
				// Retry-After; keep the value written above.
				if coreauth.HasTrustedRetryDeadline(msg.Error) && canonicalKey == "Retry-After" {
					continue
				}
				c.Writer.Header().Del(key)
				for _, value := range values {
					c.Writer.Header().Add(key, value)
				}
			}
		}
		if msg.Addon != nil {
			writeHeaders(msg.Addon, false)
		}
		if msg.DirectResponse && len(msg.Headers) > 0 {
			writeHeaders(handlers.FilterUpstreamHeaders(msg.Headers), true)
		}
	}

	body, err := json.Marshal(h.toClaudeErrorWithResolvedStatus(msg, rawStatus, status, statusOverridden, retryAfter))
	if err != nil {
		body = []byte(`{"type":"error","error":{"type":"api_error","message":"Internal Server Error"}}`)
	}
	appendClaudeAPIResponse(c, body)
	if !c.Writer.Written() {
		c.Writer.Header().Set("Content-Type", "application/json")
	}
	c.Status(status)
	_, _ = c.Writer.Write(body)
}

func claudeErrorText(err error) string {
	if err == nil {
		return ""
	}
	type responseBodyProvider interface {
		ResponseBody() []byte
	}
	var responseBody responseBodyProvider
	if errors.As(err, &responseBody) && responseBody != nil && len(responseBody.ResponseBody()) > 0 {
		return string(responseBody.ResponseBody())
	}
	return err.Error()
}

func claudeErrorDetailFromText(status int, errText string) (string, string) {
	message := strings.TrimSpace(errText)
	if message == "" {
		message = http.StatusText(status)
	}
	errType := claudeErrorTypeFromStatus(status)

	var payload map[string]any
	if json.Valid([]byte(message)) {
		if err := json.Unmarshal([]byte(message), &payload); err == nil {
			if e, ok := payload["error"].(map[string]any); ok {
				if t, ok := e["type"].(string); ok && strings.TrimSpace(t) != "" {
					errType = strings.TrimSpace(t)
				}
				if m, ok := e["message"].(string); ok && strings.TrimSpace(m) != "" {
					message = strings.TrimSpace(m)
				} else if c, ok := e["code"].(string); ok && strings.TrimSpace(c) != "" {
					message = strings.TrimSpace(c)
				}
			} else {
				if t, ok := payload["type"].(string); ok && strings.TrimSpace(t) != "" && strings.TrimSpace(t) != "error" {
					errType = strings.TrimSpace(t)
				}
				if m, ok := payload["message"].(string); ok && strings.TrimSpace(m) != "" {
					message = strings.TrimSpace(m)
				}
			}
		}
	}

	message = normalizeClaudePromptTooLongMessage(errType, message)
	return errType, message
}

// normalizeClaudePromptTooLongMessage adds Anthropic's canonical "prompt is too long: "
// prefix to Google/Gemini invalid_request_error token-limit messages so Claude clients
// can recognize context overflow and trigger automatic compaction.
func normalizeClaudePromptTooLongMessage(errType, message string) string {
	if errType != "invalid_request_error" {
		return message
	}
	lower := strings.ToLower(message)
	if strings.HasPrefix(lower, "prompt is too long") {
		return message
	}
	if isGoogleInputTokenExceededMessage(lower) {
		return "prompt is too long: " + message
	}
	return message
}

func isGoogleInputTokenExceededMessage(lower string) bool {
	const tokenPhrase = "input token count"
	for remaining := lower; ; {
		idx := strings.Index(remaining, tokenPhrase)
		if idx < 0 {
			return false
		}
		rest := strings.TrimSpace(remaining[idx+len(tokenPhrase):])
		if strings.HasPrefix(rest, "(") {
			if end := strings.Index(rest, ")"); end >= 0 {
				rest = strings.TrimSpace(rest[end+1:])
			}
		}
		if strings.HasPrefix(rest, "exceeds the maximum") {
			return true
		}
		remaining = remaining[idx+len(tokenPhrase):]
	}
}

func claudeErrorTypeFromStatus(status int) string {
	switch status {
	case http.StatusUnauthorized:
		return "authentication_error"
	case http.StatusPaymentRequired:
		return "billing_error"
	case http.StatusForbidden:
		return "permission_error"
	case http.StatusNotFound:
		return "not_found_error"
	case http.StatusConflict:
		return "conflict_error"
	case http.StatusRequestEntityTooLarge:
		return "request_too_large"
	case http.StatusTooManyRequests:
		return "rate_limit_error"
	case http.StatusRequestTimeout, http.StatusGatewayTimeout:
		return "timeout_error"
	case 529:
		return "overloaded_error"
	default:
		if status >= http.StatusInternalServerError {
			return "api_error"
		}
		return "invalid_request_error"
	}
}

func appendClaudeAPIResponse(c *gin.Context, data []byte) {
	if c == nil || len(data) == 0 {
		return
	}
	// Handler payloads are translated or synthesized; never append them to executor capture.
	if captured, _ := c.Get(logging.APIResponseCapturedContextKey); captured == true {
		return
	}
	if _, exists := c.Get("API_RESPONSE_TIMESTAMP"); !exists {
		c.Set("API_RESPONSE_TIMESTAMP", time.Now())
	}
	if existing, exists := c.Get("API_RESPONSE"); exists {
		if existingBytes, ok := existing.([]byte); ok && len(existingBytes) > 0 {
			combined := make([]byte, 0, len(existingBytes)+len(data)+1)
			combined = append(combined, existingBytes...)
			if existingBytes[len(existingBytes)-1] != '\n' {
				combined = append(combined, '\n')
			}
			combined = append(combined, data...)
			c.Set("API_RESPONSE", combined)
			return
		}
	}
	c.Set("API_RESPONSE", bytes.Clone(data))
}

// routeSessionModel replaces the request's model with the one the session router chooses for this Claude Code session, before the request is routed, so the login, the translation and the upstream body all see the routed model. The body is returned unchanged when there is no router, no session header, no route or no model in the route.
func routeSessionModel(router *coreauth.SessionRouter, headers http.Header, rawJSON []byte) []byte {
	route, ok := router.Route(coreauth.ClaudeCodeSessionID(headers), rawJSON)
	if !ok || route.Target.Model == "" || ojson.GetBytesNoCopy(rawJSON, "model").String() == route.Target.Model {
		return rawJSON
	}
	doc := ojson.NewDoc(rawJSON)
	if errSet := doc.Set("model", route.Target.Model); errSet != nil {
		log.Errorf("session-routing: set routed model %q: %v", route.Target.Model, errSet)
		return rawJSON
	}
	log.Debugf("session-routing: model %s routed by %s", route.Target.Model, route.Source)
	return doc.Bytes()
}
