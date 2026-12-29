package claude

import (
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/claudeconnectors"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/clienterror"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/interfaces"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/runtime/executor/helps"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/translator/common"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/api/handlers"
	log "github.com/sirupsen/logrus"
)

const (
	maxConnectorRounds      = 8
	maxConnectorStreamBytes = 16 << 20
)

func connectorError(err error) *interfaces.ErrorMessage {
	return &interfaces.ErrorMessage{StatusCode: http.StatusBadGateway, Error: err}
}

func observeConnectorInference(ctx context.Context) (context.Context, *atomic.Value) {
	selected := &atomic.Value{}
	return handlers.WithSelectedAuthIDCallback(ctx, func(id string) { selected.Store(id) }), selected
}

func pinConnectorInference(ctx context.Context, selected *atomic.Value) context.Context {
	id, _ := selected.Load().(string)
	return handlers.WithPinnedAuthID(ctx, id)
}

func (h *ClaudeCodeAPIHandler) executeConnectorMessages(ctx context.Context, model string, payload []byte, alt string, local *claudeconnectors.LocalTools) ([]byte, http.Header, *interfaces.ErrorMessage) {
	if local == nil {
		raw, headers, failure := h.ExecuteWithAuthManager(ctx, h.HandlerType(), model, payload, alt)
		return decompressClaudeResponse(raw), headers, failure
	}
	ctx, selected := observeConnectorInference(ctx)
	for round := range maxConnectorRounds {
		roundCtx := claudeconnectors.TrackWireTools(ctx)
		raw, headers, failure := h.ExecuteWithAuthManager(roundCtx, h.HandlerType(), model, payload, alt)
		if failure != nil {
			return nil, nil, failure
		}
		turn, err := local.Resolve(roundCtx, payload, decompressClaudeResponse(raw), round+1 < maxConnectorRounds)
		if err != nil {
			return nil, nil, connectorError(err)
		}
		if turn.Continue == nil {
			response, errCarry := withCarriedContent(turn.Response, local.Carried())
			if errCarry != nil {
				return nil, nil, connectorError(errCarry)
			}
			return response, headers, nil
		}
		payload = turn.Continue
		ctx = pinConnectorInference(ctx, selected)
	}
	return nil, nil, connectorError(fmt.Errorf("Claude connector tool round limit exceeded"))
}

func decompressClaudeResponse(raw []byte) []byte {
	if len(raw) < 2 || raw[0] != 0x1f || raw[1] != 0x8b {
		return raw
	}
	reader, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		log.Warnf("failed to decompress gzipped Claude response: %v", err)
		return raw
	}
	defer func() {
		if errClose := reader.Close(); errClose != nil {
			log.Warnf("failed to close Claude gzip reader: %v", errClose)
		}
	}()
	decoded, err := io.ReadAll(reader)
	if err != nil {
		log.Warnf("failed to read decompressed Claude response: %v", err)
		return raw
	}
	return decoded
}

func (h *ClaudeCodeAPIHandler) handleConnectorStream(c *gin.Context, payload []byte, local *claudeconnectors.LocalTools) {
	flusher, ok := c.Writer.(http.Flusher)
	if !ok {
		h.WriteErrorResponse(c, connectorError(fmt.Errorf("streaming not supported")))
		return
	}
	ctx, cancel := h.GetContextWithCancel(h, c, context.Background())
	defer cancel()
	ctx, selected := observeConnectorInference(ctx)
	delivered := false
	defer func() {
		if !delivered {
			local.KeepUndelivered()
		}
	}()
	keepAlive, stopKeepAlive := handlers.NewPreFirstTokenKeepAliveTicker(h.CurrentConfig())
	defer stopKeepAlive()
	setHeaders := func() {
		c.Header("Content-Type", "text/event-stream")
		c.Header("Cache-Control", "no-cache")
		c.Header("Connection", "keep-alive")
		c.Header("Access-Control-Allow-Origin", "*")
	}
	ping := func() bool {
		setHeaders()
		_, err := c.Writer.Write([]byte(": keep-alive\n\n"))
		flusher.Flush()
		return err == nil
	}
	fail := func(failure *interfaces.ErrorMessage) {
		if c.Writer.Written() {
			errs := make(chan *interfaces.ErrorMessage, 1)
			errs <- failure
			close(errs)
			data := make(chan []byte)
			close(data)
			h.forwardClaudeStream(c, flusher, func(err error) { cancel(err) }, data, errs)
		} else {
			h.WriteErrorResponse(c, failure)
			cancel(failure.Error)
		}
	}
	markClientCanceled := func() {
		if !c.Writer.Written() {
			if ctxErr := c.Request.Context().Err(); ctxErr != nil {
				c.Status(clienterror.HTTPStatusFromErrorOr(ctxErr, clienterror.StatusClientClosedRequest))
			}
		}
	}
	model := ojson.GetBytes(payload, "model").String()
	for round := range maxConnectorRounds {
		roundCtx := claudeconnectors.TrackWireTools(ctx)
		data, headers, errs, started := h.ExecuteStreamWithPreFTKeepAlive(c, roundCtx, func(err error) { cancel(err) }, h.HandlerType(), model, payload, "", keepAlive, ping)
		if !started {
			markClientCanceled()
			return
		}
		raw, failure := collectConnectorStream(ctx, data, errs, keepAlive, ping)
		if failure != nil {
			if ctx.Err() == nil {
				fail(failure)
			} else {
				markClientCanceled()
			}
			return
		}
		frames, reply, err := parseConnectorStream(raw, local.Owns, local.HasHiddenRounds())
		if err != nil {
			fail(connectorError(err))
			return
		}
		if reply != nil {
			turn, errResolve := resolveStreamConnectors(roundCtx, local, payload, reply, round+1 < maxConnectorRounds, keepAlive, ping)
			if errResolve != nil {
				if ctx.Err() == nil {
					fail(connectorError(errResolve))
				} else {
					markClientCanceled()
				}
				return
			}
			if turn.Continue != nil {
				payload = turn.Continue
				ctx = pinConnectorInference(ctx, selected)
				continue
			}
			if len(turn.Hidden) != 0 {
				raw = publicConnectorStream(frames, turn)
			}
		}
		if carried := local.Carried(); len(carried) != 0 {
			raw, err = withCarriedStream(raw, carried)
			if err != nil {
				fail(connectorError(err))
				return
			}
		}
		setHeaders()
		handlers.WriteUpstreamHeaders(c.Writer.Header(), headers)
		final := make(chan []byte, 1)
		final <- raw
		close(final)
		h.forwardClaudeStream(c, flusher, func(err error) { cancel(err) }, final, nil)
		delivered = c.Request.Context().Err() == nil
		return
	}
	fail(connectorError(fmt.Errorf("Claude connector tool round limit exceeded")))
}

func collectConnectorStream(ctx context.Context, data <-chan []byte, errs <-chan *interfaces.ErrorMessage, keepAlive <-chan time.Time, ping func() bool) ([]byte, *interfaces.ErrorMessage) {
	var wire bytes.Buffer
	for data != nil || errs != nil {
		select {
		case <-ctx.Done():
			return nil, connectorError(ctx.Err())
		case <-keepAlive:
			if !ping() {
				return nil, connectorError(context.Canceled)
			}
		case failure, ok := <-errs:
			if !ok {
				errs = nil
			} else if failure != nil {
				return nil, failure
			}
		case chunk, ok := <-data:
			if !ok {
				data = nil
				continue
			}
			if wire.Len()+len(chunk) > maxConnectorStreamBytes {
				return nil, connectorError(fmt.Errorf("Claude connector response exceeded the stream buffer"))
			}
			wire.Write(chunk)
		}
	}
	return wire.Bytes(), nil
}

func resolveStreamConnectors(ctx context.Context, local *claudeconnectors.LocalTools, payload, response []byte, allowContinuation bool, keepAlive <-chan time.Time, ping func() bool) (claudeconnectors.LocalTurn, error) {
	type result struct {
		turn claudeconnectors.LocalTurn
		err  error
	}
	done := make(chan result, 1)
	go func() {
		turn, err := local.Resolve(ctx, payload, response, allowContinuation)
		done <- result{turn, err}
	}()
	for {
		select {
		case <-ctx.Done():
			// The calls share this context, so they end now, and what they did still has to be recorded.
			<-done
			return claudeconnectors.LocalTurn{}, ctx.Err()
		case <-keepAlive:
			if !ping() {
				<-done
				return claudeconnectors.LocalTurn{}, context.Canceled
			}
		case resolved := <-done:
			return resolved.turn, resolved.err
		}
	}
}

// parseConnectorStream also returns the reassembled reply when keeping is set and the response asks the client to run a tool, so that the rounds hidden before it are kept.
func parseConnectorStream(wire []byte, owns func(string) bool, keeping bool) ([][]byte, []byte, error) {
	if ojson.ValidBytes(wire) {
		return nil, wire, nil
	}
	assembler := helps.NewSSEJSONAssembler(maxConnectorStreamBytes)
	var frames [][]byte
	for line := range bytes.SplitSeq(wire, []byte("\n")) {
		frames = append(frames, assembler.PushFrames(line)...)
	}
	if pending := assembler.Flush(); pending != nil {
		frames = append(frames, pending)
	}
	frames = append(frames, assembler.Drain()...)
	var blocks helps.ClaudeContentStream
	var hasConnector bool
	var reason string
	for _, frame := range frames {
		event := ojson.ParseBytes(frame)
		switch event.Get("type").String() {
		case "content_block_start":
			block := event.Get("content_block")
			hasConnector = hasConnector || (block.Get("type").String() == "tool_use" && owns(block.Get("name").String()))
		case "message_delta":
			if value := event.Get("delta.stop_reason").String(); value != "" {
				reason = value
			}
		}
		blocks.ObserveEvent(event)
	}
	if !hasConnector && (!keeping || reason != "tool_use") {
		return frames, nil, nil
	}
	content, complete := blocks.Content()
	if !complete || reason != "tool_use" {
		return nil, nil, fmt.Errorf("incomplete Claude connector tool turn")
	}
	doc := ojson.NewDocString(`{"type":"message","stop_reason":"tool_use"}`)
	if err := doc.SetRawBytes("content", content); err != nil {
		return nil, nil, err
	}
	return frames, doc.Bytes(), nil
}

func publicConnectorStream(frames [][]byte, turn claudeconnectors.LocalTurn) []byte {
	if len(frames) == 0 {
		wire, _ := common.ClaudeMessagesJSONToSSE(turn.Response)
		return wire
	}
	newIndexes := make(map[int64]int)
	var wire []byte
	for _, frame := range frames {
		event := ojson.ParseBytes(frame)
		typ := event.Get("type").String()
		index := event.Get("index").Int()
		switch typ {
		case "content_block_start":
			block := event.Get("content_block")
			if turn.Hidden[block.Get("id").String()] {
				continue
			}
			newIndexes[index] = len(newIndexes)
			fallthrough
		case "content_block_delta", "content_block_stop":
			replacement, ok := newIndexes[index]
			if !ok {
				continue
			}
			if int64(replacement) != index {
				doc := ojson.NewDoc(frame)
				_ = doc.Set("index", replacement)
				frame = doc.Bytes()
			}
		}
		wire = common.AppendSSEEventBytes(wire, typ, frame, 2)
	}
	return wire
}

// withCarriedContent puts the blocks of the hidden rounds at the start of a Messages response.
func withCarriedContent(response []byte, carried []json.RawMessage) ([]byte, error) {
	content := ojson.GetBytes(response, "content")
	if len(carried) == 0 || !content.IsArray() {
		return response, nil
	}
	for _, block := range content.Array() {
		carried = append(carried, json.RawMessage(block.Raw))
	}
	doc := ojson.NewDoc(response)
	if err := doc.Set("content", carried); err != nil {
		return nil, fmt.Errorf("carry Claude server tool blocks: %w", err)
	}
	return doc.Bytes(), nil
}

// withCarriedStream is withCarriedContent for an event stream: the carried blocks take the first indexes and every
// later block moves up.
func withCarriedStream(wire []byte, carried []json.RawMessage) ([]byte, error) {
	frames, _, err := parseConnectorStream(wire, func(string) bool { return false }, false)
	if err != nil {
		return nil, err
	}
	if len(frames) == 0 {
		return withCarriedContent(wire, carried)
	}
	var out []byte
	emit := func(value map[string]any) error {
		frame, err := json.Marshal(value)
		if err != nil {
			return fmt.Errorf("carry Claude server tool blocks: %w", err)
		}
		out = common.AppendSSEEventBytes(out, value["type"].(string), frame, 2)
		return nil
	}
	inserted := false
	for _, frame := range frames {
		event := ojson.ParseBytes(frame)
		typ := event.Get("type").String()
		if !inserted && (typ == "content_block_start" || typ == "message_delta") {
			inserted = true
			for index, raw := range carried {
				var block map[string]json.RawMessage
				if err := json.Unmarshal(raw, &block); err != nil {
					return nil, fmt.Errorf("carry Claude server tool blocks: %w", err)
				}
				// A client assembles a call's input from deltas, starting from an empty object. Claude Code takes deltas
				// for tool_use and server_tool_use only and fails the stream on any other, so a record is sent whole.
				input, hasInput := block["input"]
				hasInput = hasInput && string(block["type"]) != `"mcp_tool_use"`
				if hasInput {
					block["input"] = json.RawMessage(`{}`)
				}
				if err := emit(map[string]any{"type": "content_block_start", "index": index, "content_block": block}); err != nil {
					return nil, err
				}
				if hasInput {
					if err := emit(map[string]any{"type": "content_block_delta", "index": index, "delta": map[string]any{"type": "input_json_delta", "partial_json": string(input)}}); err != nil {
						return nil, err
					}
				}
				if err := emit(map[string]any{"type": "content_block_stop", "index": index}); err != nil {
					return nil, err
				}
			}
		}
		if event.Get("index").Exists() {
			doc := ojson.NewDoc(frame)
			if err := doc.Set("index", event.Get("index").Int()+int64(len(carried))); err != nil {
				return nil, fmt.Errorf("carry Claude server tool blocks: %w", err)
			}
			frame = doc.Bytes()
		}
		out = common.AppendSSEEventBytes(out, typ, frame, 2)
	}
	return out, nil
}
