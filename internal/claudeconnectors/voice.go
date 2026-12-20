package claudeconnectors

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"net/url"
	"runtime"
	"slices"
	"strings"

	"github.com/MoeForge/moego/json"
	"github.com/gorilla/websocket"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/oauthcapabilities"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/runtime/executor/helps"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/proxyutil"
)

const (
	VoicePath       = "/api/ws/speech_to_text/voice_stream"
	voiceCapability = "claude.voice.transcribe"
	voiceURL        = "wss://api.anthropic.com" + VoicePath
)

var voiceUpgrader websocket.Upgrader

// ServeVoice relays the Claude Code speech protocol using a granted Claude account.
func (g *Gateway) ServeVoice(w http.ResponseWriter, r *http.Request, principal string) {
	if !websocket.IsWebSocketUpgrade(r) {
		w.Header().Set("Upgrade", "websocket")
		http.Error(w, "WebSocket upgrade required", http.StatusUpgradeRequired)
		return
	}
	if r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
		http.Error(w, "Speech upgrade does not accept a request body", http.StatusBadRequest)
		return
	}
	query, ok := voiceQuery(r.URL.RawQuery)
	if !ok {
		http.Error(w, "Invalid Claude speech parameters", http.StatusBadRequest)
		return
	}
	keyterms := r.Header.Values("X-Config-Keyterms")
	if len(keyterms) > 1 || (len(keyterms) == 1 && !validVoiceKeyterms(keyterms[0])) {
		http.Error(w, "Invalid Claude speech recognition hints", http.StatusBadRequest)
		return
	}
	deny := func() {
		http.Error(w, "Claude speech account is unavailable or not granted", http.StatusForbidden)
	}
	if len(r.Header.Values("X-CLIProxy-Account")) > 1 || !voiceOriginAllowed(r) {
		deny()
		return
	}
	entry, ok := g.voiceTarget(principal, strings.TrimSpace(r.Header.Get("X-CLIProxy-Account")))
	if !ok {
		deny()
		return
	}
	auth, token := g.authorizedTarget(principal, entry)
	if token == "" {
		deny()
		return
	}
	ctx := r.Context()
	if _, err := verifySubscriptionProfile(ctx, g.clientFor(ctx, auth), auth, token); err != nil {
		deny()
		return
	}
	stillAuthorized := func() bool {
		_, current := g.authorizedTarget(principal, entry)
		return current == token
	}
	if !stillAuthorized() {
		deny()
		return
	}
	proxyURL := auth.ProxyURL
	if proxyURL == "" {
		if cfg := g.config(); cfg != nil {
			proxyURL = cfg.ProxyURL
		}
	}
	headers := http.Header{
		"Authorization":             {"Bearer " + token},
		"User-Agent":                {"claude-cli/" + helps.DefaultClaudeVersion(nil)},
		"X-App":                     {"cli"},
		"Anthropic-Client-Platform": {runtime.GOOS},
	}
	if len(keyterms) == 1 {
		headers.Set("X-Config-Keyterms", keyterms[0])
	}
	upstream, response, err := g.voiceDial(ctx, proxyURL, voiceURL+"?"+query, headers)
	if err != nil {
		status := http.StatusBadGateway
		if response != nil {
			if response.Body != nil {
				_ = response.Body.Close()
			}
			switch response.StatusCode {
			case http.StatusUnauthorized, http.StatusForbidden:
				status = http.StatusForbidden
			case http.StatusTooManyRequests:
				status = http.StatusTooManyRequests
			}
		}
		http.Error(w, "Claude speech stream unavailable", status)
		return
	}
	defer func() { _ = upstream.Close() }()
	if !stillAuthorized() {
		deny()
		return
	}
	downstream, err := voiceUpgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer func() { _ = downstream.Close() }()
	relayVoice(ctx, downstream, upstream, stillAuthorized)
}

func (g *Gateway) voiceTarget(principal, requested string) (target, bool) {
	policy := capabilityPolicy(g.config(), principal)
	if policy == nil || policy.legacy || g.manager == nil {
		return target{}, false
	}
	var chosen target
	for alias, capabilities := range policy.grants {
		if alias == "" || (requested != "" && alias != requested) ||
			!slices.Contains(capabilities, voiceCapability) {
			continue
		}
		account := policy.aliases[alias]
		auth, found := g.manager.GetByID(account.CredentialID)
		token := tokenOf(auth)
		if !found || token == "" || !oauthcapabilities.Matches(account, auth) {
			continue
		}
		if chosen.alias != "" {
			return target{}, false
		}
		chosen = target{
			authID:       auth.ID,
			epoch:        auth.RegistrationEpoch,
			alias:        alias,
			accountLogin: artifactIdentity(auth, token),
			accountTool:  accountTool{grant: voiceCapability},
		}
	}
	return chosen, chosen.alias != ""
}

func voiceOriginAllowed(r *http.Request) bool {
	origins := r.Header.Values("Origin")
	if len(origins) == 0 {
		return true
	}
	origin, err := url.Parse(origins[0])
	return len(origins) == 1 && err == nil && origin.User == nil &&
		(origin.Scheme == "http" || origin.Scheme == "https") && strings.EqualFold(origin.Host, r.Host)
}

func validVoiceKeyterms(keyterms string) bool {
	if len(keyterms) == 0 || len(keyterms) > 1024 {
		return false
	}
	for _, char := range keyterms {
		if char < ' ' || char > '~' {
			return false
		}
	}
	return true
}

func voiceQuery(raw string) (string, bool) {
	options, err := url.ParseQuery(raw)
	if err != nil {
		return "", false
	}
	values := url.Values{
		"encoding":                {"linear16"},
		"sample_rate":             {"16000"},
		"channels":                {"1"},
		"endpointing_ms":          {"300"},
		"utterance_end_ms":        {"1000"},
		"language":                {"en"},
		"use_conversation_engine": {"true"},
	}
	for key, option := range options {
		if len(option) != 1 {
			return "", false
		}
		switch key {
		case "language":
			language := option[0]
			if len(language) < 2 || len(language) > 35 ||
				strings.Trim(language, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-") != "" {
				return "", false
			}
			values.Set(key, language)
		case "forward_interims":
			if option[0] != "typed" {
				return "", false
			}
			values.Set(key, option[0])
		default:
			if !values.Has(key) || values.Get(key) != option[0] {
				return "", false
			}
		}
	}
	return values.Encode(), true
}

func dialClaudeVoice(ctx context.Context, proxyURL, endpoint string, headers http.Header) (*websocket.Conn, *http.Response, error) {
	dialer := *websocket.DefaultDialer
	if proxyURL != "" {
		selected, mode, err := proxyutil.BuildDialer(proxyURL)
		if err != nil {
			return nil, nil, err
		}
		if mode != proxyutil.ModeInherit {
			dialer.Proxy = nil
			if contextual, ok := selected.(interface {
				DialContext(context.Context, string, string) (net.Conn, error)
			}); ok {
				dialer.NetDialContext = contextual.DialContext
			} else {
				dialer.NetDial = selected.Dial
			}
		}
	}
	return dialer.DialContext(ctx, endpoint, headers)
}

func relayVoice(ctx context.Context, client, upstream *websocket.Conn, stillAuthorized func() bool) {
	client.SetReadLimit(256 << 10)
	upstream.SetReadLimit(1 << 20)
	closeBoth := func() {
		_ = client.Close()
		_ = upstream.Close()
	}
	stop := context.AfterFunc(ctx, closeBoth)
	defer stop()
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer closeBoth()
		for {
			kind, data, err := upstream.ReadMessage()
			if err != nil || !stillAuthorized() || client.WriteMessage(kind, data) != nil {
				return
			}
		}
	}()
	for {
		kind, data, err := client.ReadMessage()
		if err != nil || !stillAuthorized() {
			break
		}
		frame, ok := voiceFrame(kind, data)
		if !ok || upstream.WriteMessage(kind, frame) != nil {
			break
		}
	}
	closeBoth()
	<-done
}

func voiceFrame(kind int, data []byte) ([]byte, bool) {
	if kind == websocket.BinaryMessage {
		return data, len(data) > 0 && len(data)%2 == 0
	}
	if kind != websocket.TextMessage || !json.Valid(data) {
		return nil, false
	}
	var control struct {
		Type string `json:"type"`
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&control) != nil {
		return nil, false
	}
	switch control.Type {
	case "KeepAlive":
		return []byte(`{"type":"KeepAlive"}`), true
	case "CloseStream":
		return []byte(`{"type":"CloseStream"}`), true
	default:
		return nil, false
	}
}
