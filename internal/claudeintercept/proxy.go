// Package claudeintercept lets an unmodified Claude Code use a pooled account's own features. The client keeps its
// normal Anthropic address and a placeholder claude.ai token, and reaches it through HTTPS_PROXY; the proxy ends TLS
// for that one host, sends model requests down the ordinary pipeline and forwards a short list of account routes with
// the pooled account's credential, within what the client key is granted.
package claudeintercept

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/claudeconnectors"
	log "github.com/sirupsen/logrus"
)

const (
	interceptHost    = "api.anthropic.com"
	handshakeTimeout = 30 * time.Second
	idleTimeout      = 5 * time.Minute
	// messageByteLimit holds a whole page published inline.
	messageByteLimit = 32 << 20
)

// Proxy serves CONNECT requests. Its client names the account in the proxy user name and authenticates with a
// client key in the proxy password: HTTPS_PROXY=http://<account>:<client key>@127.0.0.1:<port>.
type Proxy struct {
	gateway Gateway
	// authenticate reports whether the server's own access check still accepts the client key.
	authenticate func(ctx context.Context, key string) bool
	// serve is the server's own handler, which the model routes are handed to.
	serve http.Handler
	// upstream carries forwarded account requests.
	upstream http.RoundTripper
	leaves   *leafSource
	mu       sync.Mutex
	// open holds the connections taken over from the server, which no longer closes them itself.
	open   map[net.Conn]struct{}
	closed bool
}

// Gateway is what the proxy needs of the connector gateway.
type Gateway interface {
	InterceptAccount(principal, alias string) (*claudeconnectors.InterceptAccount, bool)
	CallArtifactTool(ctx context.Context, principal, alias, name string, arguments map[string]json.RawMessage) (json.RawMessage, bool, error)
}

// New loads or creates the certificate authority in caDir and returns the proxy.
func New(caDir string, gateway Gateway, authenticate func(context.Context, string) bool, serve http.Handler) (*Proxy, error) {
	ca, key, err := loadCA(caDir)
	if err != nil {
		return nil, err
	}
	return &Proxy{gateway: gateway, authenticate: authenticate, serve: serve, upstream: http.DefaultTransport,
		leaves: &leafSource{ca: ca, caKey: key}, open: make(map[net.Conn]struct{})}, nil
}

// account returns the granted account when the key is still accepted by the server and still granted it.
func (p *Proxy) account(ctx context.Context, principal, alias string) (*claudeconnectors.InterceptAccount, bool) {
	if principal == "" || !p.authenticate(ctx, principal) {
		return nil, false
	}
	return p.gateway.InterceptAccount(principal, alias)
}

// Close ends every connection the proxy has taken over and refuses new ones.
func (p *Proxy) Close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.closed = true
	for conn := range p.open {
		_ = conn.Close()
	}
}

// track adds conn to the connections Close ends, and returns a function that removes it. False means the proxy is closed.
func (p *Proxy) track(conn net.Conn) (func(), bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil, false
	}
	p.open[conn] = struct{}{}
	return func() {
		p.mu.Lock()
		delete(p.open, conn)
		p.mu.Unlock()
	}, true
}

// ServeHTTP handles one CONNECT request. Only loopback clients are served: the credential travels unencrypted to
// this listener, and a tunnel open to the network would carry other people's traffic.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	remote, _, err := net.SplitHostPort(r.RemoteAddr)
	if ip := net.ParseIP(remote); err != nil || ip == nil || !ip.IsLoopback() {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	alias, principal := proxyCredential(r.Header.Get("Proxy-Authorization"))
	if _, ok := p.account(r.Context(), principal, alias); !ok {
		w.Header().Set("Proxy-Authenticate", `Basic realm="cliproxy"`)
		w.WriteHeader(http.StatusProxyAuthRequired)
		return
	}
	host, port, err := net.SplitHostPort(r.Host)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	// Other hosts are tunnelled untouched, so that tools the client runs still reach the network.
	var upstream net.Conn
	if host != interceptHost || port != "443" {
		var dialer net.Dialer
		if upstream, err = dialer.DialContext(r.Context(), "tcp", r.Host); err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
	}
	conn, buffered, err := http.NewResponseController(w).Hijack()
	if err != nil {
		log.Warnf("claude intercept: take over the connection: %v", err)
		if upstream != nil {
			_ = upstream.Close()
		}
		return
	}
	if _, err = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		_ = conn.Close()
		return
	}
	client := &bufferedConn{Conn: conn, reader: buffered.Reader}
	release, ok := p.track(client)
	if !ok {
		_ = client.Close()
		if upstream != nil {
			_ = upstream.Close()
		}
		return
	}
	if upstream != nil {
		go func() {
			defer release()
			tunnel(client, upstream)
		}()
		return
	}
	p.terminate(client, release, principal, alias)
}

// terminate ends TLS on the connection and serves the requests inside it until it closes.
func (p *Proxy) terminate(conn net.Conn, release func(), principal, alias string) {
	listener := &singleListener{conn: tls.Server(conn, &tls.Config{GetCertificate: p.leaves.certificate, NextProtos: []string{"http/1.1"}, MinVersion: tls.VersionTLS12}), done: make(chan struct{})}
	server := &http.Server{
		// Bounds the TLS handshake and each request's headers, all before anything upstream is opened.
		ReadHeaderTimeout: handshakeTimeout,
		IdleTimeout:       idleTimeout,
		Handler:           http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { p.request(w, r, principal, alias) }),
		ConnState: func(_ net.Conn, state http.ConnState) {
			if state == http.StateClosed || state == http.StateHijacked {
				release()
				listener.finish()
			}
		},
	}
	go func() { _ = server.Serve(listener) }()
}

// request routes one intercepted request. Anything not listed is not found, so the client learns nothing about the
// pooled account beyond what its grants cover.
func (p *Proxy) request(w http.ResponseWriter, r *http.Request, principal, alias string) {
	path := r.URL.Path
	if path == "/v1/messages" || path == "/v1/messages/count_tokens" || path == "/v1/models" {
		// The client's token is a placeholder; the model request authenticates with the client key.
		r.Header.Set("Authorization", "Bearer "+principal)
		r.Header.Del("X-Api-Key")
		p.serve.ServeHTTP(w, r)
		return
	}
	// Read the grant and token again for each request, so a revocation or a token refresh applies to open sessions.
	account, ok := p.account(r.Context(), principal, alias)
	// A path that could be read differently upstream is refused.
	if !ok || strings.Contains(path, "..") || strings.Contains(r.URL.RawPath, "%") {
		http.NotFound(w, r)
		return
	}
	switch {
	case path == "/api/claude_code/policy_limits" && r.Method == http.MethodGet,
		strings.HasPrefix(path, "/api/frame/") && r.Method == http.MethodGet && account.AllowsArtifactRead():
		p.forward(w, r, account)
	case path == "/api/artifacts/mcp" && r.Method == http.MethodPost:
		p.artifacts(w, r, account, principal, alias)
	default:
		http.NotFound(w, r)
	}
}

func (p *Proxy) forward(w http.ResponseWriter, r *http.Request, account *claudeconnectors.InterceptAccount) {
	forward := &httputil.ReverseProxy{
		Rewrite: func(out *httputil.ProxyRequest) {
			out.SetURL(&url.URL{Scheme: "https", Host: interceptHost})
			out.Out.Header.Set("Authorization", "Bearer "+account.Token)
			out.Out.Header.Del("X-Api-Key")
			out.Out.Header.Del("Proxy-Authorization")
			out.Out.Header.Del("Cookie")
		},
		Transport: p.upstream,
	}
	forward.ServeHTTP(w, r)
}

// artifacts handles one message to the Artifacts server. The client's bytes are never forwarded: a tool call is run
// by the gateway, which applies the same argument checks and grants as to an injected tool, and any other message is
// rebuilt from the values that were checked.
func (p *Proxy) artifacts(w http.ResponseWriter, r *http.Request, account *claudeconnectors.InterceptAccount, principal, alias string) {
	var message struct {
		ID     json.RawMessage            `json:"id,omitempty"`
		Method string                     `json:"method"`
		Params map[string]json.RawMessage `json:"params,omitempty"`
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, messageByteLimit))
	// A batch does not decode into one message, so it is refused.
	if err != nil || json.Unmarshal(body, &message) != nil {
		http.NotFound(w, r)
		return
	}
	switch message.Method {
	case "initialize", "notifications/initialized", "server/discover", "tools/list", "ping":
		if !account.AllowsArtifactRead() {
			http.NotFound(w, r)
			return
		}
		rebuilt, errMarshal := json.Marshal(struct {
			JSONRPC string                     `json:"jsonrpc"`
			ID      json.RawMessage            `json:"id,omitempty"`
			Method  string                     `json:"method"`
			Params  map[string]json.RawMessage `json:"params,omitempty"`
		}{"2.0", message.ID, message.Method, message.Params})
		if errMarshal != nil {
			http.NotFound(w, r)
			return
		}
		r.Body, r.ContentLength = io.NopCloser(bytes.NewReader(rebuilt)), int64(len(rebuilt))
		r.Header.Set("Mcp-Method", message.Method)
		r.Header.Del("Mcp-Name")
		p.forward(w, r, account)
	case "tools/call":
		var name string
		var arguments map[string]json.RawMessage
		if json.Unmarshal(message.Params["name"], &name) != nil || (message.Params["arguments"] != nil && json.Unmarshal(message.Params["arguments"], &arguments) != nil) {
			http.NotFound(w, r)
			return
		}
		result, granted, errCall := p.gateway.CallArtifactTool(r.Context(), principal, alias, name, arguments)
		if !granted {
			http.NotFound(w, r)
			return
		}
		if errCall != nil {
			result, err = json.Marshal(map[string]any{"isError": true, "content": []any{map[string]string{"type": "text", "text": errCall.Error()}}})
		}
		reply, errMarshal := json.Marshal(struct {
			JSONRPC string          `json:"jsonrpc"`
			ID      json.RawMessage `json:"id,omitempty"`
			Result  json.RawMessage `json:"result"`
		}{"2.0", message.ID, result})
		if err != nil || errMarshal != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(reply)
	default:
		http.NotFound(w, r)
	}
}

func proxyCredential(header string) (alias, principal string) {
	encoded, ok := strings.CutPrefix(header, "Basic ")
	if !ok {
		return "", ""
	}
	decoded, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return "", ""
	}
	alias, principal, _ = strings.Cut(string(decoded), ":")
	return alias, principal
}

func tunnel(client, upstream net.Conn) {
	var group sync.WaitGroup
	for _, pair := range [][2]net.Conn{{upstream, client}, {client, upstream}} {
		group.Go(func() {
			_, _ = io.Copy(pair[0], pair[1])
			// Closing both ends releases the other direction.
			_ = client.Close()
			_ = upstream.Close()
		})
	}
	group.Wait()
}

// bufferedConn reads first what the server had already buffered from the hijacked connection.
type bufferedConn struct {
	net.Conn
	reader io.Reader
}

func (c *bufferedConn) Read(b []byte) (int, error) { return c.reader.Read(b) }

// singleListener hands one connection to an http.Server, then blocks until that connection is finished.
type singleListener struct {
	conn net.Conn
	once sync.Once
	mu   sync.Mutex
	done chan struct{}
}

func (l *singleListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	conn := l.conn
	l.conn = nil
	l.mu.Unlock()
	if conn != nil {
		return conn, nil
	}
	<-l.done
	return nil, net.ErrClosed
}

func (l *singleListener) finish()        { l.once.Do(func() { close(l.done) }) }
func (l *singleListener) Close() error   { l.finish(); return nil }
func (l *singleListener) Addr() net.Addr { return &net.TCPAddr{} }
