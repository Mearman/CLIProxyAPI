// Package claudeintercept lets an unmodified Claude Code use a pooled account's own features. The client keeps its
// normal Anthropic address and a placeholder claude.ai token, and reaches it through HTTPS_PROXY; the proxy ends TLS
// for that one host, sends model requests down the ordinary pipeline and forwards a short list of account routes with
// the pooled account's credential, within what the client key is granted.
package claudeintercept

import (
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"

	"github.com/MoeForge/moego/ojson"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/claudeconnectors"
	log "github.com/sirupsen/logrus"
)

const interceptHost = "api.anthropic.com"

// Proxy serves CONNECT requests. Its client names the account in the proxy user name and authenticates with a
// client key in the proxy password: HTTPS_PROXY=http://<account>:<client key>@127.0.0.1:<port>.
type Proxy struct {
	accounts func(principal, alias string) (*claudeconnectors.InterceptAccount, bool)
	// serve is the server's own handler, which the model routes are handed to.
	serve http.Handler
	// upstream carries forwarded account requests.
	upstream http.RoundTripper
	leaf     tls.Certificate
}

// New loads or creates the certificate authority in caDir and returns the proxy.
func New(caDir string, gateway *claudeconnectors.Gateway, serve http.Handler) (*Proxy, error) {
	ca, key, err := loadCA(caDir)
	if err != nil {
		return nil, err
	}
	leaf, err := mintLeaf(ca, key)
	if err != nil {
		return nil, err
	}
	return &Proxy{accounts: gateway.InterceptAccount, serve: serve, upstream: http.DefaultTransport, leaf: leaf}, nil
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
	if _, ok := p.accounts(principal, alias); !ok {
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
	if upstream != nil {
		go tunnel(client, upstream)
		return
	}
	p.terminate(client, principal, alias)
}

// terminate ends TLS on the connection and serves the requests inside it until it closes.
func (p *Proxy) terminate(conn net.Conn, principal, alias string) {
	listener := &singleListener{conn: tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{p.leaf}, NextProtos: []string{"http/1.1"}, MinVersion: tls.VersionTLS12}), done: make(chan struct{})}
	server := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { p.request(w, r, principal, alias) }),
		ConnState: func(_ net.Conn, state http.ConnState) {
			if state == http.StateClosed || state == http.StateHijacked {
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
	account, ok := p.accounts(principal, alias)
	if !ok || !p.allowed(account, r) {
		http.NotFound(w, r)
		return
	}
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

func (p *Proxy) allowed(account *claudeconnectors.InterceptAccount, r *http.Request) bool {
	path := r.URL.Path
	// A path that could be read differently upstream is refused.
	if strings.Contains(path, "..") || strings.Contains(r.URL.RawPath, "%") {
		return false
	}
	switch {
	case path == "/api/claude_code/policy_limits":
		return r.Method == http.MethodGet
	case strings.HasPrefix(path, "/api/frame/"):
		return r.Method == http.MethodGet && account.AllowsArtifactRead()
	case strings.HasPrefix(path, "/api/artifacts/mcp/upload/"):
		return account.AllowsArtifactUpload()
	case path == "/api/artifacts/mcp" && r.Method == http.MethodPost:
		body, err := io.ReadAll(r.Body)
		if err != nil {
			return false
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		message := ojson.ParseBytes(body)
		// A batch is refused: every message in it would need its own check.
		if !message.IsObject() {
			return false
		}
		switch message.Get("method").String() {
		case "initialize", "notifications/initialized", "server/discover", "tools/list", "ping":
			return account.AllowsArtifactRead()
		case "tools/call":
			return account.AllowsArtifactTool(r.Context(), message.Get("params.name").String())
		}
	}
	return false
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
