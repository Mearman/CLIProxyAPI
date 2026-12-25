package remotemcp

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/MoeForge/moego/base64"
	"github.com/MoeForge/moego/json"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

// credentialTimeout bounds a token request, which is credential acquisition.
const credentialTimeout = 30 * time.Second

type tokenResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	IDToken      string `json:"id_token"`
	Scope        string `json:"scope"`
	ExpiresIn    int    `json:"expires_in"`
	Error        string `json:"error"`
}

// postToken sends a token request. Errors carry only the status and the OAuth error code, never a body or a token.
func postToken(ctx context.Context, client *http.Client, endpoint string, form url.Values) (tokenResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, credentialTimeout)
	defer cancel()
	var out tokenResponse
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return out, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := client.Do(req)
	if err != nil {
		return out, fmt.Errorf("OAuth token request: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	errDecode := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out)
	if resp.StatusCode != http.StatusOK {
		return out, fmt.Errorf("OAuth token request: HTTP %d %s", resp.StatusCode, out.Error)
	}
	if errDecode != nil || out.AccessToken == "" {
		return out, errors.New("OAuth token response holds no access token")
	}
	return out, nil
}

// LoginOptions controls an interactive sign-in.
type LoginOptions struct {
	// OAuth names the authorization server to sign in to.
	OAuth string
	// Servers limits the consent to these servers; empty means every enabled server of the authorization server.
	Servers      []string
	CallbackPort int
	// Open shows the authorization URL to the user.
	Open func(authURL string)
	// Warn, when set, receives one message for each server left out of the consent.
	Warn func(string)
	// Prompt, when set, accepts a pasted callback URL, for sign-ins from another machine.
	Prompt func(string) (string, error)
}

func random() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// rejects asks for the authorization page without following redirects or signing in. Google refuses scopes by
// redirecting to /signin/oauth/error and accepts them by redirecting to sign-in; other servers answer invalid_scope
// (RFC 6749 section 4.1.2.1).
func rejects(ctx context.Context, client *http.Client, authorizationURL string) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, credentialTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, authorizationURL, nil)
	if err != nil {
		return false, err
	}
	direct := *client
	direct.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := direct.Do(req)
	if err != nil {
		// The URL holds the client ID and state, which the transport's error would repeat.
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			err = urlErr.Err
		}
		return false, fmt.Errorf("check the scopes with the authorization server: %w", err)
	}
	_ = resp.Body.Close()
	// Only the error page means the scopes are refused. Anything else unexpected stops the sign-in, because carrying on
	// without a server would replace the stored consent with a narrower one.
	if location, errLocation := resp.Location(); errLocation == nil {
		if strings.HasSuffix(location.Path, "/oauth/error") {
			return true, nil
		}
		reason := location.Query().Get("error")
		if reason == "invalid_scope" {
			return true, nil
		}
		if reason != "" {
			return false, fmt.Errorf("check the scopes with the authorization server: it answered %s", reason)
		}
		return false, nil
	}
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("check the scopes with the authorization server: HTTP %d; try again", resp.StatusCode)
	}
	return false, nil
}

// LeftOut returns the enabled servers of the record's authorization server that its consent does not cover, and every
// enabled server of it, which is what a repeat sign-in has to name.
func LeftOut(cfg *config.Config, record *coreauth.Auth) (left, all []string) {
	for _, s := range servers(cfg.RemoteMCP) {
		if s.oauth != metadata(record, "oauth") {
			continue
		}
		all = append(all, s.name)
		if !covers(record, s) {
			left = append(left, s.name)
		}
	}
	return left, all
}

// Login runs one consent over the loopback redirect with PKCE and returns the credential record to store.
func Login(ctx context.Context, cfg *config.Config, client *http.Client, opts LoginOptions) (*coreauth.Auth, error) {
	issuer, found := oauthServer(cfg.RemoteMCP, opts.OAuth)
	if !found {
		return nil, fmt.Errorf("unknown OAuth server %q", opts.OAuth)
	}
	clientID, clientSecret := os.Getenv(issuer.ClientIDEnv), os.Getenv(issuer.ClientSecretEnv)
	if clientID == "" || clientSecret == "" {
		return nil, fmt.Errorf("set %s and %s to the OAuth client", issuer.ClientIDEnv, issuer.ClientSecretEnv)
	}
	var matched []server
	for _, s := range servers(cfg.RemoteMCP) {
		if s.oauth != opts.OAuth || (len(opts.Servers) > 0 && !slices.Contains(opts.Servers, s.name)) {
			continue
		}
		matched = append(matched, s)
	}
	for _, name := range opts.Servers {
		if !slices.ContainsFunc(matched, func(s server) bool { return s.name == name }) {
			return nil, fmt.Errorf("server %q is not an enabled %s server", name, opts.OAuth)
		}
	}
	if len(matched) == 0 {
		return nil, fmt.Errorf("no enabled server uses OAuth server %q", opts.OAuth)
	}
	verifier, err := random()
	if err != nil {
		return nil, err
	}
	state, err := random()
	if err != nil {
		return nil, err
	}
	listener, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", opts.CallbackPort))
	if err != nil {
		return nil, fmt.Errorf("start the sign-in callback listener: %w", err)
	}
	redirect := fmt.Sprintf("http://%s/callback", listener.Addr())
	replies := make(chan url.Values, 1)
	callback := &http.Server{ReadHeaderTimeout: credentialTimeout, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query := r.URL.Query()
		if r.URL.Path != "/callback" || query.Get("state") != state {
			http.Error(w, "unexpected request", http.StatusBadRequest)
			return
		}
		select {
		case replies <- query:
		default:
		}
		_, _ = io.WriteString(w, "Signed in. You can close this tab.")
	})}
	go func() { _ = callback.Serve(listener) }()
	defer func() { _ = callback.Close() }()

	challenge := sha256.Sum256([]byte(verifier))
	authorizationURL := func(scopeList []string) string {
		query := url.Values{
			"client_id": {clientID}, "redirect_uri": {redirect}, "response_type": {"code"}, "scope": {strings.Join(scopeList, " ")},
			"state": {state}, "code_challenge": {base64.RawURLEncoding.EncodeToString(challenge[:])}, "code_challenge_method": {"S256"},
		}
		for key, value := range issuer.AuthorizationParams {
			query.Set(key, value)
		}
		return issuer.AuthorizationURL + "?" + query.Encode()
	}
	// One rejected scope fails the whole consent, so each server's scopes are tried alone first.
	wanted := []string{"openid", "email"}
	accepted := 0
	for _, s := range matched {
		rejected, errPreflight := rejects(ctx, client, authorizationURL(append([]string{"openid", "email"}, s.scopes...)))
		if errPreflight != nil {
			return nil, errPreflight
		}
		if rejected {
			if opts.Warn != nil {
				opts.Warn(fmt.Sprintf("Leaving out %s: the authorization server rejects its scopes", s.name))
			}
			continue
		}
		accepted++
		for _, scope := range s.scopes {
			if !slices.Contains(wanted, scope) {
				wanted = append(wanted, scope)
			}
		}
	}
	if accepted == 0 {
		return nil, errors.New("the authorization server rejects every server's scopes; check the OAuth client")
	}
	opts.Open(authorizationURL(wanted))

	var pasted chan url.Values
	if opts.Prompt != nil {
		pasted = make(chan url.Values, 1)
		go func() {
			line, errPrompt := opts.Prompt("Paste the callback URL if the browser is on another machine (or wait): ")
			if errPrompt != nil {
				return
			}
			if u, errParse := url.Parse(strings.TrimSpace(line)); errParse == nil && u.Query().Get("state") == state {
				pasted <- u.Query()
			}
		}()
	}
	waitCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	var reply url.Values
	select {
	case reply = <-replies:
	case reply = <-pasted:
	case <-waitCtx.Done():
		return nil, errors.New("sign-in timed out")
	}
	if reply.Get("code") == "" {
		return nil, fmt.Errorf("sign-in refused: %s", reply.Get("error"))
	}
	tokens, err := postToken(ctx, client, issuer.TokenURL, url.Values{
		"grant_type": {"authorization_code"}, "code": {reply.Get("code")}, "redirect_uri": {redirect},
		"code_verifier": {verifier}, "client_id": {clientID}, "client_secret": {clientSecret},
	})
	if err != nil {
		return nil, err
	}
	if tokens.RefreshToken == "" {
		return nil, errors.New("sign-in returned no refresh token")
	}
	subject, email, err := identity(tokens.IDToken)
	if err != nil {
		return nil, err
	}
	granted := strings.Fields(tokens.Scope)
	if len(granted) == 0 {
		// RFC 6749 section 5.1: scope is omitted only when the grant equals the request.
		granted = wanted
	}
	fileName := fmt.Sprintf("%s-%s-%s.json", Provider, opts.OAuth, safeFileName(email))
	return &coreauth.Auth{ID: fileName, FileName: fileName, Provider: Provider, Label: email, Metadata: map[string]any{
		"type": Provider, "oauth": opts.OAuth, "email": email, "sub": subject, "scopes": granted,
		// A refresh token is only good with the client it was issued to, so they are stored together and every
		// instance sharing the store can refresh it.
		"refresh_token": tokens.RefreshToken, "client_id": clientID, "client_secret": clientSecret,
	}}, nil
}

func safeFileName(value string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '@' || r == '-' || r == '_' {
			return r
		}
		return '_'
	}, value)
}

// identity reads the account from an ID token received directly from the token endpoint over TLS, which OpenID Connect
// Core section 3.1.3.7 allows without checking the signature.
func identity(idToken string) (subject, email string, err error) {
	parts := strings.Split(idToken, ".")
	if len(parts) != 3 {
		return "", "", errors.New("sign-in returned no ID token")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", "", errors.New("sign-in returned an unreadable ID token")
	}
	var claims struct {
		Subject string `json:"sub"`
		Email   string `json:"email"`
	}
	if err = json.Unmarshal(payload, &claims); err != nil || claims.Subject == "" || claims.Email == "" {
		return "", "", errors.New("ID token names no account")
	}
	return claims.Subject, claims.Email, nil
}
