package management

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/remotemcp"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/util"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	log "github.com/sirupsen/logrus"
)

// RemoteMCPCallbackPath is where an authorization server sends the browser after a sign-in started over the management API.
const RemoteMCPCallbackPath = "/remote-mcp/callback"

type remoteMCPAccountsResponse struct {
	SignIn   []remotemcp.SignInServer  `json:"sign_in"`
	Accounts []remotemcp.StoredAccount `json:"accounts"`
}

// GetRemoteMCPAccounts lists what can be signed in to and the accounts already signed in, without any credential.
func (h *Handler) GetRemoteMCPAccounts(c *gin.Context) {
	cfg := h.configSnapshot()
	response := remoteMCPAccountsResponse{SignIn: remotemcp.SignInServers(cfg), Accounts: []remotemcp.StoredAccount{}}
	if h.authManager != nil && cfg != nil {
		for _, auth := range h.authManager.List() {
			if auth.Provider == remotemcp.Provider {
				response.Accounts = append(response.Accounts, remotemcp.Describe(cfg, auth))
			}
		}
	}
	slices.SortFunc(response.Accounts, func(a, b remotemcp.StoredAccount) int { return strings.Compare(a.CredentialID, b.CredentialID) })
	c.JSON(http.StatusOK, response)
}

// CheckRemoteMCPAccount calls one read-only tool of each server with the account named by credential_id.
func (h *Handler) CheckRemoteMCPAccount(c *gin.Context) {
	cfg := h.configSnapshot()
	var auth *coreauth.Auth
	if h.authManager != nil {
		auth, _ = h.authManager.GetByID(strings.TrimSpace(c.Query("credential_id")))
	}
	if cfg == nil || auth == nil || auth.Provider != remotemcp.Provider {
		c.JSON(http.StatusNotFound, gin.H{"error": "no such remote MCP account"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"servers": remotemcp.CheckServers(c.Request.Context(), cfg, auth)})
}

type remoteMCPSignInRequest struct {
	OAuth    string   `json:"oauth"`
	Servers  []string `json:"servers"`
	ProxyURL string   `json:"proxy_url"`
}

// StartRemoteMCPSignIn prepares a consent and returns its authorization URL and state. The sign-in is completed like a
// provider login: the browser is redirected to the proxy, or the callback URL is posted to the OAuth callback endpoint,
// and the OAuth status endpoint reports the outcome. An authorization server's error page, which never redirects, is
// posted to the callback endpoint as the error together with the state.
func (h *Handler) StartRemoteMCPSignIn(c *gin.Context) {
	var request remoteMCPSignInRequest
	if err := c.ShouldBindJSON(&request); err != nil && !errors.Is(err, io.EOF) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request body"})
		return
	}
	proxyURL, errProxy := validateOAuthSessionProxyURL(request.ProxyURL)
	if errProxy != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid proxy_url"})
		return
	}
	cfg := h.oauthConfigWithProxy(proxyURL)
	if cfg == nil || cfg.RemoteMCP == nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "remote-mcp is not configured"})
		return
	}
	if cfg.Port <= 0 {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "server port is not configured"})
		return
	}
	client := &http.Client{}
	util.SetProxy(&cfg.SDKConfig, client)
	// Google takes a loopback redirect over plain HTTP only. With TLS on, the page fails to load and the URL is pasted.
	consent, err := remotemcp.Begin(c.Request.Context(), cfg, client, remotemcp.ConsentOptions{
		OAuth: strings.TrimSpace(request.OAuth), Servers: request.Servers,
		RedirectURL: fmt.Sprintf("http://127.0.0.1:%d%s", cfg.Port, RemoteMCPCallbackPath),
	})
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	RegisterOAuthSessionWithProxy(consent.State, remotemcp.Provider, proxyURL)
	go h.finishRemoteMCPSignIn(PopulateAuthContext(context.Background(), c), cfg, client, consent, proxyURL)
	warnings := []string{}
	for _, name := range consent.LeftOut {
		warnings = append(warnings, remotemcp.LeftOutMessage(name))
	}
	c.JSON(http.StatusOK, gin.H{"status": "ok", "url": consent.URL, "state": consent.State, "warnings": warnings})
}

// finishRemoteMCPSignIn waits for the callback of a started consent, exchanges its code and stores the account.
func (h *Handler) finishRemoteMCPSignIn(ctx context.Context, cfg *config.Config, client *http.Client, consent *remotemcp.Consent, proxyURL string) {
	waitFile := filepath.Join(cfg.AuthDir, fmt.Sprintf(".oauth-%s-%s.oauth", remotemcp.Provider, consent.State))
	deadline := time.Now().Add(remotemcp.ConsentTimeout)
	var reply map[string]string
	for {
		if !IsOAuthSessionPending(consent.State, remotemcp.Provider) {
			return
		}
		if time.Now().After(deadline) {
			SetOAuthSessionError(consent.State, "Timeout waiting for OAuth callback")
			return
		}
		if data, err := os.ReadFile(waitFile); err == nil && json.Unmarshal(data, &reply) == nil {
			_ = os.Remove(waitFile)
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	if reply["code"] == "" {
		SetOAuthSessionError(consent.State, consent.Refused(reply["error"]).Error())
		return
	}
	record, err := consent.Finish(ctx, client, reply["code"])
	if err != nil {
		message := redactSessionProxyInString(err.Error(), proxyURL)
		SetOAuthSessionError(consent.State, message)
		log.Errorf("remote MCP sign-in failed: %s", message)
		return
	}
	if _, saved := h.commitAndCompleteBuiltinOAuthSession(ctx, consent.State, remotemcp.Provider, proxyURL, record, "Failed to save the signed-in account", true); saved {
		log.Infof("remote MCP account %s signed in", record.ID)
	}
}
