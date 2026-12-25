// Package remotemcp offers remote MCP servers to granted proxy clients through stored OAuth accounts.
package remotemcp

import (
	"maps"
	"net"
	"net/url"
	"slices"
	"strings"
	"sync"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	log "github.com/sirupsen/logrus"
)

// refused holds the servers already warned about, since the list is rebuilt for every request.
var refused sync.Map

func isGoogle(address string) bool {
	u, err := url.Parse(address)
	return err == nil && (u.Hostname() == "googleapis.com" || strings.HasSuffix(u.Hostname(), ".googleapis.com"))
}

// mayReceiveGoogleTokens guards against handing a Google access token, which carries every consented scope, to another party. A loopback server is on the proxy's own host.
func mayReceiveGoogleTokens(address string) bool {
	u, err := url.Parse(address)
	if err != nil {
		return false
	}
	ip := net.ParseIP(u.Hostname())
	return u.Scheme == "https" && isGoogle(address) || u.Hostname() == "localhost" || ip != nil && ip.IsLoopback()
}

// Provider is the stored credential type of a signed-in remote MCP account. No model is ever registered for it.
const Provider = "mcp"

const (
	scopePrefix = "https://www.googleapis.com/auth/"
	googleOAuth = "google"
	gmailServer = "gmail"
)

type server struct {
	name   string
	url    string
	oauth  string
	scopes []string
}

func scopes(names ...string) []string {
	for i := range names {
		names[i] = scopePrefix + names[i]
	}
	return names
}

var builtinOAuth = map[string]config.RemoteMCPOAuth{
	googleOAuth: {
		AuthorizationURL: "https://accounts.google.com/o/oauth2/v2/auth",
		TokenURL:         "https://oauth2.googleapis.com/token",
		// offline and consent are what make Google return a refresh token; select_account lets a second account be added.
		// Google does not support incremental authorization for installed apps
		// (https://developers.google.com/identity/protocols/oauth2/native-app), so include_granted_scopes is not sent
		// and every sign-in names each server wanted.
		AuthorizationParams: map[string]string{"access_type": "offline", "prompt": "consent select_account"},
		ClientIDEnv:         "GOOGLE_OAUTH_CLIENT_ID",
		ClientSecretEnv:     "GOOGLE_OAUTH_CLIENT_SECRET",
	},
}

// builtinServers takes its scopes from https://developers.google.com/workspace/guides/configure-mcp-servers, and for Maps
// and Home from each server's protected resource metadata.
func builtinServers() map[string]config.RemoteMCPServer {
	google := func(url string, s ...string) config.RemoteMCPServer {
		return config.RemoteMCPServer{URL: url, OAuth: googleOAuth, Scopes: scopes(s...)}
	}
	servers := map[string]config.RemoteMCPServer{
		gmailServer: google("https://gmailmcp.googleapis.com/mcp/v1", "gmail.readonly", "gmail.compose", "gmail.modify", "gmail.settings.basic"),
		"drive":     google("https://drivemcp.googleapis.com/mcp/v1", "drive.readonly", "drive.file"),
		"calendar": google("https://calendarmcp.googleapis.com/mcp/v1", "calendar.calendarlist.readonly", "calendar.events.freebusy",
			"calendar.events.readonly", "calendar.events"),
		"docs":   google("https://docsmcp.googleapis.com/mcp/v1", "drive.readonly", "drive.file", "documents.readonly", "documents"),
		"sheets": google("https://sheetsmcp.googleapis.com/mcp/v1", "drive.readonly", "drive.file", "spreadsheets.readonly", "spreadsheets"),
		"slides": google("https://slidesmcp.googleapis.com/mcp/v1", "drive.readonly", "drive.file", "presentations.readonly", "presentations"),
		"tasks":  google("https://tasksmcp.googleapis.com/mcp/v1", "tasks.readonly", "tasks"),
		"people": google("https://people.googleapis.com/mcp/v1", "directory.readonly", "userinfo.profile", "contacts.readonly"),
		"chat": google("https://chatmcp.googleapis.com/mcp/v1", "chat.spaces.readonly", "chat.memberships.readonly", "chat.messages.readonly",
			"chat.messages.create", "chat.users.readstate", "chat.users.spacesettings", "chat.memberships",
			"chat.messages.reactions.create", "chat.spaces.create"),
		"maps": google("https://mapstools.googleapis.com/mcp", "maps-platform.mapstools"),
		"home": google("https://home.googleapis.com/mcp", "home.platform.v2"),
	}
	// Universal Search is a Developer Preview, so it is offered only when enabled.
	search := google("https://workspacemcp.googleapis.com/mcp/v1", "drive.readonly", "gmail.readonly", "calendar.readonly",
		"chat.messages.readonly", "chat.spaces.readonly", "chat.memberships.readonly")
	search.Enabled = new(false)
	servers["search"] = search
	return servers
}

// servers returns the enabled servers in name order. A nil section yields the built-in set, so an account can be signed in
// before the configuration that offers it is published.
func servers(cfg *config.RemoteMCPConfig) []server {
	merged := builtinServers()
	if cfg != nil {
		for name, override := range cfg.Servers {
			entry := merged[name]
			if override.URL != "" {
				entry.URL = override.URL
			}
			if override.OAuth != "" {
				entry.OAuth = override.OAuth
			}
			if override.Scopes != nil {
				entry.Scopes = override.Scopes
			}
			if override.Enabled != nil {
				entry.Enabled = override.Enabled
			}
			merged[name] = entry
		}
	}
	var out []server
	for _, name := range slices.Sorted(maps.Keys(merged)) {
		entry := merged[name]
		if entry.URL == "" || (entry.Enabled != nil && !*entry.Enabled) {
			continue
		}
		if issuer, _ := oauthServer(cfg, entry.OAuth); (entry.OAuth == googleOAuth || isGoogle(issuer.TokenURL)) && !mayReceiveGoogleTokens(entry.URL) {
			if _, warned := refused.LoadOrStore(name+"\x00"+entry.URL, true); !warned {
				log.Warnf("remote MCP: %s is not offered: a Google token is only sent to https googleapis.com or a loopback address", name)
			}
			continue
		}
		out = append(out, server{name: name, url: entry.URL, oauth: entry.OAuth, scopes: entry.Scopes})
	}
	return out
}

func oauthServer(cfg *config.RemoteMCPConfig, name string) (config.RemoteMCPOAuth, bool) {
	entry, found := builtinOAuth[name]
	if cfg != nil {
		if override, ok := cfg.OAuth[name]; ok {
			found = true
			if override.AuthorizationURL != "" {
				entry.AuthorizationURL = override.AuthorizationURL
			}
			if override.TokenURL != "" {
				entry.TokenURL = override.TokenURL
			}
			if override.AuthorizationParams != nil {
				entry.AuthorizationParams = override.AuthorizationParams
			}
			if override.ClientIDEnv != "" {
				entry.ClientIDEnv = override.ClientIDEnv
			}
			if override.ClientSecretEnv != "" {
				entry.ClientSecretEnv = override.ClientSecretEnv
			}
		}
	}
	return entry, found
}
