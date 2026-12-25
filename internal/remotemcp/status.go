package remotemcp

import (
	"slices"
	"strings"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

// SignInServer is an authorization server an account can be signed in to.
type SignInServer struct {
	OAuth string `json:"oauth"`
	// Servers are the enabled MCP servers its accounts reach.
	Servers []string `json:"servers"`
	// AccountDependent says, for the servers that have one, what about an account decides whether it can consent.
	AccountDependent map[string]string `json:"account_dependent"`
	// Ready reports whether this process holds the OAuth client; Variables names the environment it is read from.
	Ready     bool     `json:"ready"`
	Variables []string `json:"variables"`
}

// StoredAccount describes a signed-in account. It holds no token and no client secret.
type StoredAccount struct {
	CredentialID string `json:"credential_id"`
	OAuth        string `json:"oauth"`
	Email        string `json:"email"`
	Disabled     bool   `json:"disabled"`
	// Servers are the enabled servers the consent covers; NotConsented are those it does not.
	Servers      []string `json:"servers"`
	NotConsented []string `json:"not_consented"`
}

// SignInServers lists the authorization servers that have an enabled MCP server, in name order. None is listed while the
// configuration has no remote-mcp section, since nothing would offer a signed-in account's tools.
func SignInServers(cfg *config.Config) []SignInServer {
	out := []SignInServer{}
	if cfg == nil || cfg.RemoteMCP == nil {
		return out
	}
	byOAuth := make(map[string][]string)
	for _, s := range servers(cfg.RemoteMCP) {
		byOAuth[s.oauth] = append(byOAuth[s.oauth], s.name)
	}
	for oauth, names := range byOAuth {
		if ready, variables := ClientConfigured(cfg, oauth); variables != nil {
			notes := map[string]string{}
			for _, name := range names {
				if note, found := accountDependent[name]; found && oauth == googleOAuth {
					notes[name] = note
				}
			}
			out = append(out, SignInServer{OAuth: oauth, Servers: names, AccountDependent: notes, Ready: ready, Variables: variables})
		}
	}
	slices.SortFunc(out, func(a, b SignInServer) int { return strings.Compare(a.OAuth, b.OAuth) })
	return out
}

// Describe reports what a stored record of this provider can reach.
func Describe(cfg *config.Config, auth *coreauth.Auth) StoredAccount {
	left, all := LeftOut(cfg, auth)
	out := StoredAccount{
		CredentialID: auth.ID, OAuth: metadata(auth, "oauth"), Email: metadata(auth, "email"),
		Disabled: auth.Disabled || auth.Status == coreauth.StatusDisabled, Servers: []string{}, NotConsented: []string{},
	}
	for _, name := range all {
		if slices.Contains(left, name) {
			out.NotConsented = append(out.NotConsented, name)
		} else {
			out.Servers = append(out.Servers, name)
		}
	}
	return out
}
