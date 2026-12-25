package config

// RemoteMCPConfig offers remote MCP servers to granted clients, signed in with stored OAuth accounts. The section being
// present turns the feature on with the built-in servers; entries here override a built-in field by field or add a server.
type RemoteMCPConfig struct {
	Servers map[string]RemoteMCPServer `yaml:"servers,omitempty" json:"servers,omitempty"`
	OAuth   map[string]RemoteMCPOAuth  `yaml:"oauth,omitempty" json:"oauth,omitempty"`
	// SignedInGrants gives a client every signed-in account that oauth-capability-accounts does not name, so that a new
	// sign-in needs no change to the configuration.
	SignedInGrants []RemoteMCPSignedInGrant `yaml:"signed-in-grants,omitempty" json:"-"`
}

// RemoteMCPSignedInGrant maps an authenticated client key to capabilities on every signed-in account.
type RemoteMCPSignedInGrant struct {
	ClientKey    string   `yaml:"client-key" json:"-"`
	Capabilities []string `yaml:"capabilities" json:"capabilities"`
}

// RemoteMCPServer is one remote MCP server reached over streamable HTTP.
type RemoteMCPServer struct {
	URL    string   `yaml:"url,omitempty" json:"url,omitempty"`
	Scopes []string `yaml:"scopes,omitempty" json:"scopes,omitempty"`
	// OAuth names the authorization server whose accounts can reach this server.
	OAuth   string `yaml:"oauth,omitempty" json:"oauth,omitempty"`
	Enabled *bool  `yaml:"enabled,omitempty" json:"enabled,omitempty"`
}

// RemoteMCPOAuth is an OpenID Connect authorization server used to sign accounts in.
type RemoteMCPOAuth struct {
	AuthorizationURL    string            `yaml:"authorization-url,omitempty" json:"authorization-url,omitempty"`
	TokenURL            string            `yaml:"token-url,omitempty" json:"token-url,omitempty"`
	AuthorizationParams map[string]string `yaml:"authorization-params,omitempty" json:"authorization-params,omitempty"`
	ClientIDEnv         string            `yaml:"client-id-env,omitempty" json:"client-id-env,omitempty"`
	ClientSecretEnv     string            `yaml:"client-secret-env,omitempty" json:"client-secret-env,omitempty"`
}
