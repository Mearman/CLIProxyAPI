package cmd

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"strings"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/browser"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/remotemcp"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/util"
	sdkAuth "github.com/router-for-me/CLIProxyAPI/v8/sdk/auth"
)

// DoRemoteMCPLogin signs an account in to a remote MCP authorization server, stores it and checks each server with it.
func DoRemoteMCPLogin(cfg *config.Config, oauth, serverList string, options *LoginOptions) {
	ctx := context.Background()
	prompt := options.Prompt
	if prompt == nil {
		prompt = defaultProjectPrompt()
	}
	login := remotemcp.LoginOptions{
		OAuth: oauth, CallbackPort: options.CallbackPort, Prompt: prompt,
		Open: func(authURL string) {
			if !options.NoBrowser && browser.IsAvailable() && browser.OpenURL(authURL) == nil {
				fmt.Println("Opening the browser to sign in. If it does not open, visit:")
			} else {
				fmt.Println("The callback listens on this machine; over SSH, forward its port first. Visit:")
			}
			fmt.Println(authURL)
		},
	}
	for _, name := range strings.Split(serverList, ",") {
		if name = strings.TrimSpace(name); name != "" {
			login.Servers = append(login.Servers, name)
		}
	}
	client := &http.Client{}
	proxyURL := options.ProxyURL
	if proxyURL == "" {
		proxyURL = cfg.ProxyURL
	}
	util.SetProxy(&config.SDKConfig{ProxyURL: proxyURL}, client)
	record, err := remotemcp.Login(ctx, cfg, client, login)
	if err != nil {
		fmt.Printf("Sign-in failed: %v\n", err)
		os.Exit(1)
	}
	record.ProxyURL = options.ProxyURL
	if options.ProxyURL != "" {
		record.Metadata["proxy_url"] = options.ProxyURL
	}
	store := sdkAuth.GetTokenStore()
	if dirSetter, ok := store.(interface{ SetBaseDir(string) }); ok {
		dirSetter.SetBaseDir(cfg.AuthDir)
	}
	path, err := store.Save(ctx, record)
	if err != nil {
		fmt.Printf("Sign-in could not be saved: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("Signed in as %s, saved to %s\n", record.Label, path)
	fmt.Printf("To grant it, add under access.oauth-capability-accounts:\n  <alias>:\n    provider: %s\n    credential-id: %q\n    subject: %q\n    organization: %q\n",
		remotemcp.Provider, record.ID, record.Metadata["email"], record.Metadata["sub"])
	remotemcp.Check(ctx, cfg, record, os.Stdout)
}

// DoRemoteMCPCheck calls each enabled server with every stored account.
func DoRemoteMCPCheck(cfg *config.Config) {
	store := sdkAuth.GetTokenStore()
	if dirSetter, ok := store.(interface{ SetBaseDir(string) }); ok {
		dirSetter.SetBaseDir(cfg.AuthDir)
	}
	auths, err := store.List(context.Background())
	if err != nil {
		fmt.Printf("Listing the stored accounts failed: %v\n", err)
		os.Exit(1)
	}
	found := false
	for _, auth := range auths {
		if auth.Provider == remotemcp.Provider {
			found = true
			if auth.Label == "" {
				auth.Label = auth.ID
			}
			remotemcp.Check(context.Background(), cfg, auth, os.Stdout)
		}
	}
	if !found {
		fmt.Println("No remote MCP account is signed in")
		os.Exit(1)
	}
}
