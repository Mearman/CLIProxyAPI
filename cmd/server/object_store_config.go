package main

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/store"
)

// objectStoreSettings holds the OBJECTSTORE_* values read from the environment.
type objectStoreSettings struct {
	Endpoint       string
	Bucket         string
	AccessKey      string
	SecretKey      string
	Prefix         string
	LocalRoot      string
	OptionalConfig bool
}

// objectStoreConfig builds the object token store configuration from settings.
// Endpoint is either a bare host[:port][/path], which uses TLS, or an http or https URL whose scheme selects TLS; the URL's path is kept and its trailing slash dropped.
// Prefix is passed through unchanged, so every key the store reads or writes lies under it.
// It returns an error for a URL that does not parse, has a scheme other than http or https, or has no host.
func objectStoreConfig(settings objectStoreSettings) (store.ObjectStoreConfig, error) {
	endpoint := strings.TrimSpace(settings.Endpoint)
	useSSL := true
	if strings.Contains(endpoint, "://") {
		parsed, errParse := url.Parse(endpoint)
		if errParse != nil {
			return store.ObjectStoreConfig{}, fmt.Errorf("failed to parse object store endpoint %q: %w", settings.Endpoint, errParse)
		}
		switch strings.ToLower(parsed.Scheme) {
		case "http":
			useSSL = false
		case "https":
			useSSL = true
		default:
			return store.ObjectStoreConfig{}, fmt.Errorf("unsupported object store scheme %q (only http and https are allowed)", parsed.Scheme)
		}
		if parsed.Host == "" {
			return store.ObjectStoreConfig{}, fmt.Errorf("object store endpoint %q is missing host information", settings.Endpoint)
		}
		endpoint = parsed.Host
		if parsed.Path != "" && parsed.Path != "/" {
			endpoint = strings.TrimSuffix(parsed.Host+parsed.Path, "/")
		}
	}
	return store.ObjectStoreConfig{
		Endpoint:       strings.TrimRight(endpoint, "/"),
		Bucket:         settings.Bucket,
		AccessKey:      settings.AccessKey,
		SecretKey:      settings.SecretKey,
		Prefix:         settings.Prefix,
		LocalRoot:      settings.LocalRoot,
		UseSSL:         useSSL,
		PathStyle:      true,
		OptionalConfig: settings.OptionalConfig,
	}, nil
}
