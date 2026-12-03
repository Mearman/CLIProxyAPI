package main

import (
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/store"
)

func TestObjectStoreConfig(t *testing.T) {
	base := objectStoreSettings{
		Bucket:         "bucket",
		AccessKey:      "access",
		SecretKey:      "secret",
		Prefix:         "isolated-run",
		LocalRoot:      "/spool/objectstore",
		OptionalConfig: true,
	}
	cases := []struct {
		name     string
		endpoint string
		want     store.ObjectStoreConfig
	}{
		{
			name:     "bare host uses TLS",
			endpoint: "s3.example.com",
			want:     store.ObjectStoreConfig{Endpoint: "s3.example.com", UseSSL: true},
		},
		{
			name:     "https URL",
			endpoint: "https://s3.example.com/",
			want:     store.ObjectStoreConfig{Endpoint: "s3.example.com", UseSSL: true},
		},
		{
			name:     "http URL disables TLS",
			endpoint: "http://127.0.0.1:9000",
			want:     store.ObjectStoreConfig{Endpoint: "127.0.0.1:9000", UseSSL: false},
		},
		{
			name:     "URL path is kept",
			endpoint: "https://s3.example.com/storage/",
			want:     store.ObjectStoreConfig{Endpoint: "s3.example.com/storage", UseSSL: true},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			settings := base
			settings.Endpoint = tc.endpoint
			got, err := objectStoreConfig(settings)
			if err != nil {
				t.Fatalf("objectStoreConfig: %v", err)
			}
			want := tc.want
			want.Bucket = base.Bucket
			want.AccessKey = base.AccessKey
			want.SecretKey = base.SecretKey
			want.Prefix = base.Prefix
			want.LocalRoot = base.LocalRoot
			want.OptionalConfig = base.OptionalConfig
			want.PathStyle = true
			if got != want {
				t.Fatalf("objectStoreConfig = %+v, want %+v", got, want)
			}
		})
	}
}

func TestObjectStoreConfigRejectsEndpoint(t *testing.T) {
	for _, endpoint := range []string{"ftp://s3.example.com", "https:///bucket", "http://[::1"} {
		t.Run(endpoint, func(t *testing.T) {
			if _, err := objectStoreConfig(objectStoreSettings{Endpoint: endpoint}); err == nil {
				t.Fatalf("objectStoreConfig(%q) succeeded, want an error", endpoint)
			}
		})
	}
}
