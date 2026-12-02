package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/store"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/usagesync"
	coreusage "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/usage"
	log "github.com/sirupsen/logrus"
)

// startUsageSync copies usage records to the object store in the background when the configuration asks for it, and returns the function that stops it after one last upload attempt. It does nothing for any other store backend.
func startUsageSync(cfg *config.Config, objectStore *store.ObjectTokenStore) func() {
	noop := func() {}
	if cfg == nil || !cfg.UsageSyncEnabled {
		return noop
	}
	if objectStore == nil {
		log.Warn("usage-sync-enabled needs the object store backend; usage is not synchronised")
		return noop
	}
	host, err := os.Hostname()
	if err != nil || strings.TrimSpace(host) == "" {
		log.Warnf("usage sync disabled: cannot name this host: %v", err)
		return noop
	}
	host = strings.ToLower(strings.SplitN(host, ".", 2)[0])
	syncer, err := usagesync.New(usagesync.Config{
		Dir:  filepath.Join(objectStore.LocalRoot(), "usage"),
		Host: host,
		Sink: objectStore,
	})
	if err != nil {
		log.Warnf("usage sync disabled: %v", err)
		return noop
	}
	coreusage.RegisterNamedPlugin("usage-sync", syncer)

	ctx, cancel := context.WithCancel(context.Background())
	ticker := time.NewTicker(time.Duration(cfg.UsageSyncIntervalSeconds) * time.Second)
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer ticker.Stop()
		syncer.Run(ctx, ticker.C)
	}()
	log.Infof("usage sync enabled for host %s", host)
	return func() {
		cancel()
		<-done
	}
}
