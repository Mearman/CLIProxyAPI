package main

import (
	"context"
	"path/filepath"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/sharedstate"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/store"
	log "github.com/sirupsen/logrus"
)

// startCooldownSync shares cooldown and quota state with the other instances through the object store when the configuration asks for it, and returns the function that stops it after one last upload attempt. It offers the shared store to the service through the token store, so it must run before the service is built. It does nothing for any other store backend.
func startCooldownSync(cfg *config.Config, objectStore *store.ObjectTokenStore) func() {
	noop := func() {}
	if cfg == nil || !cfg.CooldownSyncEnabled {
		return noop
	}
	if objectStore == nil {
		log.Warn("cooldown-sync-enabled needs the object store backend; cooldown state is not shared")
		return noop
	}
	if !cfg.SaveCooldownStatus {
		log.Warn("cooldown-sync-enabled needs save-cooldown-status; cooldown state is not shared")
		return noop
	}
	host, err := instanceHostName()
	if err != nil {
		log.Warnf("cooldown sync disabled: %v", err)
		return noop
	}
	cooldowns, err := sharedstate.NewCooldownStore(sharedstate.CooldownConfig{
		Dir:    filepath.Join(objectStore.LocalRoot(), "shared", "cooldown"),
		Host:   host,
		Remote: objectStore,
	})
	if err != nil {
		log.Warnf("cooldown sync disabled: %v", err)
		return noop
	}
	objectStore.SetCooldownStateStore(cooldowns)

	ctx, cancel := context.WithCancel(context.Background())
	ticker := time.NewTicker(time.Duration(cfg.CooldownSyncIntervalSeconds) * time.Second)
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer ticker.Stop()
		cooldowns.Run(ctx, ticker.C)
	}()
	log.Infof("cooldown sync enabled for host %s", host)
	return func() {
		cancel()
		<-done
	}
}
