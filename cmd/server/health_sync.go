package main

import (
	"context"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/buildinfo"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/sharedstate"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/store"
	coreusage "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/usage"
	log "github.com/sirupsen/logrus"
)

// startHealthSync stores a small health record of this instance in the object store when the configuration asks for it, and returns the function that stops it after one last upload attempt. The record is built in memory from finished requests and error log lines, and uploaded only from a background loop. It does nothing for any other store backend.
func startHealthSync(cfg *config.Config, objectStore *store.ObjectTokenStore) func() {
	noop := func() {}
	if cfg == nil || !cfg.HealthSyncEnabled {
		return noop
	}
	if objectStore == nil {
		log.Warn("health-sync-enabled needs the object store backend; the health record is not stored")
		return noop
	}
	host, err := instanceHostName()
	if err != nil {
		log.Warnf("health sync disabled: %v", err)
		return noop
	}
	health, err := sharedstate.NewHealthStore(sharedstate.HealthConfig{Host: host, BinaryVersion: buildinfo.Version, Remote: objectStore})
	if err != nil {
		log.Warnf("health sync disabled: %v", err)
		return noop
	}
	coreusage.RegisterNamedPlugin("health-sync", health)
	log.AddHook(health)

	ctx, cancel := context.WithCancel(context.Background())
	ticker := time.NewTicker(time.Duration(cfg.HealthSyncIntervalSeconds) * time.Second)
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer ticker.Stop()
		health.Run(ctx, ticker.C)
	}()
	log.Infof("health sync enabled for host %s", host)
	return func() {
		cancel()
		<-done
	}
}
