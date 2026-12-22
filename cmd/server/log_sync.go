package main

import (
	"context"
	"path/filepath"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/logging"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/logsync"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/store"
	log "github.com/sirupsen/logrus"
)

// startLogSync copies the application log to the object store in the background when the configuration asks for it, and returns the function that stops it after one last upload attempt. It does nothing for any other store backend, and nothing when the log is not written to files.
func startLogSync(cfg *config.Config, objectStore *store.ObjectTokenStore) func() {
	noop := func() {}
	// The fleet queries read this instance's own log from disk whether or not it is uploaded; the syncer takes over below.
	if cfg != nil && objectStore != nil && cfg.LoggingToFile {
		logDir := logging.ResolveLogDirectory(cfg)
		objectStore.Fleet().SetLogs(func(since time.Time) (logsync.Unsynced, error) { return logsync.ReadLocal(logDir, since) })
	}
	if cfg == nil || !cfg.LogSyncEnabled {
		return noop
	}
	if objectStore == nil {
		log.Warn("log-sync-enabled needs the object store backend; the application log is not synchronised")
		return noop
	}
	if !cfg.LoggingToFile {
		log.Warn("log-sync-enabled needs logging-to-file; the application log is not synchronised")
		return noop
	}
	host, err := instanceHostName()
	if err != nil {
		log.Warnf("log sync disabled: %v", err)
		return noop
	}
	syncer, err := logsync.New(logsync.Config{
		LogDir: logging.ResolveLogDirectory(cfg),
		Dir:    filepath.Join(objectStore.LocalRoot(), "logsync"),
		Host:   host,
		Sink:   objectStore,
	})
	if err != nil {
		log.Warnf("log sync disabled: %v", err)
		return noop
	}

	objectStore.Fleet().SetLogs(func(time.Time) (logsync.Unsynced, error) { return syncer.Unsynced() })

	ctx, cancel := context.WithCancel(context.Background())
	ticker := time.NewTicker(time.Duration(cfg.LogSyncIntervalSeconds) * time.Second)
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer ticker.Stop()
		syncer.Run(ctx, ticker.C)
	}()
	log.Infof("log sync enabled for host %s", host)
	return func() {
		cancel()
		<-done
	}
}
