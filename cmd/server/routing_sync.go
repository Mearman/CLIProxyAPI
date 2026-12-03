package main

import (
	"context"
	"path/filepath"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/sharedstate"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/store"
	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	log "github.com/sirupsen/logrus"
)

// routingSyncInterval is how often the session routing table is read from the object store.
const routingSyncInterval = 15 * time.Second

// startRoutingSync reads the session routing table (sharedstate.RoutingKey) from the object store in the background and offers the router to the service through the token store, so it must run before the service is built. It returns the router, for the health record's counts, and the function that stops the sync. With no routing object in the store nothing is routed and every session uses the existing selection. It does nothing for any other store backend.
func startRoutingSync(objectStore *store.ObjectTokenStore) (*cliproxyauth.SessionRouter, func()) {
	noop := func() {}
	if objectStore == nil {
		return nil, noop
	}
	router := cliproxyauth.NewSessionRouter(time.Now)
	routing, err := sharedstate.NewRoutingStore(sharedstate.RoutingConfig{
		Dir:    filepath.Join(objectStore.LocalRoot(), "shared", "routing"),
		Remote: objectStore,
		Router: router,
	})
	if err != nil {
		log.Warnf("session routing disabled: %v", err)
		return nil, noop
	}
	objectStore.SetSessionRouter(router)

	ctx, cancel := context.WithCancel(context.Background())
	if errSync := routing.Sync(ctx); errSync != nil {
		log.Warnf("sharedstate: routing sync: %v", errSync)
	}
	ticker := time.NewTicker(routingSyncInterval)
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer ticker.Stop()
		routing.Run(ctx, ticker.C)
	}()
	return router, func() {
		cancel()
		<-done
	}
}
