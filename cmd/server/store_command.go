package main

import (
	"bytes"
	"context"
	"os"
	"strings"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/store"
	log "github.com/sirupsen/logrus"
)

// runStoreCommand runs the -store-seed and -store-put operator commands and returns the exit code.
func runStoreCommand(ctx context.Context, objects *store.ObjectTokenStore, seed bool, put string) int {
	if seed {
		copied, present, err := objects.SeedReplicas(ctx)
		if err != nil {
			log.Errorf("seed the replicated targets: %v (%d copied, %d already there)", err, copied, present)
			return 1
		}
		log.Infof("seeded the replicated targets: %d copied, %d already there", copied, present)
	}
	if put != "" {
		key, file, ok := strings.Cut(put, "=")
		if !ok || key == "" || file == "" {
			log.Error("-store-put takes <key>=<file>")
			return 1
		}
		data, err := os.ReadFile(file)
		if err == nil {
			// A failed read reads as different, and the write then reports the real fault.
			if current, errGet := objects.GetShared(ctx, key); errGet == nil && bytes.Equal(current, data) {
				log.Infof("unchanged %s", key)
				return 0
			}
			err = objects.PutShared(ctx, key, data)
		}
		if err != nil {
			log.Errorf("write %s: %v", key, err)
			return 1
		}
		log.Infof("wrote %s", key)
	}
	return 0
}
