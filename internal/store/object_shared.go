package store

import (
	"context"
	"fmt"
	"io"
	"strings"

	"github.com/minio/minio-go/v7"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/sharedstate"
	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

var _ sharedstate.Remote = (*ObjectTokenStore)(nil)
var _ cliproxyauth.CooldownStateStoreProvider = (*ObjectTokenStore)(nil)

// PutShared stores data under key, replacing any object already there. Keys are relative to the store prefix.
func (s *ObjectTokenStore) PutShared(ctx context.Context, key string, data []byte) error {
	if len(data) == 0 {
		return fmt.Errorf("object store: shared object %s is empty", key)
	}
	_, err := s.putObject(ctx, key, data, "application/json")
	return err
}

// GetShared returns the content stored under key. Keys are relative to the store prefix.
func (s *ObjectTokenStore) GetShared(ctx context.Context, key string) ([]byte, error) {
	if s.client == nil {
		return nil, fmt.Errorf("object store: client not configured")
	}
	fullKey := s.prefixedKey(key)
	reader, err := s.client.GetObject(ctx, s.cfg.Bucket, fullKey, minio.GetObjectOptions{})
	if err != nil {
		return nil, fmt.Errorf("object store: get object %s: %w", fullKey, err)
	}
	defer func() { _ = reader.Close() }()
	data, err := io.ReadAll(reader)
	if err != nil {
		return nil, fmt.Errorf("object store: read object %s: %w", fullKey, err)
	}
	return data, nil
}

// ListShared returns every object whose key starts with prefix, with keys relative to the store prefix.
func (s *ObjectTokenStore) ListShared(ctx context.Context, prefix string) ([]sharedstate.Object, error) {
	if s.client == nil {
		return nil, fmt.Errorf("object store: client not configured")
	}
	root := s.prefixedKey("")
	var out []sharedstate.Object
	for object := range s.client.ListObjects(ctx, s.cfg.Bucket, minio.ListObjectsOptions{Prefix: s.prefixedKey(prefix), Recursive: true}) {
		if object.Err != nil {
			return nil, fmt.Errorf("object store: list objects: %w", object.Err)
		}
		out = append(out, sharedstate.Object{Key: strings.TrimPrefix(strings.TrimPrefix(object.Key, root), "/"), ETag: normalizeObjectETag(object.ETag)})
	}
	return out, nil
}

// SetCooldownStateStore makes store the runtime cooldown store this backend offers to the service. Call it before the service is built.
func (s *ObjectTokenStore) SetCooldownStateStore(store cliproxyauth.CooldownStateStore) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cooldownStore = store
}

// CooldownStateStore returns the store set with SetCooldownStateStore, or nil so the service keeps its default cooldown persistence.
func (s *ObjectTokenStore) CooldownStateStore() cliproxyauth.CooldownStateStore {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cooldownStore
}

// SetSessionRouter makes router the session router this backend offers to the service. Call it before the service is built.
func (s *ObjectTokenStore) SetSessionRouter(router *cliproxyauth.SessionRouter) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sessionRouter = router
}

// SessionRouter returns the router set with SetSessionRouter, or nil.
func (s *ObjectTokenStore) SessionRouter() *cliproxyauth.SessionRouter {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sessionRouter
}
