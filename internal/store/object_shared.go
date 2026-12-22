package store

import (
	"context"
	"fmt"
	"io"
	"strings"

	"github.com/minio/minio-go/v7"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/fleet"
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
	return s.listShared(ctx, minio.ListObjectsOptions{Prefix: s.prefixedKey(prefix), Recursive: true})
}

func (s *ObjectTokenStore) listShared(ctx context.Context, options minio.ListObjectsOptions) ([]sharedstate.Object, error) {
	if s.client == nil {
		return nil, fmt.Errorf("object store: client not configured")
	}
	root := s.prefixedKey("")
	var out []sharedstate.Object
	for object := range s.client.ListObjects(ctx, s.cfg.Bucket, options) {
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

// ListSharedAfter returns the objects whose key starts with prefix and sorts after startAfter, with keys relative to the store prefix.
func (s *ObjectTokenStore) ListSharedAfter(ctx context.Context, prefix, startAfter string) ([]sharedstate.Object, error) {
	return s.listShared(ctx, minio.ListObjectsOptions{Prefix: s.prefixedKey(prefix), Recursive: true, StartAfter: s.prefixedKey(startAfter)})
}

// ListSharedDirs returns the names of the groups directly under prefix, which must end in "/".
func (s *ObjectTokenStore) ListSharedDirs(ctx context.Context, prefix string) ([]string, error) {
	objects, err := s.listShared(ctx, minio.ListObjectsOptions{Prefix: s.prefixedKey(prefix)})
	if err != nil {
		return nil, err
	}
	var out []string
	for _, object := range objects {
		if name, isDir := strings.CutSuffix(strings.TrimPrefix(object.Key, prefix), "/"); isDir {
			out = append(out, name)
		}
	}
	return out, nil
}

// Fleet returns the sources of this instance's live fleet telemetry.
func (s *ObjectTokenStore) Fleet() *fleet.Local { return &s.fleetLocal }

// BindInFlightSource supplies the service's count of executing requests to the fleet telemetry.
func (s *ObjectTokenStore) BindInFlightSource(snapshot func() cliproxyauth.InFlightSnapshot) {
	s.fleetLocal.BindInFlight(snapshot)
}
