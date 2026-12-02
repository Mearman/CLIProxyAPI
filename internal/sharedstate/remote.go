// Package sharedstate replicates small pieces of per-instance runtime state between instances through a shared object store, so every instance learns what the others learned.
//
// Every instance writes only under its own host name and reads the others in the background into a local copy. Request handling reads and writes that local copy, never the store, so an unreachable store leaves each instance serving from what it last saw.
package sharedstate

import "context"

// Object names one stored object found by a listing.
type Object struct {
	// Key is the object key as passed to the other Remote methods.
	Key string
	// ETag identifies the stored content; an unchanged ETag means unchanged content.
	ETag string
}

// Remote is the part of an object store this package uses. Keys are relative to the store's own prefix.
type Remote interface {
	// PutShared stores data under key, replacing any object already there.
	PutShared(ctx context.Context, key string, data []byte) error
	// GetShared returns the content stored under key.
	GetShared(ctx context.Context, key string) ([]byte, error)
	// ListShared returns every object whose key starts with prefix.
	ListShared(ctx context.Context, prefix string) ([]Object, error)
}
