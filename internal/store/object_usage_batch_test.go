package store

import (
	"context"
	"errors"
	"testing"
)

func TestPutUsageBatchStoresUnderTheGivenKey(t *testing.T) {
	var gotKey, gotType string
	var gotData []byte
	s := &ObjectTokenStore{putObjectFn: func(_ context.Context, key string, data []byte, contentType string) error {
		gotKey, gotType, gotData = key, contentType, data
		return nil
	}}

	if err := s.PutUsageBatch(context.Background(), "usage/host-a/0001.jsonl", []byte("{}\n")); err != nil {
		t.Fatalf("PutUsageBatch() error = %v", err)
	}
	if gotKey != "usage/host-a/0001.jsonl" || gotType != "application/x-ndjson" || string(gotData) != "{}\n" {
		t.Fatalf("stored key %q type %q data %q, want the batch as given", gotKey, gotType, gotData)
	}
}

func TestPutUsageBatchRefusesAnEmptyBatchRatherThanDeletingTheKey(t *testing.T) {
	s := &ObjectTokenStore{putObjectFn: func(context.Context, string, []byte, string) error {
		return errors.New("must not be called")
	}}

	if err := s.PutUsageBatch(context.Background(), "usage/host-a/0001.jsonl", nil); err == nil {
		t.Fatal("PutUsageBatch() with no data error = nil, want a refusal")
	}
}
