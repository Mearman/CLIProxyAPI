package store

import (
	"context"
	"errors"
	"testing"
)

func TestPutLogBatchStoresUnderTheGivenKeyAsGzip(t *testing.T) {
	var gotKey, gotType string
	var gotData []byte
	s := &ObjectTokenStore{putObjectFn: func(_ context.Context, key string, data []byte, contentType string) error {
		gotKey, gotType, gotData = key, contentType, data
		return nil
	}}

	if err := s.PutLogBatch(context.Background(), "logs/host-a/0001.log.gz", []byte("batch")); err != nil {
		t.Fatalf("PutLogBatch() error = %v", err)
	}
	if gotKey != "logs/host-a/0001.log.gz" || gotType != "application/gzip" || string(gotData) != "batch" {
		t.Fatalf("stored key %q type %q data %q, want the batch as given", gotKey, gotType, gotData)
	}
}

func TestPutLogBatchRefusesAnEmptyBatchRatherThanDeletingTheKey(t *testing.T) {
	s := &ObjectTokenStore{putObjectFn: func(context.Context, string, []byte, string) error {
		return errors.New("must not be called")
	}}

	if err := s.PutLogBatch(context.Background(), "logs/host-a/0001.log.gz", nil); err == nil {
		t.Fatal("PutLogBatch() with no data error = nil, want a refusal")
	}
}
