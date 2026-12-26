package store

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path"
	"time"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/logsync"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/store/replica"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/usagesync"
)

// mirrorTimeout bounds a write of the extra copy, so that an unreachable one delays a save by no more than this.
const mirrorTimeout = 5 * time.Second

// replicated builds the transport over the configured targets and returns cfg as the client that uses it sees it: a bucket that exists only inside the process. The bucket settings cfg came with, when any, become the extra copy.
func replicated(cfg ObjectStoreConfig) (ObjectStoreConfig, http.RoundTripper, error) {
	if cfg.AllowUnconditional {
		return cfg, nil, fmt.Errorf("object store: unconditional mode cannot be used with replicated targets, whose refresh claims must be shared")
	}
	file, err := replica.LoadConfig(cfg.ReplicasFile)
	if err != nil {
		return cfg, nil, err
	}
	targets, err := file.Build()
	if err != nil {
		return cfg, nil, err
	}
	var mirror replica.Mirror
	if cfg.Endpoint != "" {
		if mirror, err = newBucketMirror(cfg); err != nil {
			return cfg, nil, err
		}
	}
	writeOnce := []string{path.Join(cfg.Prefix, logsync.KeyPrefix) + "/", path.Join(cfg.Prefix, usagesync.KeyPrefix) + "/"}
	kept, err := replica.New(targets, mirror, writeOnce)
	if err != nil {
		return cfg, nil, err
	}
	cfg.Endpoint, cfg.Bucket, cfg.Region = "replicated.invalid", "replicated", "auto"
	cfg.AccessKey, cfg.SecretKey = "replicated", "replicated"
	cfg.UseSSL, cfg.PathStyle = true, true
	return cfg, &replica.Transport{Store: kept}, nil
}

// bucketMirror writes the extra copy to one S3-compatible bucket.
type bucketMirror struct {
	client *minio.Client
	bucket string
}

func newBucketMirror(cfg ObjectStoreConfig) (*bucketMirror, error) {
	if cfg.Bucket == "" || cfg.AccessKey == "" || cfg.SecretKey == "" {
		return nil, fmt.Errorf("object store: the extra copy needs an endpoint, a bucket and both keys, or none of them")
	}
	options := &minio.Options{Creds: credentials.NewStaticV4(cfg.AccessKey, cfg.SecretKey, ""), Secure: cfg.UseSSL, Region: cfg.Region}
	if cfg.PathStyle {
		options.BucketLookup = minio.BucketLookupPath
	}
	client, err := minio.New(cfg.Endpoint, options)
	if err != nil {
		return nil, fmt.Errorf("object store: create the extra copy's client: %w", err)
	}
	return &bucketMirror{client: client, bucket: cfg.Bucket}, nil
}

func (m *bucketMirror) Put(ctx context.Context, key, contentType string, data []byte) error {
	ctx, cancel := context.WithTimeout(ctx, mirrorTimeout)
	defer cancel()
	_, err := m.client.PutObject(ctx, m.bucket, key, bytes.NewReader(data), int64(len(data)), minio.PutObjectOptions{ContentType: contentType})
	return err
}

func (m *bucketMirror) Remove(ctx context.Context, key string) error {
	ctx, cancel := context.WithTimeout(ctx, mirrorTimeout)
	defer cancel()
	return m.client.RemoveObject(ctx, m.bucket, key, minio.RemoveObjectOptions{})
}

// SeedReplicas copies every object of the extra bucket onto the replicated targets, leaving whatever a target majority already holds. It is how an existing store moves to them.
func (s *ObjectTokenStore) SeedReplicas(ctx context.Context) (copied, present int, _ error) {
	kept, mirror, err := s.replicas()
	if err != nil {
		return 0, 0, err
	}
	for object := range mirror.client.ListObjects(ctx, mirror.bucket, minio.ListObjectsOptions{Prefix: s.prefixedKey(""), Recursive: true}) {
		if object.Err != nil {
			return copied, present, fmt.Errorf("object store: list the bucket: %w", object.Err)
		}
		data, errRead := mirror.read(ctx, object.Key)
		if errRead != nil {
			return copied, present, fmt.Errorf("object store: read %s: %w", object.Key, errRead)
		}
		created, errSeed := kept.Seed(ctx, object.Key, "application/octet-stream", data)
		if errSeed != nil {
			return copied, present, errSeed
		}
		if created {
			copied++
		} else {
			present++
		}
	}
	return copied, present, nil
}

func (m *bucketMirror) read(ctx context.Context, key string) (_ []byte, err error) {
	reader, errGet := m.client.GetObject(ctx, m.bucket, key, minio.GetObjectOptions{})
	if errGet != nil {
		return nil, errGet
	}
	defer func() { err = errors.Join(err, reader.Close()) }()
	return io.ReadAll(reader)
}

func (s *ObjectTokenStore) replicas() (*replica.Store, *bucketMirror, error) {
	transport, ok := s.transport.(*replica.Transport)
	if !ok {
		return nil, nil, fmt.Errorf("object store: no replicated targets are configured")
	}
	mirror, ok := transport.Store.Mirror().(*bucketMirror)
	if !ok {
		return nil, nil, fmt.Errorf("object store: no bucket is configured to copy from")
	}
	return transport.Store, mirror, nil
}
