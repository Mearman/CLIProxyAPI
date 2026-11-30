package store

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

const objectAuthSyncBackend = "object store"

// objectListPage is the subset of an S3 ListObjectsV2 response the sync reads.
type objectListPage struct {
	IsTruncated           bool   `xml:"IsTruncated"`
	NextContinuationToken string `xml:"NextContinuationToken"`
	Contents              []struct {
		Key  string `xml:"Key"`
		ETag string `xml:"ETag"`
	} `xml:"Contents"`
}

// SyncAuth brings the local spool in line with the bucket in one pass. It lists the credentials with their ETags and downloads only those whose ETag differs from the version this instance last saw. Nothing is deleted unless the whole listing succeeded. Every request is a single attempt, so a store outage fails the pass at once instead of stalling it in SDK retries.
func (s *ObjectTokenStore) SyncAuth(ctx context.Context) error {
	if s == nil || s.client == nil {
		return fmt.Errorf("object store: not initialized")
	}
	s.mu.Lock()
	since := s.mirror.sequence()
	s.mu.Unlock()

	errPass := s.syncAuthPass(ctx, since)
	s.mu.Lock()
	s.mirror.observe(objectAuthSyncBackend, errPass)
	s.mu.Unlock()
	return errPass
}

func (s *ObjectTokenStore) syncAuthPass(ctx context.Context, since uint64) error {
	if errReady := s.ensureStoreReady(ctx); errReady != nil {
		return errReady
	}
	listed, errList := s.listAuthVersions(ctx)
	if errList != nil {
		return errList
	}
	present := make(map[string]struct{}, len(listed))
	for key, etag := range listed {
		rel, path, ok := s.authKeyPath(key)
		if !ok {
			continue
		}
		present[rel] = struct{}{}
		s.mu.Lock()
		baseline, known := s.mirror.baseline(rel)
		s.mu.Unlock()
		if known && baseline.version != "" && baseline.version == etag {
			continue
		}
		stored, errGet := s.readAuthObject(ctx, key)
		if errGet != nil {
			return errGet
		}
		if stored == nil {
			// Removed since the listing; the next pass sees the removal.
			continue
		}
		s.mu.Lock()
		_, errApply := s.mirror.applyRemote(rel, path, stored.data, normalizeObjectETag(stored.etag), since)
		s.mu.Unlock()
		if errApply != nil {
			return fmt.Errorf("object store: %w", errApply)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if errRemove := s.mirror.removeVanished(present, since, s.authRelPath); errRemove != nil {
		return fmt.Errorf("object store: %w", errRemove)
	}
	return nil
}

// listAuthVersions returns every stored credential key with its ETag. It fails unless every page of the listing was read.
func (s *ObjectTokenStore) listAuthVersions(ctx context.Context) (map[string]string, error) {
	prefix := s.prefixedKey(objectStoreAuthPrefix + "/")
	versions := make(map[string]string)
	token := ""
	for {
		params := url.Values{"list-type": []string{"2"}, "prefix": []string{prefix}}
		if token != "" {
			params.Set("continuation-token", token)
		}
		page, errPage := s.listAuthPage(ctx, params)
		if errPage != nil {
			return nil, errPage
		}
		for _, object := range page.Contents {
			versions[object.Key] = normalizeObjectETag(object.ETag)
		}
		if !page.IsTruncated {
			return versions, nil
		}
		if page.NextContinuationToken == "" {
			return nil, errors.New("object store: truncated auth listing without a continuation token")
		}
		token = page.NextContinuationToken
	}
}

func (s *ObjectTokenStore) listAuthPage(ctx context.Context, params url.Values) (_ *objectListPage, err error) {
	resp, errDo := s.singleAttemptRequest(ctx, http.MethodGet, "", params, nil, nil)
	if errDo != nil {
		// Request errors may include the presigned URL, which must not be logged.
		return nil, errors.Join(errors.New("object store: list auth objects failed"), ctx.Err())
	}
	defer func() { err = errors.Join(err, resp.Body.Close()) }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("object store: list auth objects returned HTTP %d", resp.StatusCode)
	}
	body, errRead := io.ReadAll(resp.Body)
	if errRead != nil {
		return nil, fmt.Errorf("object store: read auth listing: %w", errRead)
	}
	var page objectListPage
	if errDecode := xml.Unmarshal(body, &page); errDecode != nil {
		return nil, fmt.Errorf("object store: decode auth listing: %w", errDecode)
	}
	return &page, nil
}

// readAuthObject downloads one credential and its ETag in a single attempt. A missing object returns nil.
func (s *ObjectTokenStore) readAuthObject(ctx context.Context, key string) (_ *remoteConfigVersion, err error) {
	resp, errDo := s.singleAttemptObjectRequest(ctx, http.MethodGet, key, nil, nil)
	if errDo != nil {
		return nil, errors.Join(fmt.Errorf("object store: download auth %s failed", key), ctx.Err())
	}
	defer func() { err = errors.Join(err, resp.Body.Close()) }()
	if resp.StatusCode == http.StatusNotFound {
		return nil, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("object store: download auth %s returned HTTP %d", key, resp.StatusCode)
	}
	data, errRead := io.ReadAll(resp.Body)
	if errRead != nil {
		return nil, fmt.Errorf("object store: read auth %s: %w", key, errRead)
	}
	return &remoteConfigVersion{data: data, etag: resp.Header.Get("ETag")}, nil
}

// normalizeObjectETag strips the quotes S3 puts around ETags, which listings and object responses do not apply consistently.
func normalizeObjectETag(etag string) string {
	return strings.Trim(strings.TrimSpace(etag), `"`)
}

// probeBucket checks in a single attempt that the backend answers for the bucket. A transport failure or a server error means the store is unreachable; any other answer, including a missing bucket, leaves the decision to ensureBucket.
func (s *ObjectTokenStore) probeBucket(ctx context.Context) (err error) {
	resp, errDo := s.singleAttemptRequest(ctx, http.MethodHead, "", nil, nil, nil)
	if errDo != nil {
		// Request errors may include the presigned URL, which must not be logged.
		return errors.Join(errors.New("object store: bucket unreachable"), ctx.Err())
	}
	defer func() { err = errors.Join(err, resp.Body.Close()) }()
	if resp.StatusCode >= http.StatusInternalServerError {
		return fmt.Errorf("object store: bucket check returned HTTP %d", resp.StatusCode)
	}
	return nil
}

// ensureStoreReady completes a start-up that ran from the spool: it ensures the bucket exists and adopts the stored config as the baseline for PersistConfig.
func (s *ObjectTokenStore) ensureStoreReady(ctx context.Context) error {
	s.mu.Lock()
	ready := s.storeReady
	s.mu.Unlock()
	if ready {
		return nil
	}
	if errProbe := s.probeBucket(ctx); errProbe != nil {
		return errProbe
	}
	if errEnsure := s.ensureBucket(ctx); errEnsure != nil {
		return errEnsure
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if errAdopt := s.configMirror.adopt(ctx, s.configPath, s.readConfigVersion); errAdopt != nil {
		return fmt.Errorf("object store: %w", errAdopt)
	}
	s.storeReady = true
	return nil
}
