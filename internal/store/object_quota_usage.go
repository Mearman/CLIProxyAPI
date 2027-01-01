package store

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"

	"github.com/minio/minio-go/v7"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/quota"
)

const quotaUsagePrefix = "shared/claude-usage/v1/"

var _ quota.UsageStore = (*ObjectTokenStore)(nil)

func (s *ObjectTokenStore) ReadQuotaUsage(ctx context.Context, account string) ([]byte, string, error) {
	core := minio.Core{Client: s.client}
	body, _, headers, err := core.GetObject(ctx, s.cfg.Bucket, s.prefixedKey(quotaUsagePrefix+account), minio.GetObjectOptions{})
	if isObjectNotFound(err) {
		return nil, "", nil
	}
	if err != nil {
		return nil, "", errors.New("shared quota reading failed")
	}
	defer body.Close()
	version, err := objectConfigETag(headers.Get("ETag"))
	if err != nil {
		return nil, "", errors.New("shared quota response lacks a strong version")
	}
	data, err := io.ReadAll(io.LimitReader(body, 2<<20))
	return data, version, err
}

func (s *ObjectTokenStore) WriteQuotaUsage(ctx context.Context, account, previous string, data []byte) (string, error) {
	headers := http.Header{"Content-Type": {"application/json"}}
	if previous == "" {
		headers.Set("If-None-Match", "*")
	} else {
		headers.Set("If-Match", previous)
	}
	response, err := s.singleAttemptObjectRequest(ctx, http.MethodPut, s.prefixedKey(quotaUsagePrefix+account), headers, data)
	if err != nil {
		return "", errors.New("shared quota write outcome unknown")
	}
	defer response.Body.Close()
	switch response.StatusCode {
	case http.StatusConflict, http.StatusPreconditionFailed:
		return "", quota.ErrUsageConflict
	case http.StatusOK, http.StatusCreated, http.StatusNoContent:
		return objectConfigETag(response.Header.Get("ETag"))
	default:
		return "", fmt.Errorf("shared quota write returned HTTP %d", response.StatusCode)
	}
}
