package replica

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
)

// Transport answers the S3 requests of an object store client from the replicated store, so that everything written for one bucket works over several targets unchanged. It serves one bucket, addressed by path, and only the operations that client uses.
type Transport struct{ Store *Store }

type listResult struct {
	XMLName     xml.Name       `xml:"ListBucketResult"`
	Name        string         `xml:"Name"`
	Prefix      string         `xml:"Prefix"`
	Delimiter   string         `xml:"Delimiter,omitempty"`
	KeyCount    int            `xml:"KeyCount"`
	IsTruncated bool           `xml:"IsTruncated"`
	Contents    []listContent  `xml:"Contents"`
	Common      []commonPrefix `xml:"CommonPrefixes"`
}

type listContent struct {
	Key          string `xml:"Key"`
	ETag         string `xml:"ETag"`
	LastModified string `xml:"LastModified"`
	Size         int    `xml:"Size"`
}

type commonPrefix struct {
	Prefix string `xml:"Prefix"`
}

// RoundTrip implements http.RoundTripper.
func (t *Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	var body []byte
	if req.Body != nil {
		data, err := io.ReadAll(req.Body)
		_ = req.Body.Close()
		if err != nil {
			return nil, err
		}
		body = data
	}
	ctx := req.Context()
	bucket, key, _ := strings.Cut(strings.TrimPrefix(req.URL.Path, "/"), "/")
	if key == "" {
		return t.bucket(ctx, req, bucket)
	}
	switch req.Method {
	case http.MethodGet, http.MethodHead:
		object, found, err := t.Store.Get(ctx, key)
		if err != nil {
			return failure(req, err)
		}
		if !found {
			return s3Error(req, http.StatusNotFound, "NoSuchKey"), nil
		}
		header := http.Header{
			"Etag":           {`"` + object.ETag + `"`},
			"Last-Modified":  {object.Modified.UTC().Format(http.TimeFormat)},
			"Content-Type":   {object.ContentType},
			"Content-Length": {strconv.Itoa(len(object.Data))},
		}
		data := object.Data
		if req.Method == http.MethodHead {
			data = nil
		}
		resp := response(req, http.StatusOK, header, data)
		resp.ContentLength = int64(len(object.Data))
		return resp, nil
	case http.MethodPut:
		cond := Condition{Absent: req.Header.Get("If-None-Match") == "*", ETag: strings.Trim(req.Header.Get("If-Match"), `"`)}
		object, err := t.Store.Put(ctx, key, req.Header.Get("Content-Type"), body, cond)
		if err != nil {
			return failure(req, err)
		}
		return response(req, http.StatusOK, http.Header{"Etag": {`"` + object.ETag + `"`}}, nil), nil
	case http.MethodDelete:
		if err := t.Store.Delete(ctx, key); err != nil {
			return failure(req, err)
		}
		return response(req, http.StatusNoContent, http.Header{}, nil), nil
	}
	return s3Error(req, http.StatusNotImplemented, "NotImplemented"), nil
}

func (t *Transport) bucket(ctx context.Context, req *http.Request, bucket string) (*http.Response, error) {
	query := req.URL.Query()
	switch {
	case req.Method == http.MethodHead:
		if err := t.Store.Probe(ctx); err != nil {
			return failure(req, err)
		}
		return response(req, http.StatusOK, http.Header{}, nil), nil
	case req.Method == http.MethodGet && query.Has("location"):
		return response(req, http.StatusOK, http.Header{"Content-Type": {"application/xml"}}, []byte(xml.Header+`<LocationConstraint></LocationConstraint>`)), nil
	case req.Method == http.MethodGet:
		prefix, delimiter := query.Get("prefix"), query.Get("delimiter")
		after := query.Get("start-after")
		entries, err := t.Store.List(ctx, prefix)
		if err != nil {
			return failure(req, err)
		}
		result := listResult{Name: bucket, Prefix: prefix, Delimiter: delimiter}
		groups := map[string]bool{}
		for _, entry := range entries {
			if after != "" && entry.Key <= after {
				continue
			}
			if delimiter != "" {
				if rest, _, grouped := strings.Cut(strings.TrimPrefix(entry.Key, prefix), delimiter); grouped {
					if group := prefix + rest + delimiter; !groups[group] {
						groups[group] = true
						result.Common = append(result.Common, commonPrefix{Prefix: group})
					}
					continue
				}
			}
			result.Contents = append(result.Contents, listContent{Key: entry.Key, ETag: `"` + entry.ETag + `"`, LastModified: entry.Modified.UTC().Format("2006-01-02T15:04:05.000Z"), Size: entry.Size})
		}
		result.KeyCount = len(result.Contents) + len(result.Common)
		data, err := xml.Marshal(result)
		if err != nil {
			return nil, err
		}
		return response(req, http.StatusOK, http.Header{"Content-Type": {"application/xml"}}, append([]byte(xml.Header), data...)), nil
	}
	return s3Error(req, http.StatusNotImplemented, "NotImplemented"), nil
}

// failure turns a store error into what the client expects. An unknown outcome is a transport error, so no caller takes it for a definite answer.
func failure(req *http.Request, err error) (*http.Response, error) {
	if errors.Is(err, ErrPrecondition) {
		return s3Error(req, http.StatusPreconditionFailed, "PreconditionFailed"), nil
	}
	return nil, err
}

func s3Error(req *http.Request, status int, code string) *http.Response {
	var data []byte
	if req.Method != http.MethodHead {
		data = []byte(xml.Header + fmt.Sprintf("<Error><Code>%s</Code><Message>%s</Message></Error>", code, code))
	}
	return response(req, status, http.Header{"Content-Type": {"application/xml"}}, data)
}

func response(req *http.Request, status int, header http.Header, data []byte) *http.Response {
	return &http.Response{
		Status:        strconv.Itoa(status) + " " + http.StatusText(status),
		StatusCode:    status,
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        header,
		Body:          io.NopCloser(bytes.NewReader(data)),
		ContentLength: int64(len(data)),
		Request:       req,
	}
}
