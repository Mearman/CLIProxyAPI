package replica

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/MoeForge/moego/base64"
	"github.com/MoeForge/moego/json"
)

// requestTimeout bounds one request to a target, so that a target that drops packets costs a bounded wait and is then counted as failing.
const requestTimeout = 10 * time.Second

// connectTimeout bounds reaching a target, well inside requestTimeout: the targets are a few network hops away.
const connectTimeout = 3 * time.Second

// restPeriod is how long a target that timed out is counted as failing without being asked again, so that a machine that drops packets costs one wait in each period and not one on every operation.
const restPeriod = 30 * time.Second

// listPage is the most entries Cascade returns for one page of a directory.
const listPage = 200

// CascadeConfig names one Cascade node serving a folder over its HTTP API.
type CascadeConfig struct {
	Name string `json:"name"`
	// URL is the node's API origin, such as http://node.example:7842.
	URL string `json:"url"`
	// Folder is the folder id the node serves the objects from.
	Folder string `json:"folder"`
	// Device is the bearer device the tokens were issued to.
	Device string `json:"device"`
	// ReadToken, WriteToken and ListToken are capability tokens for data:read, data:write and status:read over the folder, as `cascade token issue` prints them.
	ReadToken  string `json:"read_token"`
	WriteToken string `json:"write_token"`
	ListToken  string `json:"list_token"`
	// CAFile, when set, is the certificate authority an https URL is verified against.
	CAFile string `json:"ca_file"`
}

// Config is the replicated store's file: the targets, in the order every instance writes them.
type Config struct {
	Targets []CascadeConfig `json:"targets"`
}

// LoadConfig reads a Config from path. The file holds credentials.
func LoadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("replicated store: read %s: %w", path, err)
	}
	var cfg Config
	if errDecode := json.Unmarshal(data, &cfg); errDecode != nil {
		return nil, fmt.Errorf("replicated store: %s is not a valid configuration", path)
	}
	return &cfg, nil
}

// Targets builds the targets cfg names.
func (cfg *Config) Build() ([]Target, error) {
	targets := make([]Target, 0, len(cfg.Targets))
	for i, c := range cfg.Targets {
		target, err := newCascade(c)
		if err != nil {
			return nil, fmt.Errorf("replicated store: target %d: %w", i+1, err)
		}
		targets = append(targets, target)
	}
	return targets, nil
}

type cascade struct {
	cfg    CascadeConfig
	client *http.Client
	// restingUntil is when a target that timed out is next asked, in Unix nanoseconds.
	restingUntil atomic.Int64
}

func newCascade(cfg CascadeConfig) (*cascade, error) {
	cfg.URL = strings.TrimRight(strings.TrimSpace(cfg.URL), "/")
	for name, value := range map[string]string{"name": cfg.Name, "url": cfg.URL, "folder": cfg.Folder, "device": cfg.Device, "read_token": cfg.ReadToken, "write_token": cfg.WriteToken, "list_token": cfg.ListToken} {
		if value == "" {
			return nil, fmt.Errorf("%s is missing", name)
		}
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	// The targets are fleet machines, reached directly.
	transport.Proxy = nil
	transport.DialContext = (&net.Dialer{Timeout: connectTimeout}).DialContext
	if cfg.CAFile != "" {
		pem, err := os.ReadFile(cfg.CAFile)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("%s holds no certificate", cfg.CAFile)
		}
		transport.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	return &cascade{cfg: cfg, client: &http.Client{
		Transport:     transport,
		Timeout:       requestTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

func (c *cascade) Name() string { return c.cfg.Name }

func (c *cascade) do(ctx context.Context, method, path, token string, header http.Header, body []byte) (int, http.Header, []byte, error) {
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.cfg.URL+path, reader)
	if err != nil {
		return 0, nil, nil, err
	}
	for name, values := range header {
		req.Header[name] = values
	}
	req.Header.Set("Authorization", "Bearer "+base64.StdEncoding.EncodeToString([]byte(token)))
	req.Header.Set("X-Cascade-Bearer-Device", c.cfg.Device)
	if time.Now().UnixNano() < c.restingUntil.Load() {
		return 0, nil, nil, fmt.Errorf("%s: not asked, since it timed out moments ago", c.cfg.Name)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		var timedOut net.Error
		// A caller that gave up says nothing about the target.
		if ctx.Err() == nil && errors.As(err, &timedOut) && timedOut.Timeout() {
			c.restingUntil.Store(time.Now().Add(restPeriod).UnixNano())
		}
		return 0, nil, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return 0, nil, nil, err
	}
	return resp.StatusCode, resp.Header, data, nil
}

func (c *cascade) content(operation, key string) string {
	input, _ := json.Marshal(map[string]string{"folder": c.cfg.Folder, "path": key})
	return "/v1/capabilities/file." + operation + "/1/content?input=" + url.QueryEscape(string(input))
}

func (c *cascade) Read(ctx context.Context, key string) ([]byte, string, bool, error) {
	status, header, body, err := c.do(ctx, http.MethodGet, c.content("read", key), c.cfg.ReadToken, nil, nil)
	switch {
	case err != nil:
		return nil, "", false, err
	case status == http.StatusNotFound:
		return nil, "", false, nil
	case status != http.StatusOK:
		return nil, "", false, fmt.Errorf("%s: read returned HTTP %d", c.cfg.Name, status)
	}
	tag := header.Get("ETag")
	if tag == "" {
		return nil, "", false, fmt.Errorf("%s: read returned no version, so the content cannot be replaced safely", c.cfg.Name)
	}
	return body, tag, true, nil
}

func (c *cascade) Write(ctx context.Context, key string, data []byte, tag string) (bool, error) {
	header := http.Header{"Content-Type": {"application/octet-stream"}}
	if tag == "" {
		header.Set("If-None-Match", "*")
	} else {
		header.Set("If-Match", tag)
	}
	status, _, _, err := c.do(ctx, http.MethodPut, c.content("write", key), c.cfg.WriteToken, header, data)
	switch {
	case err != nil:
		return false, err
	case status == http.StatusPreconditionFailed:
		return false, nil
	case status != http.StatusOK:
		return false, fmt.Errorf("%s: write returned HTTP %d", c.cfg.Name, status)
	}
	return true, nil
}

// call runs a capability and returns its value, or the error code it failed with. A capability that asks for confirmation answers with a challenge, and the same request is sent once more carrying it.
func (c *cascade) call(ctx context.Context, capability, token string, input map[string]any) (value json.RawMessage, code, message string, _ error) {
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return nil, "", "", err
	}
	request := map[string]any{"input": input, "idempotency_key": hex.EncodeToString(nonce)}
	send := func() (int, []byte, error) {
		body, errMarshal := json.Marshal(request)
		if errMarshal != nil {
			return 0, nil, errMarshal
		}
		status, _, data, errDo := c.do(ctx, http.MethodPost, "/v1/capabilities/"+capability+"/1/call", token, http.Header{"Content-Type": {"application/json"}}, body)
		return status, data, errDo
	}
	status, data, err := send()
	if err != nil {
		return nil, "", "", err
	}
	if status == http.StatusPreconditionRequired {
		var asked struct {
			Error struct {
				Detail struct {
					Challenge string `json:"challenge"`
				} `json:"detail"`
			} `json:"error"`
		}
		if errDecode := json.Unmarshal(data, &asked); errDecode != nil || asked.Error.Detail.Challenge == "" {
			return nil, "", "", fmt.Errorf("%s: %s: asked for confirmation without a challenge", c.cfg.Name, capability)
		}
		request["confirmation"] = asked.Error.Detail.Challenge
		if status, data, err = send(); err != nil {
			return nil, "", "", err
		}
	}
	if status != http.StatusOK {
		return nil, "", "", fmt.Errorf("%s: %s returned HTTP %d", c.cfg.Name, capability, status)
	}
	var reply struct {
		Outcome struct {
			Success json.RawMessage `json:"Success"`
			Error   *struct {
				Code    string `json:"code"`
				Message string `json:"message"`
			} `json:"Error"`
		} `json:"outcome"`
	}
	if errDecode := json.Unmarshal(data, &reply); errDecode != nil {
		return nil, "", "", fmt.Errorf("%s: %s: unreadable reply", c.cfg.Name, capability)
	}
	if failed := reply.Outcome.Error; failed != nil {
		return nil, failed.Code, failed.Message, nil
	}
	if reply.Outcome.Success == nil {
		return nil, "", "", fmt.Errorf("%s: %s: reply has no outcome", c.cfg.Name, capability)
	}
	return reply.Outcome.Success, "", "", nil
}

func (c *cascade) List(ctx context.Context, prefix string) ([]string, error) {
	directory := ""
	if slash := strings.LastIndex(prefix, "/"); slash >= 0 {
		directory = prefix[:slash]
	}
	var keys []string
	pending := []string{directory}
	for len(pending) > 0 {
		at := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		cursor := ""
		for {
			input := map[string]any{"folder": c.cfg.Folder, "path": at, "limit": listPage}
			if cursor != "" {
				input["cursor"] = cursor
			}
			value, code, message, err := c.call(ctx, "folder.children", c.cfg.ListToken, input)
			if err != nil {
				return nil, err
			}
			if code != "" {
				// A directory nothing was ever written to does not exist.
				if strings.Contains(message, "not found") {
					break
				}
				return nil, fmt.Errorf("%s: list %s: %s: %s", c.cfg.Name, at, code, message)
			}
			var page struct {
				Entries []struct {
					Kind string `json:"kind"`
					Path string `json:"path"`
				} `json:"entries"`
				Next string `json:"next_cursor"`
			}
			if errDecode := json.Unmarshal(value, &page); errDecode != nil {
				return nil, fmt.Errorf("%s: list %s: unreadable page", c.cfg.Name, at)
			}
			for _, entry := range page.Entries {
				full := entry.Path
				switch {
				// The node keeps its own bookkeeping under dot names; no key starts with one.
				case strings.HasPrefix(full, ".") || strings.Contains(full, "/."):
				case entry.Kind == "dir":
					if strings.HasPrefix(full+"/", prefix) || strings.HasPrefix(prefix, full+"/") {
						pending = append(pending, full)
					}
				case strings.HasPrefix(full, prefix):
					keys = append(keys, full)
				}
			}
			if page.Next == "" {
				break
			}
			cursor = page.Next
		}
	}
	return keys, nil
}

func (c *cascade) Remove(ctx context.Context, key string) error {
	_, code, message, err := c.call(ctx, "file.remove", c.cfg.WriteToken, map[string]any{"folder": c.cfg.Folder, "path": key})
	if err != nil {
		return err
	}
	if code != "" && !strings.Contains(message, "not found") {
		return fmt.Errorf("%s: remove %s: %s: %s", c.cfg.Name, key, code, message)
	}
	return nil
}
