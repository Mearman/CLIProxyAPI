package claudecatalog

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
)

const (
	// CatalogMaxAge is how long a discovered Claude /v1/models snapshot remains active.
	CatalogMaxAge = 6 * time.Hour
	// DefaultModelsBaseURL is the default Anthropic API base URL used for /v1/models discovery.
	DefaultModelsBaseURL   = "https://api.anthropic.com"
	modelsAnthropicVersion = "2023-06-01"
	modelsAnthropicBeta    = "oauth-2025-04-20"
	modelsUserAgent        = "claude-code/2.1.354 (sdk-cli)"
	maxModelsResponseBytes = 4 << 20
	maxModelsErrorBytes    = 4 << 10
	maxModelsPages         = 5
)

var claudeEffortLevelOrder = []string{"low", "medium", "high", "xhigh", "max"}

// HTTPError records a non-2xx response returned by Anthropic's /v1/models endpoint.
type HTTPError struct {
	Code int
	Body string
}

func (e HTTPError) Error() string {
	if e.Body == "" {
		return fmt.Sprintf("claude models HTTP %d", e.Code)
	}
	return fmt.Sprintf("claude models HTTP %d: %s", e.Code, e.Body)
}

// Catalog is an immutable per-credential snapshot of models discovered from /v1/models.
type Catalog struct {
	models      []*registry.ModelInfo
	modelSet    map[string]struct{}
	cvpEntitled bool
	denied      bool
	fetchedAt   time.Time
}

// NewCatalog builds an immutable Catalog snapshot from discovered model entries.
func NewCatalog(models []*registry.ModelInfo, cvpEntitled bool, fetchedAt time.Time) *Catalog {
	cloned := make([]*registry.ModelInfo, 0, len(models))
	modelSet := make(map[string]struct{}, len(models))
	for _, m := range models {
		if m == nil {
			continue
		}
		id := strings.TrimSpace(m.ID)
		if id == "" {
			continue
		}
		copyModel := cloneCatalogModelInfo(m)
		copyModel.ID = id
		key := strings.ToLower(id)
		if _, exists := modelSet[key]; exists {
			continue
		}
		modelSet[key] = struct{}{}
		cloned = append(cloned, copyModel)
		if IsMythosModelID(id) {
			cvpEntitled = true
		}
	}
	return &Catalog{
		models:      cloned,
		modelSet:    modelSet,
		cvpEntitled: cvpEntitled,
		fetchedAt:   fetchedAt,
	}
}

// NewDeniedCatalog records an authoritative 401/403 denial from /v1/models without disabling the auth.
func NewDeniedCatalog(fetchedAt time.Time) *Catalog {
	return &Catalog{
		denied:    true,
		fetchedAt: fetchedAt,
	}
}

// Active returns c when it has not passed CatalogMaxAge relative to now, otherwise nil.
func (c *Catalog) Active(now time.Time) *Catalog {
	if c == nil || c.fetchedAt.IsZero() || !now.Before(c.fetchedAt.Add(CatalogMaxAge)) {
		return nil
	}
	return c
}

// ExpiresAt returns when this snapshot stops being active.
func (c *Catalog) ExpiresAt() time.Time {
	if c == nil || c.fetchedAt.IsZero() {
		return time.Time{}
	}
	return c.fetchedAt.Add(CatalogMaxAge)
}

// FetchedAt returns when this snapshot was fetched.
func (c *Catalog) FetchedAt() time.Time {
	if c == nil {
		return time.Time{}
	}
	return c.fetchedAt
}

// Denied reports whether /v1/models returned an authoritative 401/403 denial.
func (c *Catalog) Denied() bool {
	return c != nil && c.denied
}

// CVPEntitled reports whether the account's /v1/models response includes Mythos/CVP models.
func (c *Catalog) CVPEntitled() bool {
	return c != nil && !c.denied && c.cvpEntitled
}

// Models returns deep clones of the discovered models.
func (c *Catalog) Models() []*registry.ModelInfo {
	if c == nil || len(c.models) == 0 {
		return nil
	}
	out := make([]*registry.ModelInfo, 0, len(c.models))
	for _, m := range c.models {
		out = append(out, cloneCatalogModelInfo(m))
	}
	return out
}

// HasModel reports whether id is present in the snapshot (case-insensitive).
func (c *Catalog) HasModel(id string) bool {
	if c == nil || c.denied || len(c.modelSet) == 0 {
		return false
	}
	_, ok := c.modelSet[strings.ToLower(strings.TrimSpace(id))]
	return ok
}

// SameModels reports whether c and other advertise the same entitlement and model metadata.
func (c *Catalog) SameModels(other *Catalog) bool {
	if c == nil && other == nil {
		return true
	}
	if c == nil || other == nil {
		return false
	}
	if c.denied != other.denied || c.cvpEntitled != other.cvpEntitled || len(c.models) != len(other.models) {
		return false
	}
	left := sortedCatalogModels(c.models)
	right := sortedCatalogModels(other.models)
	for i := range left {
		if !sameCatalogModelInfo(left[i], right[i]) {
			return false
		}
	}
	return true
}

// IsMythosModelID reports whether id refers to a Claude Mythos model, ignoring
// optional provider prefixes and thinking suffixes.
func IsMythosModelID(id string) bool {
	trimmed := strings.TrimSpace(id)
	if lastOpen := strings.LastIndexByte(trimmed, '('); lastOpen >= 0 && strings.HasSuffix(trimmed, ")") {
		trimmed = strings.TrimSpace(trimmed[:lastOpen])
	}
	lower := strings.ToLower(trimmed)
	if slash := strings.LastIndexByte(lower, '/'); slash >= 0 {
		lower = lower[slash+1:]
	}
	return strings.HasPrefix(lower, "claude-mythos") || strings.HasPrefix(lower, "mythos-")
}

type anthropicModelsResponse struct {
	Data    []anthropicModelEntry `json:"data"`
	HasMore bool                  `json:"has_more"`
	LastID  string                `json:"last_id"`
}

type anthropicCapabilityFlag struct {
	Supported bool `json:"supported"`
}

type anthropicModelEntry struct {
	ID             string `json:"id"`
	CreatedAt      string `json:"created_at"`
	DisplayName    string `json:"display_name"`
	Line           string `json:"line"`
	MaxInputTokens int    `json:"max_input_tokens"`
	MaxTokens      int    `json:"max_tokens"`
	Capabilities   struct {
		ImageInput anthropicCapabilityFlag `json:"image_input"`
		Effort     struct {
			Supported bool                    `json:"supported"`
			Low       anthropicCapabilityFlag `json:"low"`
			Medium    anthropicCapabilityFlag `json:"medium"`
			High      anthropicCapabilityFlag `json:"high"`
			XHigh     anthropicCapabilityFlag `json:"xhigh"`
			Max       anthropicCapabilityFlag `json:"max"`
		} `json:"effort"`
		ServerTools struct {
			WebSearch anthropicCapabilityFlag `json:"web_search"`
		} `json:"server_tools"`
		Thinking struct {
			Supported bool `json:"supported"`
			Types     struct {
				Adaptive anthropicCapabilityFlag `json:"adaptive"`
				Disabled anthropicCapabilityFlag `json:"disabled"`
			} `json:"types"`
		} `json:"thinking"`
	} `json:"capabilities"`
}

// FetchCatalog queries Anthropic's paginated GET /v1/models endpoint for one OAuth credential.
func FetchCatalog(ctx context.Context, client *http.Client, baseURL, accessToken string, now time.Time) (*Catalog, error) {
	if client == nil {
		client = http.DefaultClient
	}
	base := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if base == "" {
		base = DefaultModelsBaseURL
	}
	models := make([]*registry.ModelInfo, 0, 24)
	cvpEntitled := false
	afterID := ""
	for range maxModelsPages {
		endpoint := base + "/v1/models?limit=100"
		if afterID != "" {
			endpoint += "&after_id=" + url.QueryEscape(afterID)
		}
		req, errReq := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if errReq != nil {
			return nil, fmt.Errorf("build claude models request: %w", errReq)
		}
		req.Header.Set("Authorization", "Bearer "+accessToken)
		req.Header.Set("Anthropic-Version", modelsAnthropicVersion)
		req.Header.Set("Anthropic-Beta", modelsAnthropicBeta)
		req.Header.Set("User-Agent", modelsUserAgent)
		req.Header.Set("Accept", "application/json")

		resp, errDo := client.Do(req)
		if errDo != nil {
			return nil, errDo
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			errBody, _ := io.ReadAll(io.LimitReader(resp.Body, maxModelsErrorBytes))
			_ = resp.Body.Close()
			return nil, HTTPError{Code: resp.StatusCode, Body: strings.TrimSpace(string(errBody))}
		}
		body, errRead := io.ReadAll(io.LimitReader(resp.Body, maxModelsResponseBytes+1))
		_ = resp.Body.Close()
		if errRead != nil {
			return nil, fmt.Errorf("read claude models response: %w", errRead)
		}
		if len(body) > maxModelsResponseBytes {
			return nil, fmt.Errorf("claude models response exceeded %d bytes", maxModelsResponseBytes)
		}

		var page anthropicModelsResponse
		if errUnmarshal := json.Unmarshal(body, &page); errUnmarshal != nil {
			return nil, fmt.Errorf("decode claude models response: %w", errUnmarshal)
		}
		for _, entry := range page.Data {
			id := strings.TrimSpace(entry.ID)
			if id == "" {
				continue
			}
			if strings.EqualFold(strings.TrimSpace(entry.Line), "mythos") || IsMythosModelID(id) {
				cvpEntitled = true
			}
			models = append(models, modelInfoFromAnthropicEntry(entry))
		}
		if !page.HasMore || strings.TrimSpace(page.LastID) == "" {
			break
		}
		afterID = strings.TrimSpace(page.LastID)
	}
	return NewCatalog(models, cvpEntitled, now), nil
}

func modelInfoFromAnthropicEntry(entry anthropicModelEntry) *registry.ModelInfo {
	id := strings.TrimSpace(entry.ID)
	displayName := strings.TrimSpace(entry.DisplayName)
	if displayName == "" {
		displayName = id
	}
	var created int64
	if rawCreated := strings.TrimSpace(entry.CreatedAt); rawCreated != "" {
		if ts, errParse := time.Parse(time.RFC3339, rawCreated); errParse == nil {
			created = ts.Unix()
		}
	}
	inputModalities := []string{"text"}
	if entry.Capabilities.ImageInput.Supported {
		inputModalities = append(inputModalities, "image")
	}
	info := &registry.ModelInfo{
		ID:                        id,
		Object:                    "model",
		Created:                   created,
		OwnedBy:                   "anthropic",
		Type:                      "claude",
		DisplayName:               displayName,
		ContextLength:             entry.MaxInputTokens,
		MaxCompletionTokens:       entry.MaxTokens,
		SupportedInputModalities:  inputModalities,
		SupportedOutputModalities: []string{"text"},
	}
	if entry.Capabilities.Thinking.Supported {
		thinking := &registry.ThinkingSupport{
			ZeroAllowed:    entry.Capabilities.Thinking.Types.Disabled.Supported,
			DynamicAllowed: entry.Capabilities.Thinking.Types.Adaptive.Supported,
		}
		if entry.Capabilities.Effort.Supported {
			levels := make([]string, 0, len(claudeEffortLevelOrder))
			flags := map[string]bool{
				"low":    entry.Capabilities.Effort.Low.Supported,
				"medium": entry.Capabilities.Effort.Medium.Supported,
				"high":   entry.Capabilities.Effort.High.Supported,
				"xhigh":  entry.Capabilities.Effort.XHigh.Supported,
				"max":    entry.Capabilities.Effort.Max.Supported,
			}
			for _, level := range claudeEffortLevelOrder {
				if flags[level] {
					levels = append(levels, level)
				}
			}
			if len(levels) > 0 {
				thinking.Levels = levels
			}
		}
		info.Thinking = thinking
	}
	if entry.Capabilities.ServerTools.WebSearch.Supported {
		supported := true
		info.NativeCapabilities = &registry.NativeCapabilities{WebSearch: &supported}
	}
	return info
}

func cloneCatalogModelInfo(model *registry.ModelInfo) *registry.ModelInfo {
	if model == nil {
		return nil
	}
	copyModel := *model
	copyModel.SupportedInputModalities = slices.Clone(model.SupportedInputModalities)
	copyModel.SupportedOutputModalities = slices.Clone(model.SupportedOutputModalities)
	if model.Thinking != nil {
		copyThinking := *model.Thinking
		copyThinking.Levels = slices.Clone(model.Thinking.Levels)
		copyThinking.Modes = slices.Clone(model.Thinking.Modes)
		copyModel.Thinking = &copyThinking
	}
	if model.NativeCapabilities != nil {
		copyCaps := *model.NativeCapabilities
		if model.NativeCapabilities.WebSearch != nil {
			v := *model.NativeCapabilities.WebSearch
			copyCaps.WebSearch = &v
		}
		if model.NativeCapabilities.ToolSearch != nil {
			v := *model.NativeCapabilities.ToolSearch
			copyCaps.ToolSearch = &v
		}
		copyModel.NativeCapabilities = &copyCaps
	}
	return &copyModel
}

func sortedCatalogModels(models []*registry.ModelInfo) []*registry.ModelInfo {
	out := make([]*registry.ModelInfo, len(models))
	copy(out, models)
	sort.Slice(out, func(i, j int) bool {
		return strings.ToLower(out[i].ID) < strings.ToLower(out[j].ID)
	})
	return out
}

func sameCatalogModelInfo(a, b *registry.ModelInfo) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	if a.ID != b.ID ||
		a.DisplayName != b.DisplayName ||
		a.Created != b.Created ||
		a.ContextLength != b.ContextLength ||
		a.MaxCompletionTokens != b.MaxCompletionTokens ||
		!slices.Equal(a.SupportedInputModalities, b.SupportedInputModalities) ||
		!slices.Equal(a.SupportedOutputModalities, b.SupportedOutputModalities) {
		return false
	}
	if (a.Thinking == nil) != (b.Thinking == nil) {
		return false
	}
	if a.Thinking != nil {
		if a.Thinking.ZeroAllowed != b.Thinking.ZeroAllowed ||
			a.Thinking.DynamicAllowed != b.Thinking.DynamicAllowed ||
			!slices.Equal(a.Thinking.Levels, b.Thinking.Levels) {
			return false
		}
	}
	aWS := a.NativeCapabilities != nil && a.NativeCapabilities.WebSearch != nil && *a.NativeCapabilities.WebSearch
	bWS := b.NativeCapabilities != nil && b.NativeCapabilities.WebSearch != nil && *b.NativeCapabilities.WebSearch
	return aWS == bWS
}
