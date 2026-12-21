package claudeconnectors

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/MoeForge/moego/json"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/mcpgateway"
	log "github.com/sirupsen/logrus"
)

const (
	// InjectedToolBudgetTokens is the most the proxy adds to one Messages request as tool definitions. A granted account can list hundreds of connector tools, so a grant without a bound put a one-word prompt past a million tokens; over the bound the tools are offered through SearchToolName and CallToolName instead and the request carries only those two.
	InjectedToolBudgetTokens = 16000
	// SearchToolName finds granted connector tools by what they do and returns their definitions.
	SearchToolName = "cliproxy_connector_search"
	// CallToolName runs a tool that SearchToolName returned.
	CallToolName = "cliproxy_connector_call"

	// bytesPerToken is a deliberately low estimate for JSON schema text, so the budget errs towards deferring.
	bytesPerToken        = 3
	toolOverheadBytes    = 48
	searchDefaultLimit   = 10
	searchMaxLimit       = 25
	searchDescriptionMax = 300
	searchResultMaxBytes = 24 << 10
)

var (
	searchSchema = json.RawMessage(`{"type":"object","properties":{"query":{"type":"string","description":"Words describing what the tool should do, for example: search email threads"},"limit":{"type":"integer","description":"How many tools to return, 10 by default and 25 at most"}},"required":["query"]}`)
	callSchema   = json.RawMessage(`{"type":"object","properties":{"name":{"type":"string","description":"The name of a tool returned by ` + SearchToolName + `"},"arguments":{"type":"object","description":"The arguments in that tool's input_schema"}},"required":["name"]}`)
)

func estimateToolTokens(tool mcpgateway.Tool) int {
	return (len(tool.Name)+len(tool.Description)+len(tool.InputSchema)+toolOverheadBytes)/bytesPerToken + 1
}

// fitToBudget returns the tools as they are while their definitions fit InjectedToolBudgetTokens, and otherwise the search and call tools over them, so a request never carries more than the budget however many tools the granted accounts list.
func fitToBudget(tools []mcpgateway.BoundTool) []mcpgateway.BoundTool {
	total := 0
	for _, entry := range tools {
		total += estimateToolTokens(entry.Tool)
	}
	if total <= InjectedToolBudgetTokens {
		return tools
	}
	log.Infof("claude connectors: %d tools (about %d tokens) are over the %d token budget, offering %s and %s instead", len(tools), total, InjectedToolBudgetTokens, SearchToolName, CallToolName)
	return deferredTools(tools)
}

func deferredTools(tools []mcpgateway.BoundTool) []mcpgateway.BoundTool {
	authorized := func() bool {
		return slices.ContainsFunc(tools, func(entry mcpgateway.BoundTool) bool { return entry.Authorized() })
	}
	return []mcpgateway.BoundTool{
		{
			Tool: mcpgateway.Tool{
				Name:        SearchToolName,
				Description: "Finds tools of the connected accounts (mail, calendar, documents and similar) that match a description and returns their names and input schemas. Run the one you need with " + CallToolName + ".",
				InputSchema: searchSchema,
			},
			Authorized: authorized,
			Call: func(_ context.Context, args map[string]json.RawMessage) (json.RawMessage, error) {
				var query string
				var limit int
				if raw, ok := args["query"]; ok && json.Unmarshal(raw, &query) != nil {
					return nil, fmt.Errorf("query must be a string")
				}
				if raw, ok := args["limit"]; ok && json.Unmarshal(raw, &limit) != nil {
					return nil, fmt.Errorf("limit must be an integer")
				}
				return textResult(searchTools(tools, query, limit)), nil
			},
		},
		{
			Tool: mcpgateway.Tool{
				Name:        CallToolName,
				Description: "Runs a connector tool found with " + SearchToolName + ", with the arguments its input schema describes.",
				InputSchema: callSchema,
			},
			Authorized: authorized,
			Call: func(ctx context.Context, args map[string]json.RawMessage) (json.RawMessage, error) {
				var name string
				if json.Unmarshal(args["name"], &name) != nil || name == "" {
					return nil, fmt.Errorf("name must be the name of a tool returned by %s", SearchToolName)
				}
				var arguments map[string]json.RawMessage
				if raw, ok := args["arguments"]; ok && json.Unmarshal(raw, &arguments) != nil {
					return nil, fmt.Errorf("arguments must be an object")
				}
				for _, entry := range tools {
					if entry.Name == name && entry.Authorized() {
						return entry.Call(ctx, arguments)
					}
				}
				return nil, fmt.Errorf("%s is not a granted tool; find one with %s", name, SearchToolName)
			},
		},
	}
}

// searchTools ranks the authorized tools by how many query words appear in their name (twice the weight) and description, and returns the best few as a JSON array within searchResultMaxBytes, so a search result cannot grow past what a request can carry either.
func searchTools(tools []mcpgateway.BoundTool, query string, limit int) string {
	if limit <= 0 {
		limit = searchDefaultLimit
	}
	limit = min(limit, searchMaxLimit)
	words := strings.Fields(strings.ToLower(query))
	type hit struct {
		tool  mcpgateway.BoundTool
		score int
	}
	var hits []hit
	for _, entry := range tools {
		if !entry.Authorized() {
			continue
		}
		name, description := strings.ToLower(entry.Name), strings.ToLower(entry.Description)
		score := 0
		for _, word := range words {
			if strings.Contains(name, word) {
				score += 2
			}
			if strings.Contains(description, word) {
				score++
			}
		}
		if score > 0 || len(words) == 0 {
			hits = append(hits, hit{entry, score})
		}
	}
	sort.SliceStable(hits, func(i, j int) bool {
		if hits[i].score != hits[j].score {
			return hits[i].score > hits[j].score
		}
		return hits[i].tool.Name < hits[j].tool.Name
	})
	type result struct {
		Name        string          `json:"name"`
		Description string          `json:"description"`
		InputSchema json.RawMessage `json:"input_schema"`
	}
	var out []result
	size := 2
	for _, found := range hits[:min(len(hits), limit)] {
		item := result{Name: found.tool.Name, Description: truncate(found.tool.Description, searchDescriptionMax), InputSchema: found.tool.InputSchema}
		encoded, _ := json.Marshal(item)
		if size+len(encoded)+1 > searchResultMaxBytes && len(out) > 0 {
			break
		}
		out = append(out, item)
		size += len(encoded) + 1
	}
	if len(out) == 0 {
		return "[]"
	}
	encoded, _ := json.Marshal(out)
	return string(encoded)
}

func truncate(text string, runes int) string {
	if utf8.RuneCountInString(text) <= runes {
		return text
	}
	return string([]rune(text)[:runes]) + "..."
}

func textResult(text string) json.RawMessage {
	return marshal(map[string]any{"content": []any{map[string]any{"type": "text", "text": text}}})
}
