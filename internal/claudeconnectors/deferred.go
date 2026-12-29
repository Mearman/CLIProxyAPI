package claudeconnectors

import (
	"github.com/router-for-me/CLIProxyAPI/v8/internal/mcpgateway"
	log "github.com/sirupsen/logrus"
)

const (
	// InjectedToolBudgetTokens is the most tool definitions the proxy puts in a request's context up front. A granted account can list hundreds of connector tools, so a grant without a bound put a one-word prompt past a million tokens. Over the bound the tools are sent with defer_loading, which keeps their definitions out of the context until the model finds them with the API's tool search.
	InjectedToolBudgetTokens = 16000
	// ToolSearchType and ToolSearchName are the API's own tool search tool, which searches deferred tools by name, description and arguments. It needs no beta header (https://platform.claude.com/docs/en/agents-and-tools/tool-use/tool-search-tool).
	ToolSearchType = "tool_search_tool_bm25_20251119"
	ToolSearchName = "tool_search_tool_bm25"

	// bytesPerToken is a deliberately low estimate for JSON schema text, so the budget errs towards deferring.
	bytesPerToken     = 3
	toolOverheadBytes = 48
)

// deferredToolByteLimit bounds the definitions sent for deferral. They are not counted as context, but every request carries them in full (the API searches them server-side) and the API allows at most 10,000 deferred tools and a bounded request body, so the surplus is dropped.
var deferredToolByteLimit = 8 << 20

func estimateToolTokens(tool mcpgateway.Tool) int {
	return (len(tool.Name)+len(tool.Description)+len(tool.InputSchema)+toolOverheadBytes)/bytesPerToken + 1
}

// fitToBudget says whether the tools fit InjectedToolBudgetTokens as ordinary tools. Over it they are deferred, and tools past deferredToolByteLimit are dropped and logged, so a request can never carry more than the bound however many tools are granted.
func fitToBudget(tools []mcpgateway.BoundTool) (kept []mcpgateway.BoundTool, deferred bool) {
	tokens, bytes := 0, 0
	for _, entry := range tools {
		tokens += estimateToolTokens(entry.Tool)
	}
	if tokens <= InjectedToolBudgetTokens {
		return tools, false
	}
	for i, entry := range tools {
		bytes += len(entry.Name) + len(entry.Description) + len(entry.InputSchema) + toolOverheadBytes
		if bytes > deferredToolByteLimit {
			log.Warnf("claude connectors: %d of %d tools (about %d tokens) are deferred; the %d past the %d byte limit are not offered", i, len(tools), tokens, len(tools)-i, deferredToolByteLimit)
			return tools[:i], true
		}
	}
	log.Debugf("claude connectors: %d tools (about %d tokens) are over the %d token budget and are sent deferred", len(tools), tokens, InjectedToolBudgetTokens)
	return tools, true
}
