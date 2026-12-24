package api

import (
	"net/http"
	"slices"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

const restrictedKeyContextKey = "restrictedKeyGuard"

// restrictedKeyPosts are the only endpoints beside the model list that a key restricted by client-key-providers may call. Each selects a credential, which is where the restriction on providers applies.
var restrictedKeyPosts = []string{"/v1/chat/completions", "/v1/completions", "/v1/messages", "/v1/messages/count_tokens", "/v1/responses"}

// guardRestrictedKey answers the model list itself for a restricted key and refuses every other endpoint it may not call.
func (s *Server) guardRestrictedKey(c *gin.Context, key string) {
	providers, restricted := coreauth.ClientProviderKeys(s.getConfig(), key)
	if !restricted {
		return
	}
	if c.Request.Method == http.MethodPost && slices.Contains(restrictedKeyPosts, c.FullPath()) {
		return
	}
	if c.Request.Method != http.MethodGet || (c.FullPath() != "/v1/models" && c.FullPath() != "/v1/models/*model") {
		c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "this key is restricted to the model list and text generation"})
		return
	}
	reg := registry.GetGlobalRegistry()
	wanted := strings.TrimPrefix(c.Param("model"), "/")
	models := make([]map[string]any, 0)
	for _, model := range reg.GetAvailableModels("openai") {
		id, _ := model["id"].(string)
		if !slices.ContainsFunc(reg.GetModelProviders(id), func(provider string) bool { return providers[provider] }) {
			continue
		}
		if wanted != "" && id == wanted {
			c.AbortWithStatusJSON(http.StatusOK, model)
			return
		}
		models = append(models, model)
	}
	switch {
	case wanted != "":
		c.AbortWithStatusJSON(http.StatusNotFound, gin.H{"error": "model not found"})
	case len(models) == 0:
		// An empty list reads as a healthy server with nothing on it, so a route that is down is an error.
		c.AbortWithStatusJSON(http.StatusServiceUnavailable, gin.H{"error": "no provider of this key is serving a model"})
	default:
		c.AbortWithStatusJSON(http.StatusOK, gin.H{"object": "list", "data": models})
	}
}
