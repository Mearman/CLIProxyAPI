package management

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/MoeForge/moego/json"
	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
)

func TestGetModelCatalogStatusListsEveryCatalog(t *testing.T) {
	gin.SetMode(gin.TestMode)
	recorder := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(recorder)
	(&Handler{}).GetModelCatalogStatus(ctx)

	var got struct {
		Degraded *bool                            `json:"catalogs_degraded"`
		Catalogs map[string]registry.CatalogState `json:"catalogs"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if recorder.Code != http.StatusOK || got.Degraded == nil {
		t.Fatalf("status %d, body %s", recorder.Code, recorder.Body.String())
	}
	for _, name := range []string{"models", "codex", "devin"} {
		if got.Catalogs[name].Origin == "" {
			t.Fatalf("catalog %s missing from %s", name, recorder.Body.String())
		}
	}
}
