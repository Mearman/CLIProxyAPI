package management

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/store"
)

func TestFleetEndpointsWithoutAnObjectStoreAndBounds(t *testing.T) {
	gin.SetMode(gin.TestMode)
	h := &Handler{}
	engine := gin.New()
	engine.GET("/instances", h.GetFleetInstances)
	engine.GET("/activity", h.GetFleetActivity)
	engine.GET("/logs", h.GetFleetLogs)

	for target, want := range map[string]int{
		"/instances":            http.StatusOK,
		"/activity?since=7d":    http.StatusOK,
		"/logs?host=all":        http.StatusOK,
		"/activity?since=8d":    http.StatusBadRequest,
		"/activity?since=-1h":   http.StatusBadRequest,
		"/activity?host=a%2Fb":  http.StatusBadRequest,
		"/logs?limit=0":         http.StatusBadRequest,
		"/logs?limit=5001":      http.StatusBadRequest,
		"/logs?since=yesterday": http.StatusBadRequest,
	} {
		recorder := httptest.NewRecorder()
		engine.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, target, nil))
		if recorder.Code != want {
			t.Errorf("%s = %d, want %d: %s", target, recorder.Code, want, recorder.Body)
		}
		if want == http.StatusOK && !strings.Contains(recorder.Body.String(), `"configured":false`) {
			t.Errorf("%s = %s", target, recorder.Body)
		}
	}
}

// The handlers find the store by a type assertion, so a drifting signature would silently report no object store.
var _ fleetStore = (*store.ObjectTokenStore)(nil)
