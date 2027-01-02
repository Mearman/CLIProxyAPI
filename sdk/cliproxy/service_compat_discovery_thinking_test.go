package cliproxy

import (
	"strings"
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/thinking"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/config"
)

// Nothing is declared for a discovered model, so a request to turn reasoning off must reach its server rather than become the lowest level.
func TestDiscoveredModelKeepsReasoningEffortNone(t *testing.T) {
	s := &Service{}
	s.compatDiscovered.set("route", []string{"served"})
	models := s.openAICompatModels(&config.OpenAICompatibility{Name: "route", DiscoverModels: true})
	if len(models) != 1 {
		t.Fatalf("models = %v", models)
	}
	for _, effort := range []string{"none", "low"} {
		body := []byte(`{"model":"served","reasoning_effort":"` + effort + `"}`)
		out, err := thinking.ApplyThinkingWithModelInfo(body, body, "served", "openai", "openai", "route", models[0])
		if err != nil {
			t.Fatalf("%s: %v", effort, err)
		}
		if !strings.Contains(string(out), `"reasoning_effort":"`+effort+`"`) {
			t.Errorf("reasoning_effort %q was sent on as %s", effort, out)
		}
	}
}
