package claudeconnectors

import (
	"testing"

	"github.com/MoeForge/moego/json"
)

func TestArtifactCopyArgumentBoundaries(t *testing.T) {
	const copyTool = "copy_file"
	var input map[string]json.RawMessage
	if err := json.Unmarshal([]byte(`{"slug":"target","base_version":"v1","from_slug":"source","from_path":"site.css","as":"copied.css"}`), &input); err != nil {
		t.Fatal(err)
	}
	if err := validateArtifactCall(copyTool, input); err != nil {
		t.Fatalf("ordinary copy failed: %v", err)
	}
	for field, value := range map[string]json.RawMessage{
		"shared_live": json.RawMessage(`"external"`),
		"more_files":  json.RawMessage(`[{"from_path":"other.css","as":"copied.css"}]`),
		"as":          json.RawMessage(`"../copied.css"`),
	} {
		previous, exists := input[field]
		input[field] = value
		if err := validateArtifactCall(copyTool, input); err == nil {
			t.Fatalf("Artifact copy accepted invalid %s", field)
		}
		if exists {
			input[field] = previous
		} else {
			delete(input, field)
		}
	}
}
