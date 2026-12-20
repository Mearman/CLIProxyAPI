package claudeconnectors

import (
	"fmt"
	"strings"

	"github.com/MoeForge/moego/json"
)

const artifactFileCopyCapability = "claude.artifacts.files.copy"

func validateArtifactFileCopy(arguments map[string]json.RawMessage) error {
	encoded, err := json.Marshal(arguments)
	if err != nil || len(encoded) > 800 {
		return fmt.Errorf("Claude Artifact file copy arguments exceed 800 bytes")
	}
	for _, field := range []string{"base_version", "from_slug"} {
		var value string
		if json.Unmarshal(arguments[field], &value) != nil || strings.TrimSpace(value) == "" {
			return fmt.Errorf("Claude Artifact file copy requires %s", field)
		}
	}
	paths := make(map[string]bool)
	validatePair := func(input map[string]json.RawMessage) error {
		var from, destination string
		if json.Unmarshal(input["from_path"], &from) != nil || json.Unmarshal(input["as"], &destination) != nil ||
			!validArtifactPath(from) || !validArtifactPath(destination) || paths[destination] {
			return fmt.Errorf("Claude Artifact copy requires valid source paths and distinct destinations")
		}
		paths[destination] = true
		return nil
	}
	if err := validatePair(arguments); err != nil {
		return err
	}
	for field, raw := range arguments {
		switch field {
		case "slug", "base_version", "from_slug", "from_path", "as":
		case "artifact_title", "shared_live":
			if _, err := artifactStringArgument(field, raw); err != nil {
				return err
			}
		case "more_files":
			var more []map[string]json.RawMessage
			if json.Unmarshal(raw, &more) != nil || more == nil || len(more) > 5 {
				return fmt.Errorf("Claude Artifact copy accepts at most five additional files")
			}
			for _, pair := range more {
				if len(pair) != 2 {
					return fmt.Errorf("additional Claude Artifact copies accept only source and destination paths")
				}
				if err := validatePair(pair); err != nil {
					return err
				}
			}
		default:
			return fmt.Errorf("unsupported Claude Artifact copy argument %q", field)
		}
	}
	return nil
}
