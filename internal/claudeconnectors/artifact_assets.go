package claudeconnectors

import (
	"fmt"

	"github.com/MoeForge/moego/json"
)

const artifactDeclarationWriteCapability = "claude.artifacts.capabilities.write"

func artifactAssetUploadArgs(input map[string]json.RawMessage) (map[string]any, []artifactFile, error) {
	params, err := artifactAssetUploadParams(input)
	if err != nil {
		return nil, nil, err
	}
	files, err := decodeArtifactFiles(input["files"], true)
	if err != nil {
		return nil, nil, err
	}
	if len(files) == 0 {
		return nil, nil, fmt.Errorf("provide at least one Artifact asset")
	}
	return params, files, nil
}

func artifactAssetUploadParams(input map[string]json.RawMessage) (map[string]any, error) {
	params := make(map[string]any)
	for key, raw := range input {
		switch key {
		case "files":
			continue
		case "slug", "shared_live", "artifact_title":
		default:
			return nil, fmt.Errorf("unsupported Artifact asset argument %q", key)
		}
		value, err := artifactStringArgument(key, raw)
		if err != nil {
			return nil, err
		}
		params[key] = value
	}
	if params["slug"] == nil {
		return nil, fmt.Errorf("Artifact asset upload requires a slug")
	}
	return params, nil
}

func validateArtifactDeclaration(input map[string]json.RawMessage) error {
	if input["base_version"] == nil || input["capabilities"] == nil {
		return fmt.Errorf("Artifact capability declarations require a base version and a capabilities object")
	}
	for key, raw := range input {
		switch key {
		case "capabilities":
			var capabilities map[string]json.RawMessage
			if err := json.Unmarshal(raw, &capabilities); err != nil || capabilities == nil {
				return fmt.Errorf("Artifact capabilities must be an object")
			}
		case "slug", "base_version", "shared_live", "artifact_title":
			if _, err := artifactStringArgument(key, raw); err != nil {
				return err
			}
		default:
			return fmt.Errorf("unsupported Artifact declaration argument %q", key)
		}
	}
	return nil
}
