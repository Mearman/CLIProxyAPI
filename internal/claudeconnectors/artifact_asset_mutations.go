package claudeconnectors

import (
	"fmt"
	"strings"

	"github.com/MoeForge/moego/json"
)

const (
	artifactAssetsCopyCapability   = "claude.artifacts.assets.copy"
	artifactAssetsDeleteCapability = "claude.artifacts.assets.delete"
	artifactCopyAssetsTool         = "copy_asset"
	artifactDeleteAssetTool        = "delete_asset"
)

func validateArtifactAssetMutation(name string, arguments map[string]json.RawMessage) error {
	copyAsset := name == artifactCopyAssetsTool
	for key, raw := range arguments {
		switch key {
		case "slug", "artifact_title", "shared_live":
		case "from", "ids", "paths":
			if !copyAsset {
				return fmt.Errorf("unsupported Artifact asset deletion argument %q", key)
			}
			if key != "from" {
				continue
			}
		case "id":
			if copyAsset {
				return fmt.Errorf("unsupported Artifact asset copy argument %q", key)
			}
		default:
			return fmt.Errorf("unsupported Artifact asset argument %q", key)
		}
		if _, err := artifactStringArgument(key, raw); err != nil {
			return err
		}
	}
	if raw := arguments["shared_live"]; raw != nil && arguments["artifact_title"] == nil {
		audience, _ := artifactStringArgument("shared_live", raw)
		if !copyAsset || audience == "public" {
			return fmt.Errorf("this shared Artifact asset operation requires the current Artifact title")
		}
	}
	if !copyAsset {
		_, err := artifactStringArgument("id", arguments["id"])
		return err
	}

	if _, err := artifactStringArgument("from", arguments["from"]); err != nil {
		return err
	}
	ids, hasIDs := arguments["ids"]
	paths, hasPaths := arguments["paths"]
	if hasIDs == hasPaths {
		return fmt.Errorf("Artifact asset copy requires either asset IDs or source file paths")
	}
	raw := ids
	if hasPaths {
		raw = paths
		encoded, err := json.Marshal(arguments)
		if err != nil || len(encoded) > 800 {
			return fmt.Errorf("Artifact asset copy by path accepts at most 800 argument bytes")
		}
	}
	var selected []string
	if err := json.Unmarshal(raw, &selected); err != nil || len(selected) == 0 || len(selected) > 10 {
		return fmt.Errorf("Artifact asset copy requires 1 to 10 source entries")
	}
	seen := make(map[string]bool, len(selected))
	for _, entry := range selected {
		if strings.TrimSpace(entry) == "" || seen[entry] || (hasPaths && !validArtifactPath(entry)) {
			return fmt.Errorf("Artifact asset copy requires unique valid source entries")
		}
		seen[entry] = true
	}
	return nil
}
