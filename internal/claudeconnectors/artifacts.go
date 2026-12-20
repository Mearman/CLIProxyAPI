package claudeconnectors

import (
	"crypto/sha256"
	"fmt"
	"strings"

	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func artifactIdentity(auth *coreauth.Auth, token string) [32]byte {
	account, _ := auth.Metadata["account_uuid"].(string)
	organization, _ := auth.Metadata["organization_uuid"].(string)
	if account != "" && organization != "" {
		return sha256.Sum256([]byte("account\x00" + account + "\x00" + organization))
	}
	return sha256.Sum256([]byte("token\x00" + token))
}

const artifactInspectCapability = "claude.artifacts.inspect"

func artifactBuiltinCapability(name string) string {
	switch name {
	case "list_artifacts", "get_artifact", "read_artifact", "list_files", "read_file":
		return "claude.artifacts.read"
	case "edit_version":
		return "claude.artifacts.edit"
	case "create_from_type":
		return "claude.artifacts.create"
	default:
		return ""
	}
}

func artifactInspectTool(entry tool) bool {
	return entry.Name != "" && artifactBuiltinCapability(entry.Name) == "" && artifactReadOnlyHint(entry.Annotations)
}

func artifactReadOnlyHint(raw json.RawMessage) bool {
	annotations := ojson.ParseBytes(raw)
	readOnly := annotations.Get("readOnlyHint")
	destructive := annotations.Get("destructiveHint")
	return readOnly.Type == ojson.True && (!destructive.Exists() || destructive.Type == ojson.False)
}

func validateArtifactCall(name string, arguments map[string]json.RawMessage) error {
	if name == "list_artifacts" {
		return nil
	}
	hasString := func(key string) bool {
		var value string
		return json.Unmarshal(arguments[key], &value) == nil && strings.TrimSpace(value) != ""
	}
	if !hasString("slug") {
		if name == "create_from_type" {
			return fmt.Errorf("creating a Claude Artifact requires a template slug")
		}
		return fmt.Errorf("Claude Artifact requires the slug from the selected account's list")
	}
	if name == "edit_version" {
		var edits []json.RawMessage
		if !hasString("base_version") || json.Unmarshal(arguments["edits"], &edits) != nil || len(edits) == 0 {
			return fmt.Errorf("editing an existing Claude Artifact requires a base version and at least one edit")
		}
	}
	return nil
}
