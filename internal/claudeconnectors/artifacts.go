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

const (
	artifactInspectCapability        = "claude.artifacts.inspect"
	artifactCommentReplyCapability   = "claude.artifacts.comments.reply"
	artifactCommentResolveCapability = "claude.artifacts.comments.resolve"
	artifactCreateContentCapability  = "claude.artifacts.create-content"
	privateArtifactInputSchema       = `{"type":"object","required":["content"],"additionalProperties":false,"properties":{"content":{"type":"string","minLength":1,"description":"HTML content for a new private Artifact"},"title":{"type":"string","description":"Title of the new Artifact"}}}`
)

func artifactBuiltinCapability(name string) string {
	switch name {
	case "list_artifacts", "get_artifact", "read_artifact", "list_files", "read_file":
		return "claude.artifacts.read"
	case "edit_version":
		return "claude.artifacts.edit"
	case "create_from_type":
		return "claude.artifacts.create"
	case "publish_version":
		return artifactCreateContentCapability
	case artifactCreateFilesTool:
		return artifactFilesCreateCapability
	case artifactPublishFilesTool:
		return artifactFilesUpdateCapability
	case artifactImportTool:
		return artifactImportCapability
	case artifactAssetImportTool:
		return artifactAssetImportCapability
	case "copy_file":
		return artifactFileCopyCapability
	case artifactUploadAssetsTool:
		return artifactAssetsUploadCapability
	case artifactCopyAssetsTool:
		return artifactAssetsCopyCapability
	case artifactDeleteAssetTool:
		return artifactAssetsDeleteCapability
	case "declare_capabilities":
		return artifactDeclarationWriteCapability
	default:
		return artifactCollaborationCapability(name)
	}
}

func artifactCollaborationCapability(name string) string {
	switch name {
	case "reply_comment", "reply_shared_comment":
		return artifactCommentReplyCapability
	case "resolve_comment":
		return artifactCommentResolveCapability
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
	if name == "publish_version" {
		if !hasString("content") {
			return fmt.Errorf("creating a private Claude Artifact requires content")
		}
		for field := range arguments {
			if field != "content" && (field != "title" || !hasString("title")) {
				return fmt.Errorf("private Artifact creation accepts only content and an optional title")
			}
		}
		return nil
	}
	if !hasString("slug") {
		if name == "create_from_type" {
			return fmt.Errorf("creating a Claude Artifact requires a template slug")
		}
		return fmt.Errorf("Claude Artifact requires the slug from the selected account's list")
	}
	if name == "declare_capabilities" {
		return validateArtifactDeclaration(arguments)
	}
	if name == "copy_file" {
		return validateArtifactFileCopy(arguments)
	}
	if name == artifactCopyAssetsTool || name == artifactDeleteAssetTool {
		return validateArtifactAssetMutation(name, arguments)
	}
	if name == "edit_version" {
		var edits []json.RawMessage
		if !hasString("base_version") || json.Unmarshal(arguments["edits"], &edits) != nil || len(edits) == 0 {
			return fmt.Errorf("editing an existing Claude Artifact requires a base version and at least one edit")
		}
	}
	return validateArtifactCollaborationCall(name, arguments)
}

func artifactStringArgument(key string, raw json.RawMessage) (string, error) {
	var value string
	if err := json.Unmarshal(raw, &value); err != nil || strings.TrimSpace(value) == "" {
		return "", fmt.Errorf("Claude Artifact argument %q requires a nonempty string", key)
	}
	if key == "shared_live" && value != "users" && value != "org" && value != "public" {
		return "", fmt.Errorf("invalid Claude Artifact sharing scope")
	}
	return value, nil
}
