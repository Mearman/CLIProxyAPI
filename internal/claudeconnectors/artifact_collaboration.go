package claudeconnectors

import (
	"fmt"
	"slices"
	"strings"

	"github.com/MoeForge/moego/json"
)

func validateArtifactCollaborationCall(name string, arguments map[string]json.RawMessage) error {
	allowed := []string{"slug", "thread"}
	switch artifactCollaborationCapability(name) {
	case artifactCommentReplyCapability:
		allowed = append(allowed, "text", "continues_reply_id")
		if arguments["text"] == nil {
			return fmt.Errorf("Claude Artifact replies require text")
		}
	case artifactCommentResolveCapability:
	default:
		return nil
	}
	if name == "reply_shared_comment" || name == "resolve_comment" {
		allowed = append(allowed, "shared_live")
	}
	if arguments["thread"] == nil {
		return fmt.Errorf("Claude Artifact comment operations require a thread")
	}
	for field, raw := range arguments {
		if !slices.Contains(allowed, field) {
			return fmt.Errorf("unsupported Claude Artifact collaboration argument %q", field)
		}
		var value string
		if json.Unmarshal(raw, &value) != nil || strings.TrimSpace(value) == "" {
			return fmt.Errorf("Claude Artifact collaboration argument %q requires a nonempty string", field)
		}
		if field == "text" && len(value) > 4096 {
			return fmt.Errorf("Claude Artifact replies require text of at most 4096 bytes")
		}
		if field == "shared_live" && !slices.Contains([]string{"users", "org", "public", "others"}, value) {
			return fmt.Errorf("unknown Claude Artifact sharing scope")
		}
	}
	return nil
}
