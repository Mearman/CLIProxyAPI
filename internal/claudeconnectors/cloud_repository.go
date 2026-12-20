package claudeconnectors

import (
	"fmt"

	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/regexp"
)

const cloudRepositoryCapability = "claude.cloud.sessions.create_from_repository"

var (
	cloudRepositoryPattern = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})/[A-Za-z0-9_.-]{1,100}$`)
	cloudRevisionPattern   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,199}$`)
)

var cloudRepositoryLaunchSchema = json.RawMessage(
	`{"type":"object","additionalProperties":false,"required":["environment_id","title","text","repository"],"properties":{"environment_id":{"type":"string"},"title":{"type":"string","minLength":1,"maxLength":256},"text":{"type":"string","minLength":1,"maxLength":262144},"model":{"type":"string","maxLength":128},"repository":{"type":"string","maxLength":140,"description":"GitHub repository as owner/name. The worker clones it with the selected Claude account's own GitHub authorisation and no branch is pushed."},"revision":{"type":"string","maxLength":200,"description":"Branch, tag or commit to check out. Defaults to the repository's default branch."}}}`)

// cloudRepositorySource builds the provider's git_repository source for a GitHub repository. The launch requests no push outcome, and access to the repository is decided at the provider by the selected account's own GitHub authorisation.
func cloudRepositorySource(args map[string]json.RawMessage) (map[string]any, error) {
	var repository string
	if json.Unmarshal(args["repository"], &repository) != nil || !cloudRepositoryPattern.MatchString(repository) {
		return nil, fmt.Errorf("Claude cloud requires a GitHub repository as owner/name")
	}
	source := map[string]any{"type": "git_repository", "url": "https://github.com/" + repository}
	if raw, ok := args["revision"]; ok {
		var revision string
		if json.Unmarshal(raw, &revision) != nil || !cloudRevisionPattern.MatchString(revision) {
			return nil, fmt.Errorf("invalid Claude cloud repository revision")
		}
		source["revision"] = revision
	}
	return source, nil
}
