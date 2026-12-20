package claudeconnectors

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

const (
	cloudUltrareviewPostCapability        = "claude.cloud.ultrareview.post"
	cloudPullRequestSubscribeCapability   = "claude.cloud.pull_requests.subscribe"
	cloudPullRequestUnsubscribeCapability = "claude.cloud.pull_requests.unsubscribe"
	cloudGitHubBaseURL                    = "https://api.anthropic.com/v1/code/github/"
)

var (
	cloudUltrareviewPostSchema = json.RawMessage(
		`{"type":"object","additionalProperties":false,"required":["session_id"],"properties":{"session_id":{"type":"string","description":"A finished ultrareview session started under the selected account. The review's findings are posted as one plain comment on its pull request from the account's own GitHub identity."}}}`)
	cloudPullRequestSchema = json.RawMessage(
		`{"type":"object","additionalProperties":false,"required":["session_id","repository","pr_number"],"properties":{"session_id":{"type":"string","description":"A cloud session of the selected account."},"repository":{"type":"string","maxLength":140,"description":"GitHub repository as owner/name with the Claude GitHub App installed."},"pr_number":{"type":"integer","minimum":1,"maximum":2147483647}}}`)
)

// postCloudUltrareview posts the findings of a finished review to its pull request. The provider replies with already_posted when the comment exists, so a retry never duplicates it.
func postCloudUltrareview(ctx context.Context, client *http.Client, auth *coreauth.Auth, token string, args map[string]json.RawMessage, stillAuthorized func() bool) (json.RawMessage, error) {
	var id string
	if len(args) != 1 || json.Unmarshal(args["session_id"], &id) != nil || !validCloudSessionID(id) {
		return nil, fmt.Errorf("valid Claude ultrareview session ID is required")
	}
	body, err := json.Marshal(map[string]string{"session_id": id})
	if err != nil {
		return nil, err
	}
	doc, err := sendCloudGitHubCommand(ctx, client, auth, token, cloudUltrareviewPost, "post-review-comment", body, stillAuthorized)
	if err != nil {
		return nil, err
	}
	if doc.Get("comment_url").String() == "" {
		return nil, fmt.Errorf("Claude cloud did not confirm the posted review comment")
	}
	return accountToolResult(cloudScalarFields(doc, "comment_url", "comment_id", "already_posted", "finding_count", "omitted_count"))
}

// changeCloudPullRequestSubscription subscribes a session to a pull request's activity, or ends that subscription. A subscribed session receives the pull request's GitHub events, and the session's agent may act on them, including by pushing commits to the pull request branch.
func changeCloudPullRequestSubscription(ctx context.Context, client *http.Client, auth *coreauth.Auth, token string, operation cloudOperation, args map[string]json.RawMessage, stillAuthorized func() bool) (json.RawMessage, error) {
	var id, repository string
	var pr int
	if len(args) != 3 || json.Unmarshal(args["session_id"], &id) != nil || !validCloudSessionID(id) ||
		json.Unmarshal(args["repository"], &repository) != nil || !cloudRepositoryPattern.MatchString(repository) ||
		json.Unmarshal(args["pr_number"], &pr) != nil || pr < 1 {
		return nil, fmt.Errorf("Claude pull request subscription requires a session ID, a GitHub repository as owner/name and a pull request number")
	}
	// The provider addresses cloud sessions by their cse_ identifier on this route, and a session ID may arrive with either prefix.
	id = "cse_" + strings.TrimPrefix(strings.TrimPrefix(id, "session_"), "cse_")
	command := "subscribe-pull-request"
	if operation == cloudPullRequestUnsubscribe {
		command = "unsubscribe-pull-request"
	}
	body, err := json.Marshal(map[string]any{"session_id": id, "repo": repository, "pr_number": pr})
	if err != nil {
		return nil, err
	}
	if _, err := sendCloudGitHubCommand(ctx, client, auth, token, operation, command, body, stillAuthorized); err != nil {
		return nil, err
	}
	return accountToolResult(map[string]any{"session_id": args["session_id"], "repository": repository, "pr_number": pr, "subscribed": operation == cloudPullRequestSubscribe})
}

func sendCloudGitHubCommand(ctx context.Context, client *http.Client, auth *coreauth.Auth, token string, operation cloudOperation, command string, body []byte, stillAuthorized func() bool) (ojson.Result, error) {
	profile, err := verifySubscriptionProfile(ctx, client, auth, token)
	if err != nil {
		return ojson.Result{}, err
	}
	if !stillAuthorized() {
		return ojson.Result{}, fmt.Errorf("Claude cloud access was revoked")
	}
	return fetchCloudJSON(ctx, client, operation, http.MethodPost, cloudGitHubBaseURL+command, token, profile.Organization.UUID, body)
}
