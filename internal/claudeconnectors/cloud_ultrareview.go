package claudeconnectors

import (
	"context"
	"fmt"
	"net/http"

	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
	"github.com/MoeForge/moego/regexp"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

const (
	cloudUltrareviewLaunchCapability = "claude.cloud.ultrareview.launch"
	cloudUltrareviewReadCapability   = "claude.cloud.ultrareview.read"
	cloudUltrareviewQuotaURL         = "https://api.anthropic.com/v1/ultrareview/quota"
	cloudUltrareviewSessionsURL      = "https://api.anthropic.com/v1/sessions"
	// The provider-owned review environment that Claude Code itself launches ultrareviews into.
	cloudUltrareviewEnvironment = "env_011111111111111111111113"
	maxUltrareviewFindingText   = 8000
)

var (
	cloudUltrareviewResultPattern   = regexp.MustCompile(`(?s)<remote-review>(.*?)</remote-review>`)
	cloudUltrareviewProgressPattern = regexp.MustCompile(`(?s)<remote-review-progress>(.*?)</remote-review-progress>`)
)

var cloudUltrareviewLaunchSchema = json.RawMessage(
	`{"type":"object","additionalProperties":false,"required":["repository","pr_number"],"properties":{"repository":{"type":"string","maxLength":140,"description":"GitHub repository as owner/name. The provider reads the pull request through the selected account's own GitHub authorisation."},"pr_number":{"type":"integer","minimum":1,"maximum":2147483647,"description":"Open pull request to review. A free review of the selected account is used and the proxy never starts a review that would bill overage."}}}`)

// ultrareviewEnvironment is the fixed configuration of the provider's hosted multi-agent review. These are the values Claude Code 2.1.311 sends for a pull request review, with the result relay window of the default 45 minute timeout.
func ultrareviewEnvironment(repository string, pr int) map[string]string {
	return map[string]string{
		"BUGHUNTER_PR_NUMBER": fmt.Sprint(pr), "BUGHUNTER_REPOSITORY": repository,
		"BUGHUNTER_DRY_RUN": "1", "AUTOPATCH_ENABLE_ASIMOV": "1", "BUGHUNTER_CODE_QUALITY": "1",
		"BUGHUNTER_FLEET_SIZE": "5", "BUGHUNTER_MAX_DURATION": "10", "BUGHUNTER_AGENT_TIMEOUT": "600",
		"BUGHUNTER_TOTAL_WALLCLOCK": "22", "BUGHUNTER_RESULT_RELAY_MAX_SEC": "2520",
	}
}

func launchCloudUltrareview(ctx context.Context, client *http.Client, auth *coreauth.Auth, token string, args map[string]json.RawMessage, stillAuthorized func() bool) (json.RawMessage, error) {
	var repository string
	var pr int
	if len(args) != 2 || json.Unmarshal(args["repository"], &repository) != nil || !cloudRepositoryPattern.MatchString(repository) ||
		json.Unmarshal(args["pr_number"], &pr) != nil || pr < 1 {
		return nil, fmt.Errorf("Claude ultrareview requires a GitHub repository as owner/name and a pull request number")
	}
	profile, err := verifySubscriptionProfile(ctx, client, auth, token)
	if err != nil {
		return nil, err
	}
	if !stillAuthorized() {
		return nil, fmt.Errorf("Claude cloud access was revoked")
	}
	quota, err := fetchCloudJSON(ctx, client, cloudUltrareviewLaunch, http.MethodGet, cloudUltrareviewQuotaURL, token, profile.Organization.UUID, nil)
	if err != nil {
		return nil, err
	}
	if quota.Get("is_overage").Bool() || quota.Get("reviews_remaining").Int() < 1 {
		return nil, fmt.Errorf("the selected Claude account has no free ultrareview left, and the proxy never starts one that bills overage")
	}
	if !stillAuthorized() {
		return nil, fmt.Errorf("Claude cloud access was revoked")
	}
	payload, err := json.Marshal(map[string]any{
		"title":          fmt.Sprintf("ultrareview: %s#%d", repository, pr),
		"environment_id": cloudUltrareviewEnvironment,
		"tags":           []string{"ultrareview"},
		"events":         []any{},
		"session_context": map[string]any{
			"sources":               []any{map[string]any{"type": "git_repository", "url": "https://github.com/" + repository, "revision": fmt.Sprintf("refs/pull/%d/head", pr)}},
			"outcomes":              []any{},
			"environment_variables": ultrareviewEnvironment(repository, pr),
		},
	})
	if err != nil {
		return nil, err
	}
	session, err := fetchCloudJSON(ctx, client, cloudUltrareviewLaunch, http.MethodPost, cloudUltrareviewSessionsURL, token, profile.Organization.UUID, payload)
	if err != nil {
		return nil, err
	}
	if !validCloudSessionID(session.Get("id").String()) {
		return nil, fmt.Errorf("Claude cloud did not return a valid new session ID")
	}
	result := cloudSessionFields(session)
	result["reviews_remaining_before"] = json.RawMessage(quota.Get("reviews_remaining").Raw)
	return accountToolResult(result)
}

func readCloudUltrareview(ctx context.Context, client *http.Client, auth *coreauth.Auth, token string, args map[string]json.RawMessage, stillAuthorized func() bool) (json.RawMessage, error) {
	var id string
	if len(args) != 1 || json.Unmarshal(args["session_id"], &id) != nil || !validCloudSessionID(id) {
		return nil, fmt.Errorf("valid Claude ultrareview session ID is required")
	}
	profile, err := verifySubscriptionProfile(ctx, client, auth, token)
	if err != nil {
		return nil, err
	}
	if !stillAuthorized() {
		return nil, fmt.Errorf("Claude cloud access was revoked")
	}
	events, err := fetchCloudJSON(ctx, client, cloudUltrareviewResult, http.MethodGet, cloudUltrareviewSessionsURL+"/"+id+"/events?limit=1000", token, profile.Organization.UUID, nil)
	if err != nil {
		return nil, err
	}
	if events.Get("has_more").Bool() {
		return nil, fmt.Errorf("the Claude ultrareview session has more events than one page holds")
	}
	var hookOutput string
	for _, event := range events.Get("data").Array() {
		hookOutput += event.Get("stdout").String() + "\n"
	}
	result := map[string]any{"session_id": id, "complete": false}
	if matches := cloudUltrareviewProgressPattern.FindAllStringSubmatch(hookOutput, -1); len(matches) > 0 {
		progress := ojson.Parse(matches[len(matches)-1][1])
		result["progress"] = cloudScalarFields(progress, "stage", "bugs_found", "bugs_verified", "bugs_refuted")
	}
	if matches := cloudUltrareviewResultPattern.FindAllStringSubmatch(hookOutput, -1); len(matches) > 0 {
		findings := ojson.Parse(matches[len(matches)-1][1])
		if !findings.IsArray() {
			return nil, fmt.Errorf("invalid Claude ultrareview findings")
		}
		projected := make([]map[string]any, 0)
		for _, finding := range findings.Array() {
			fields := cloudScalarFields(finding, "file_path", "severity", "start_line", "end_line")
			for _, key := range []string{"pr_comment", "reasoning"} {
				text := finding.Get(key).String()
				if len(text) > maxUltrareviewFindingText {
					text = text[:maxUltrareviewFindingText]
				}
				fields[key] = text
			}
			projected = append(projected, fields)
		}
		result["complete"], result["findings"] = true, projected
	}
	return accountToolResult(result)
}
