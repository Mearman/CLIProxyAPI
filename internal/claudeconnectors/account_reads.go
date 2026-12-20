package claudeconnectors

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
	claudeauth "github.com/router-for-me/CLIProxyAPI/v8/internal/auth/claude"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

type accountRead struct {
	grant, name, description string
	usage                    bool
}

const usageURL = "https://api.anthropic.com/api/oauth/usage"

var accountReads = []accountRead{
	{"claude.account.profile", "claude_account_profile", "Read the Claude account and subscription plan", false},
	{"claude.account.usage", "claude_account_usage", "Read Claude subscription usage, limits, and extra usage", true},
}

func accountReadTarget(auth *coreauth.Auth, read accountRead) target {
	entry := namedTarget(auth, "\x00subscription", "Claude Subscription", tool{
		Name: read.name, Description: read.description,
		InputSchema: json.RawMessage(`{"type":"object","additionalProperties":false}`),
		Annotations: json.RawMessage(`{"readOnlyHint":true,"destructiveHint":false}`),
	}, false)
	entry.accountRead = read
	return entry
}

func fetchSubscriptionJSON(ctx context.Context, client *http.Client, token, endpoint string) ([]byte, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Anthropic-Beta", "oauth-2025-04-20")
	response, err := client.Do(request)
	if err != nil {
		return nil, fmt.Errorf("Claude subscription request failed")
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("Claude subscription request failed with HTTP %d", response.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxResponseBytes+1))
	if err != nil || len(body) > maxResponseBytes || !json.Valid(body) {
		return nil, fmt.Errorf("invalid Claude subscription response")
	}
	return body, nil
}

func readAccount(ctx context.Context, client *http.Client, auth *coreauth.Auth, token string, read accountRead) (json.RawMessage, error) {
	body, err := fetchSubscriptionJSON(ctx, client, token, claudeauth.ProfileURL)
	if err != nil {
		return nil, err
	}
	var profile claudeauth.OAuthProfile
	subject, _ := auth.Metadata["account_uuid"].(string)
	organization, _ := auth.Metadata["organization_uuid"].(string)
	if err := json.Unmarshal(body, &profile); err != nil || profile.Account.UUID == "" || profile.Organization.UUID == "" ||
		profile.Account.UUID != subject || profile.Organization.UUID != organization {
		return nil, fmt.Errorf("Claude subscription profile does not match the granted account")
	}
	var result any = profile
	if read.usage {
		body, err := fetchSubscriptionJSON(ctx, client, token, usageURL)
		if err != nil {
			return nil, err
		}
		doc := ojson.ParseBytes(body)
		if !doc.IsObject() || doc.Get("error").Exists() {
			return nil, fmt.Errorf("invalid Claude subscription usage response")
		}
		usage := make(map[string]json.RawMessage)
		doc.ForEach(func(field, value ojson.Result) bool {
			key := field.String()
			if key == "five_hour" || key == "seven_day" || strings.HasPrefix(key, "seven_day_") ||
				key == "limits" || key == "extra_usage" || key == "spend" {
				usage[key] = json.RawMessage(value.Raw)
			}
			return true
		})
		if len(usage) == 0 {
			return nil, fmt.Errorf("Claude subscription usage response has no supported data")
		}
		result = usage
	}
	payload, err := json.Marshal(result)
	if err != nil {
		return nil, err
	}
	return json.Marshal(map[string]any{
		"content":           []map[string]string{{"type": "text", "text": string(payload)}},
		"structuredContent": json.RawMessage(payload),
	})
}
