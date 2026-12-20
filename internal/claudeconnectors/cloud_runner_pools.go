package claudeconnectors

import (
	"context"
	"fmt"
	"net/http"

	"github.com/MoeForge/moego/json"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

const cloudRunnerPoolsURL = "https://api.anthropic.com/v1/code/runners/self-hosted/pools"

func listCloudRunnerPools(ctx context.Context, client *http.Client, auth *coreauth.Auth, token string, args map[string]json.RawMessage, stillAuthorized func() bool) (json.RawMessage, error) {
	if len(args) != 0 {
		return nil, fmt.Errorf("Claude self-hosted runner pool listing does not accept arguments")
	}
	profile, err := verifySubscriptionProfile(ctx, client, auth, token)
	if err != nil {
		return nil, err
	}
	if !stillAuthorized() {
		return nil, fmt.Errorf("Claude cloud access was revoked")
	}
	doc, err := fetchCloudJSON(ctx, client, cloudRunnerPools, http.MethodGet, cloudRunnerPoolsURL, token, profile.Organization.UUID, nil)
	if err != nil {
		return nil, err
	}
	pools := doc.Get("pools")
	if !pools.IsArray() {
		return nil, fmt.Errorf("Claude cloud response did not contain a runner pool list")
	}
	items := make([]map[string]any, 0)
	for _, pool := range pools.Array() {
		if !validCloudResourceID(pool.Get("pool_id").String(), "ccpool_") {
			return nil, fmt.Errorf("Claude cloud returned an unexpected runner pool ID")
		}
		items = append(items, cloudScalarFields(pool, "pool_id", "name", "created_at", "alive_runner_count"))
	}
	return accountToolResult(map[string]any{"data": items})
}
