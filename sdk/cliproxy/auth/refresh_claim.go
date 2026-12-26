package auth

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
	baseauth "github.com/router-for-me/CLIProxyAPI/v8/internal/auth"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/codex"
)

// grantKey identifies the token pair a refresh spends. The access token is part of it because a provider may keep the refresh token across a rotation.
func grantKey(provider string, tokens CredentialTokens) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte("grant\x00"+provider+"\x00"+tokens.RefreshToken+"\x00"+tokens.AccessToken)))
}

// refreshClaimed runs exec.Refresh for auth only after claiming its refresh grant in the store's journal, so that of all the instances sharing the store one spends it and the others adopt the result. It covers every provider whose executor does not use the journal itself; Claude and Codex do.
//
// A refresh that fails releases the claim, so a later attempt may try the grant again. An instance that stops between claiming and recording leaves the grant claimed, and the login then needs signing in again, as for Claude and Codex.
func refreshClaimed(ctx context.Context, exec ProviderExecutor, auth *Auth) (*Auth, error) {
	journal := codex.RefreshJournalFromContext(ctx)
	provider := strings.ToLower(strings.TrimSpace(auth.Provider))
	tokens := credentialTokensFromMetadata(auth.Metadata)
	if journal == nil || tokens.RefreshToken == "" || provider == "claude" || provider == "codex" {
		return exec.Refresh(ctx, auth)
	}

	var updated *Auth
	var errRefresh error
	before := auth.Clone()
	metadata, err := codex.JournalRefresh(ctx, journal, codex.RefreshGrant[map[string]any]{
		Key: grantKey(provider, tokens),
		NextKey: func(value ojson.Result) string {
			var next map[string]any
			if json.Unmarshal([]byte(value.Raw), &next) != nil {
				return ""
			}
			nextTokens := credentialTokensFromMetadata(next)
			if nextTokens.RefreshToken == "" {
				return ""
			}
			return grantKey(provider, nextTokens)
		},
		Run: func() (map[string]any, error) {
			updated, errRefresh = exec.Refresh(ctx, auth)
			if errRefresh != nil {
				return nil, &codex.RefreshPreSendError{Stage: "provider", Cause: errRefresh}
			}
			if updated == nil {
				updated = auth
			}
			return updated.Metadata, nil
		},
		Decode: func(value ojson.Result) (map[string]any, error) {
			var saved map[string]any
			if errDecode := json.Unmarshal([]byte(value.Raw), &saved); errDecode != nil {
				return nil, errDecode
			}
			return saved, nil
		},
		AcceptExpired: true,
	})
	switch {
	case errRefresh != nil:
		return updated, errRefresh
	case err != nil:
		var outcome *codex.RefreshOutcomeUnknownError
		if errors.As(err, &outcome) && outcome.Stage == "pending" && before.HasValidAccessToken(time.Now()) {
			return nil, fmt.Errorf("refresh in progress on another instance: %w", baseauth.ErrRefreshDeferred)
		}
		return nil, err
	case updated != nil:
		return updated, nil
	}
	adopted := before
	adopted.Metadata = metadata
	return adopted, nil
}
