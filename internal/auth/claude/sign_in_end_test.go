package claude

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/codex"
)

// The end of the sign-in reaches the instance that ran the exchange, the instances that adopt its receipt, and the saved credential, and a response that omits it leaves the known one alone.
func TestClaudeRefreshRecordsSignInEnd(t *testing.T) {
	resetClaudeRefreshState()
	t.Cleanup(resetClaudeRefreshState)
	ctx := context.Background()
	endpoint := &fakeClaudeTokenEndpoint{respond: func(call int, req *http.Request) (*http.Response, error) {
		if call == 1 {
			return claudeTestResponse(req, http.StatusOK, `{"access_token":"access-1","refresh_token":"refresh-1","expires_in":3600,"refresh_token_expires_in":86400}`), nil
		}
		return claudeTestResponse(req, http.StatusOK, `{"access_token":"access-2","refresh_token":"refresh-2","expires_in":3600}`), nil
	}}
	dir := t.TempDir()
	before := time.Now().Truncate(time.Second)
	first, errFirst := newJournalClaudeAuth(endpoint, &codex.FileRefreshJournal{Dir: dir}).RefreshTokensForCredential(ctx, "refresh-0", "access-0", 1)
	if errFirst != nil {
		t.Fatal(errFirst)
	}
	end, errParse := time.Parse(time.RFC3339, first.SignInExpire)
	if errParse != nil || end.Before(before.Add(24*time.Hour)) || end.After(time.Now().Add(24*time.Hour)) {
		t.Fatalf("sign-in end = %q (%v), want 24 hours from the refresh", first.SignInExpire, errParse)
	}
	peer := newJournalClaudeAuth(endpoint, &codex.FileRefreshJournal{Dir: dir})
	adopted, errAdopted := peer.RefreshTokensForCredential(ctx, "refresh-0", "access-0", 1)
	if errAdopted != nil || adopted.SignInExpire != first.SignInExpire {
		t.Fatalf("adopted sign-in end = %+v, %v, want %q", adopted, errAdopted, first.SignInExpire)
	}
	storage := &ClaudeTokenStorage{}
	peer.UpdateTokenStorage(storage, adopted)
	second, errSecond := peer.RefreshTokensForCredential(ctx, "refresh-1", "access-1", 1)
	if errSecond != nil || second.SignInExpire != "" {
		t.Fatalf("second refresh = %+v, %v, want no sign-in end", second, errSecond)
	}
	peer.UpdateTokenStorage(storage, second)
	if storage.SignInExpire != first.SignInExpire {
		t.Fatalf("stored sign-in end = %q, want %q", storage.SignInExpire, first.SignInExpire)
	}
}
