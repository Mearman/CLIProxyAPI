package auth

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/MoeForge/moego/json"
	claudeauth "github.com/router-for-me/CLIProxyAPI/v8/internal/auth/claude"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

// claudeLoginRecord builds the record the Claude authenticator returns after a token exchange, using the same file name and metadata builders as ClaudeAuthenticator.Login.
func claudeLoginRecord(email, organizationUUID, accountUUID, accessToken string, loggedInAt time.Time) *coreauth.Auth {
	storage := &claudeauth.ClaudeTokenStorage{
		Type:             "claude",
		Email:            email,
		OrganizationUUID: organizationUUID,
		AccountUUID:      accountUUID,
		AccessToken:      accessToken,
		RefreshToken:     "refresh-" + accessToken,
	}
	fileName := claudeauth.CredentialFileName(email, organizationUUID, accountUUID)
	return &coreauth.Auth{
		ID:       fileName,
		FileName: fileName,
		Provider: "claude",
		Storage:  storage,
		Metadata: claudeauth.LoginMetadata(storage, loggedInAt),
	}
}

func loginClaude(t *testing.T, store *FileTokenStore, authDir string, record *coreauth.Auth) (*coreauth.Auth, string) {
	t.Helper()
	mgr := NewManager(store, &dummyAuthenticator{provider: "claude", record: record})
	saved, savedPath, errLogin := mgr.Login(context.Background(), "claude", &config.Config{AuthDir: authDir}, nil)
	if errLogin != nil {
		t.Fatalf("Login error: %v", errLogin)
	}
	return saved, savedPath
}

func readCredentialFile(t *testing.T, path string) map[string]any {
	t.Helper()
	raw, errRead := os.ReadFile(path)
	if errRead != nil {
		t.Fatalf("read %s: %v", path, errRead)
	}
	var saved map[string]any
	if errUnmarshal := json.Unmarshal(raw, &saved); errUnmarshal != nil {
		t.Fatalf("unmarshal %s: %v", path, errUnmarshal)
	}
	return saved
}

func writeCredentialFile(t *testing.T, path string, content map[string]any) {
	t.Helper()
	raw, errMarshal := json.Marshal(content)
	if errMarshal != nil {
		t.Fatalf("marshal %s: %v", path, errMarshal)
	}
	if errWrite := os.WriteFile(path, raw, 0o600); errWrite != nil {
		t.Fatalf("write %s: %v", path, errWrite)
	}
}

func TestClaudeFirstLoginKeepsItsFileName(t *testing.T) {
	authDir := t.TempDir()
	store := NewFileTokenStore()
	store.SetBaseDir(authDir)
	loggedInAt := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)

	// Another account's credential in the same directory does not make this an additional login.
	other := claudeLoginRecord("other@example.com", "organization-b", "account-b", "token-other", loggedInAt)
	loginClaude(t, store, authDir, other)

	record := claudeLoginRecord("user@example.com", "organization-a", "account-a", "token-first", loggedInAt)
	wantName := claudeauth.CredentialFileName("user@example.com", "organization-a", "account-a")
	saved, savedPath := loginClaude(t, store, authDir, record)

	if savedPath != filepath.Join(authDir, wantName) {
		t.Fatalf("savedPath = %s, want %s", savedPath, filepath.Join(authDir, wantName))
	}
	if claudeauth.IsAdditionalLogin(saved) {
		t.Fatal("a first login must not be reported as an additional login")
	}
	if got := readCredentialFile(t, savedPath)["access_token"]; got != "token-first" {
		t.Fatalf("access_token = %v, want token-first", got)
	}
}

func TestClaudeAdditionalLoginIsAddedNotReplaced(t *testing.T) {
	authDir := t.TempDir()
	store := NewFileTokenStore()
	store.SetBaseDir(authDir)
	first := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
	canonicalName := claudeauth.CredentialFileName("user@example.com", "organization-a", "account-a")
	canonicalPath := filepath.Join(authDir, canonicalName)

	_, firstPath := loginClaude(t, store, authDir, claudeLoginRecord("user@example.com", "organization-a", "account-a", "token-first", first))
	if firstPath != canonicalPath {
		t.Fatalf("first login saved to %s, want %s", firstPath, canonicalPath)
	}
	// The operator configures the first login after it was created, and disables it (for
	// example because its grant was rejected); the additional login must not inherit that.
	firstContent := readCredentialFile(t, canonicalPath)
	firstContent["prefix"] = "team"
	firstContent["priority"] = float64(3)
	firstContent["disabled"] = true
	writeCredentialFile(t, canonicalPath, firstContent)

	second := first.Add(36 * time.Hour)
	secondSaved, secondPath := loginClaude(t, store, authDir, claudeLoginRecord("user@example.com", "organization-a", "account-a", "token-second", second))
	wantSecondName := strings.TrimSuffix(canonicalName, ".json") + "-20260103T150405Z.json"
	if secondPath != filepath.Join(authDir, wantSecondName) {
		t.Fatalf("additional login saved to %s, want %s", secondPath, filepath.Join(authDir, wantSecondName))
	}
	if !claudeauth.IsAdditionalLogin(secondSaved) {
		t.Fatal("a second login of the same account must be reported as an additional login")
	}

	if got := readCredentialFile(t, canonicalPath)["access_token"]; got != "token-first" {
		t.Fatalf("first login access_token = %v, want token-first: the additional login replaced it", got)
	}
	secondContent := readCredentialFile(t, secondPath)
	for key, want := range map[string]any{
		"access_token":              "token-second",
		"account_uuid":              "account-a",
		"organization_uuid":         "organization-a",
		coreauth.MetadataKeyLoginAt: second.Format(time.RFC3339Nano),
		"prefix":                    "team",
		"priority":                  float64(3),
		"disabled":                  false,
	} {
		if got := secondContent[key]; got != want {
			t.Errorf("additional login %s = %#v, want %#v", key, got, want)
		}
	}

	// A login in the same second still gets its own file.
	_, thirdPath := loginClaude(t, store, authDir, claudeLoginRecord("user@example.com", "organization-a", "account-a", "token-third", second))
	if thirdPath == secondPath || thirdPath == canonicalPath {
		t.Fatalf("third login saved to %s, which an earlier login already uses", thirdPath)
	}
	if got := readCredentialFile(t, secondPath)["access_token"]; got != "token-second" {
		t.Fatalf("second login access_token = %v, want token-second", got)
	}

	// Every login loads as its own plain credential file, and a later save of a loaded additional login (as a token refresh does) writes back to the same file.
	records, errList := store.List(context.Background())
	if errList != nil {
		t.Fatalf("store.List: %v", errList)
	}
	if len(records) != 3 {
		t.Fatalf("store.List returned %d records, want 3 logins", len(records))
	}
	for _, record := range records {
		if strings.ContainsAny(record.ID, `/\`) || filepath.Ext(record.ID) != ".json" {
			t.Fatalf("credential ID %q is not a plain credential file name", record.ID)
		}
		if record.ID != wantSecondName {
			continue
		}
		record.Metadata["access_token"] = "token-second-refreshed"
		refreshedPath, errSave := store.Save(context.Background(), record)
		if errSave != nil {
			t.Fatalf("save refreshed additional login: %v", errSave)
		}
		if refreshedPath != secondPath {
			t.Fatalf("refresh saved to %s, want the same file %s", refreshedPath, secondPath)
		}
	}
	if got := readCredentialFile(t, secondPath)["access_token"]; got != "token-second-refreshed" {
		t.Fatalf("refreshed additional login access_token = %v, want token-second-refreshed", got)
	}
}
