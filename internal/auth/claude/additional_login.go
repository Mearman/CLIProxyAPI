package claude

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

// additionalLoginTimeLayout formats the login time in an additional login's file name: UTC to
// the second, with no characters that a file system, object key or Git path would treat
// specially.
const additionalLoginTimeLayout = "20060102T150405Z"

// IsAdditionalLogin reports whether target is stored under an additional-login file name, that
// is, not under the canonical name CredentialFileName gives its identity.
func IsAdditionalLogin(target *coreauth.Auth) bool {
	if target == nil || !strings.EqualFold(strings.TrimSpace(target.Provider), "claude") {
		return false
	}
	name := credentialBaseName(target)
	canonical := CredentialFileName(metadataString(target.Metadata, "email"), metadataString(target.Metadata, "organization_uuid"), metadataString(target.Metadata, "account_uuid"))
	return name != "" && !strings.EqualFold(name, canonical)
}

func credentialBaseName(auth *coreauth.Auth) string {
	name := strings.TrimSpace(auth.FileName)
	if name == "" {
		name = strings.TrimSpace(auth.ID)
	}
	if name == "" {
		return ""
	}
	return filepath.Base(name)
}

// AssignAdditionalLoginFileName keeps a new Claude login from overwriting an earlier login of the
// same account and organisation. A first login keeps its canonical file name, so existing
// deployments are unchanged. When store already holds a login with the same identity (or a
// credential under the canonical name), target is renamed to an additional-login file name and
// the earlier login is returned, preferring the one under the canonical name: the new name is
// the canonical name with the login time appended, or with a counter when the login time is
// missing or the name is taken. The name is chosen once at login and becomes the credential's
// ID, so refreshes keep writing to the same file. It returns nil for a first login.
//
// Credentials that FindMatchingLegacyCredential would migrate (email-only and account-only
// predecessors of the canonical name) do not count as earlier logins, so that migration still
// applies to the first login under the hashed name. No stored credential carries a persisted
// marker of a rejected grant, so an earlier login is never replaced; it is always kept.
func AssignAdditionalLoginFileName(ctx context.Context, store coreauth.Store, target *coreauth.Auth) (*coreauth.Auth, error) {
	if store == nil || target == nil || !strings.EqualFold(strings.TrimSpace(target.Provider), "claude") {
		return nil, nil
	}
	canonical := credentialBaseName(target)
	if canonical == "" {
		return nil, nil
	}
	records, errList := store.List(ctx)
	if errList != nil {
		if errors.Is(errList, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("list Claude credentials for additional login: %w", errList)
	}

	email := metadataString(target.Metadata, "email")
	organization := metadataString(target.Metadata, "organization_uuid")
	account := metadataString(target.Metadata, "account_uuid")
	migratable := map[string]struct{}{strings.ToLower(CredentialFileName(email, "", "")): {}}
	if organization != "" && account != "" {
		migratable[strings.ToLower(CredentialFileName(email, "", account))] = struct{}{}
	}

	taken := make(map[string]struct{}, len(records))
	var earlier *coreauth.Auth
	for _, record := range records {
		if record == nil {
			continue
		}
		name := strings.ToLower(credentialBaseName(record))
		if name == "" {
			continue
		}
		taken[name] = struct{}{}
		if !strings.EqualFold(strings.TrimSpace(record.Provider), "claude") {
			continue
		}
		if name == strings.ToLower(canonical) {
			earlier = record
			continue
		}
		if _, ok := migratable[name]; ok {
			continue
		}
		if earlier == nil && sameClaudeIdentity(record.Metadata, email, organization, account) {
			earlier = record
		}
	}
	if earlier == nil {
		return nil, nil
	}

	stem := strings.TrimSuffix(canonical, filepath.Ext(canonical))
	suffix := ""
	if loggedInAt, ok := coreauth.AuthLoginTime(target); ok {
		suffix = loggedInAt.UTC().Format(additionalLoginTimeLayout)
	}
	name := ""
	for counter := 1; ; counter++ {
		switch {
		case suffix != "" && counter == 1:
			name = fmt.Sprintf("%s-%s.json", stem, suffix)
		case suffix != "":
			name = fmt.Sprintf("%s-%s-%d.json", stem, suffix, counter)
		default:
			name = fmt.Sprintf("%s-%d.json", stem, counter+1)
		}
		if _, used := taken[strings.ToLower(name)]; !used {
			break
		}
	}
	target.ID = name
	target.FileName = name
	return earlier, nil
}

// sameClaudeIdentity reports whether metadata belongs to the given account and organisation; a
// login without an account or organisation identity matches on email alone.
func sameClaudeIdentity(metadata map[string]any, email, organization, account string) bool {
	recordOrganization := metadataString(metadata, "organization_uuid")
	recordAccount := metadataString(metadata, "account_uuid")
	if account == "" && organization == "" {
		return recordAccount == "" && recordOrganization == "" && email != "" && strings.EqualFold(metadataString(metadata, "email"), email)
	}
	return strings.EqualFold(recordAccount, account) && strings.EqualFold(recordOrganization, organization)
}
