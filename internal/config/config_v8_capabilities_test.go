package config

import (
	"reflect"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

const capabilityLegacyConfig = `api-keys: [ops-key]
oauth-capability-accounts:
  work:
    provider: claude
    credential-id: claude-work.json
    subject: acc-work
    organization: org-work # pinned by hand
oauth-capability-grants:
  - client-key: ops-key
    accounts:
      work: [claude.cloud.sessions.list, claude.cloud.sessions.read]
`

// A save through the management API migrates the file to the v8 layout. The grants must stay live
// through it, because commenting them out silently withdraws every client's access.
func TestV8MigrationKeepsOAuthCapabilityGrants(t *testing.T) {
	before, err := ParseConfigBytes([]byte(capabilityLegacyConfig))
	if err != nil || before.OAuthCapabilityGrants == nil || len(before.OAuthCapabilityAccounts) != 1 {
		t.Fatalf("legacy config did not load its grants: %+v %v", before, err)
	}
	migrated, changed, err := NormalizeConfigLayout([]byte(capabilityLegacyConfig), true)
	if err != nil || !changed {
		t.Fatalf("migrate: changed=%v error=%v", changed, err)
	}
	if strings.Contains(string(migrated), "# oauth-capability") {
		t.Fatalf("the grants were commented out by the migration:\n%s", migrated)
	}
	var doc yaml.Node
	if err = yaml.Unmarshal(migrated, &doc); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"access.oauth-capability-accounts", "access.oauth-capability-grants"} {
		if yamlPath(doc.Content[0], key) == nil {
			t.Fatalf("%s is not a live key after migration:\n%s", key, migrated)
		}
	}
	for _, key := range []string{"oauth-capability-accounts", "oauth-capability-grants"} {
		if yamlPath(doc.Content[0], key) != nil {
			t.Fatalf("%s is still at the top level after migration", key)
		}
	}
	if !strings.Contains(string(migrated), "# pinned by hand") {
		t.Fatalf("the comment on a moved key was lost:\n%s", migrated)
	}
	after, err := ParseConfigBytes(migrated)
	if err != nil {
		t.Fatalf("the migrated file does not load: %v", err)
	}
	if !reflect.DeepEqual(before.OAuthCapabilityAccounts, after.OAuthCapabilityAccounts) ||
		!reflect.DeepEqual(before.OAuthCapabilityGrants, after.OAuthCapabilityGrants) {
		t.Fatalf("migration changed the grants:\nbefore %+v %+v\nafter  %+v %+v", before.OAuthCapabilityAccounts, before.OAuthCapabilityGrants, after.OAuthCapabilityAccounts, after.OAuthCapabilityGrants)
	}
	again, _, err := NormalizeConfigLayout(migrated, true)
	if err != nil || strings.Count(string(again), "oauth-capability-grants:") != 1 {
		t.Fatalf("a second migration moved or duplicated the grants: %v\n%s", err, again)
	}
}
