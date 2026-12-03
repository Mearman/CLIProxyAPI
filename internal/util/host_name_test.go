package util

import (
	"os"
	"strings"
	"testing"
)

func TestInstanceHostNameIsTheMachineNameWithoutItsDomainInLowerCaseWhenNoNameIsGiven(t *testing.T) {
	// t.Setenv restores the variable afterwards; unsetting it inside makes this test independent of the environment it runs in.
	t.Setenv(InstanceHostNameEnv, "")
	if err := os.Unsetenv(InstanceHostNameEnv); err != nil {
		t.Fatalf("unset %s: %v", InstanceHostNameEnv, err)
	}
	got, err := InstanceHostName()
	if err != nil {
		t.Fatalf("InstanceHostName() error = %v", err)
	}
	raw, errHost := os.Hostname()
	if errHost != nil {
		t.Skipf("no host name to compare with: %v", errHost)
	}
	want := strings.ToLower(strings.SplitN(raw, ".", 2)[0])
	if got != want || strings.ContainsAny(got, "./\\ ") {
		t.Fatalf("InstanceHostName() = %q, want %q", got, want)
	}
}

func TestInstanceHostNameIsTheGivenNameInLowerCase(t *testing.T) {
	for _, tc := range []struct{ given, want string }{
		{"m2", "m2"},
		{"MBA-2jg6", "mba-2jg6"},
		{"host_1", "host_1"},
	} {
		t.Setenv(InstanceHostNameEnv, tc.given)
		got, err := InstanceHostName()
		if err != nil {
			t.Fatalf("InstanceHostName() with %q error = %v", tc.given, err)
		}
		if got != tc.want {
			t.Fatalf("InstanceHostName() with %q = %q, want %q", tc.given, got, tc.want)
		}
	}
}

func TestInstanceHostNameRefusesAGivenNameThatIsNotOneKeySegment(t *testing.T) {
	for _, given := range []string{"", "a/b", "..", ".", "m2.local", "m 2", "m2\n", "\tm2", "-m2", "_m2", `a\b`, "mé"} {
		t.Setenv(InstanceHostNameEnv, given)
		if got, err := InstanceHostName(); err == nil {
			t.Fatalf("InstanceHostName() with %q = %q, want an error", given, got)
		}
	}
}
