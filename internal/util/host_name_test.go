package util

import (
	"os"
	"strings"
	"testing"
)

func TestInstanceHostNameIsTheMachineNameWithoutItsDomainInLowerCase(t *testing.T) {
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
