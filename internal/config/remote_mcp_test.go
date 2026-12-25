package config

import (
	"strings"
	"testing"
)

func TestRemoteMCPLoadsFromBothLayoutsAndSurvivesMigration(t *testing.T) {
	legacy := []byte("api-keys: [k]\nremote-mcp:\n  servers: {}\n")
	migrated, _, err := NormalizeConfigLayout(legacy, true)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(migrated), "# remote-mcp") {
		t.Fatalf("remote-mcp was commented out:\n%s", migrated)
	}
	for _, data := range [][]byte{legacy, migrated, []byte("config-version: 8\naccess:\n  remote-mcp:\n    servers:\n      search: {enabled: true}\n")} {
		cfg, errParse := ParseConfigBytes(data)
		if errParse != nil || cfg.RemoteMCP == nil {
			t.Fatalf("remote-mcp did not load from:\n%s\n%v", data, errParse)
		}
	}
}
