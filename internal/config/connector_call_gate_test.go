package config

import (
	"slices"
	"testing"
)

func TestConnectorCallGateLoadsFromTheAccessSection(t *testing.T) {
	cfg, err := ParseConfigBytes([]byte("access:\n  connector-call-gate: [\"/bin/sh\", \"-c\", \"exit 0\"]\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(cfg.ConnectorCallGate, []string{"/bin/sh", "-c", "exit 0"}) {
		t.Fatalf("connector-call-gate = %q", cfg.ConnectorCallGate)
	}
}
