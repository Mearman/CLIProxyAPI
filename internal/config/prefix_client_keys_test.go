package config

import "testing"

func TestPrefixClientKeysLoadFromTheV8Layout(t *testing.T) {
	cfg, err := ParseConfigBytes([]byte("access:\n  prefix-client-keys:\n    novus: [novus-key]\n"))
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.PrefixClientKeys["novus"]; len(got) != 1 || got[0] != "novus-key" {
		t.Fatalf("PrefixClientKeys = %v", cfg.PrefixClientKeys)
	}
}
