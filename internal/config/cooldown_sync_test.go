package config

import "testing"

func TestCooldownSyncIsReadFromTheV8Layout(t *testing.T) {
	cfg, err := ParseConfigBytes([]byte(`
routing:
  cooldown:
    save-cooldown-status: true
observability:
  usage:
    cooldown-sync-enabled: true
    cooldown-sync-interval-seconds: 30
`))
	if err != nil {
		t.Fatalf("ParseConfigBytes() error = %v", err)
	}
	if !cfg.CooldownSyncEnabled || !cfg.SaveCooldownStatus || cfg.CooldownSyncIntervalSeconds != 30 {
		t.Fatalf("cooldown sync = %v, save status = %v, interval = %d, want true, true and 30", cfg.CooldownSyncEnabled, cfg.SaveCooldownStatus, cfg.CooldownSyncIntervalSeconds)
	}
}

func TestCooldownSyncIsOffByDefaultWithAnInterval(t *testing.T) {
	cfg, err := ParseConfigBytes([]byte("port: 8317\n"))
	if err != nil {
		t.Fatalf("ParseConfigBytes() error = %v", err)
	}
	if cfg.CooldownSyncEnabled {
		t.Fatal("cooldown sync is on by default, want off")
	}
	if cfg.CooldownSyncIntervalSeconds != 15 {
		t.Fatalf("default interval = %d, want 15", cfg.CooldownSyncIntervalSeconds)
	}
}
