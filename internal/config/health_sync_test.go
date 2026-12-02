package config

import "testing"

func TestHealthSyncIsReadFromTheV8Layout(t *testing.T) {
	cfg, err := ParseConfigBytes([]byte(`
observability:
  usage:
    health-sync-enabled: true
    health-sync-interval-seconds: 120
`))
	if err != nil {
		t.Fatalf("ParseConfigBytes() error = %v", err)
	}
	if !cfg.HealthSyncEnabled || cfg.HealthSyncIntervalSeconds != 120 {
		t.Fatalf("health sync = %v, interval = %d, want true and 120", cfg.HealthSyncEnabled, cfg.HealthSyncIntervalSeconds)
	}
}

func TestHealthSyncIsOffByDefaultWithAnInterval(t *testing.T) {
	cfg, err := ParseConfigBytes([]byte("port: 8317\n"))
	if err != nil {
		t.Fatalf("ParseConfigBytes() error = %v", err)
	}
	if cfg.HealthSyncEnabled {
		t.Fatal("health sync is on by default, want off")
	}
	if cfg.HealthSyncIntervalSeconds != 60 {
		t.Fatalf("default interval = %d, want 60", cfg.HealthSyncIntervalSeconds)
	}
}
