package config

import "testing"

func TestLogSyncIsReadFromTheV8Layout(t *testing.T) {
	cfg, err := ParseConfigBytes([]byte(`
observability:
  logs:
    logging-to-file: true
    log-sync-enabled: true
    log-sync-interval-seconds: 30
`))
	if err != nil {
		t.Fatalf("ParseConfigBytes() error = %v", err)
	}
	if !cfg.LogSyncEnabled || !cfg.LoggingToFile || cfg.LogSyncIntervalSeconds != 30 {
		t.Fatalf("log sync = %v, logging to file = %v, interval = %d, want true, true and 30", cfg.LogSyncEnabled, cfg.LoggingToFile, cfg.LogSyncIntervalSeconds)
	}
}

func TestLogSyncIsOffByDefaultWithAnInterval(t *testing.T) {
	cfg, err := ParseConfigBytes([]byte("port: 8317\n"))
	if err != nil {
		t.Fatalf("ParseConfigBytes() error = %v", err)
	}
	if cfg.LogSyncEnabled {
		t.Fatal("log sync is on by default, want off")
	}
	if cfg.LogSyncIntervalSeconds != 60 {
		t.Fatalf("default interval = %d, want 60", cfg.LogSyncIntervalSeconds)
	}
}
