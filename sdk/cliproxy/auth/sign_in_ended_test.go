package auth

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"
)

// A credential whose sign-in has ended is not probed, one that still has a working access token is, and a failure names its credential.
func TestQuotaPollSkipsEndedSignIn(t *testing.T) {
	now := time.Now().UTC()
	for _, tc := range []struct {
		name    string
		expired time.Time
		calls   int
	}{
		{"access token expired", now.Add(-time.Hour), 0},
		{"access token still valid", now.Add(time.Hour), 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := NewManager(nil, nil, nil)
			probe := &quotaProbeExecutor{code: http.StatusTooManyRequests, body: "{}"}
			m.RegisterExecutor(probe)
			ctx := context.Background()
			if _, err := m.Register(ctx, &Auth{ID: "ended", Provider: "codex", Attributes: map[string]string{AttributeAuthKind: AuthKindOAuth}, Metadata: map[string]any{"access_token": "access", "expired": tc.expired.Format(time.RFC3339)}}); err != nil {
				t.Fatal(err)
			}
			m.mu.Lock()
			m.auths["ended"].RequiresSignIn = true
			m.mu.Unlock()
			err := m.PollQuota(ctx, now)
			if probe.calls != tc.calls {
				t.Fatalf("probes = %d, want %d", probe.calls, tc.calls)
			}
			if tc.calls > 0 && (err == nil || !strings.Contains(err.Error(), "ended")) {
				t.Fatalf("error %v does not name the credential", err)
			}
		})
	}
}

// A standby instance waits for half the lead, so the always-on instances refresh first and it still refreshes before expiry when none of them did.
func TestRefreshLeadForStandby(t *testing.T) {
	lead := 4 * time.Hour
	if got := refreshLeadForRole(&lead, false); *got != lead {
		t.Fatalf("always-on lead = %v, want %v", *got, lead)
	}
	if got := refreshLeadForRole(&lead, true); *got != lead/2 {
		t.Fatalf("standby lead = %v, want %v", *got, lead/2)
	}
	if got := refreshLeadForRole(nil, true); got != nil {
		t.Fatalf("lead of a provider without one = %v, want nil", *got)
	}
	now := time.Now()
	expiry := now.Add(3 * time.Hour)
	if !TokenRefreshDue(now, time.Time{}, expiry, 0, refreshLeadForRole(&lead, false)) || TokenRefreshDue(now, time.Time{}, expiry, 0, refreshLeadForRole(&lead, true)) {
		t.Fatal("with three hours left the always-on instance must be due and the standby not")
	}
}
