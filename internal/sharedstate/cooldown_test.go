package sharedstate

import (
	"context"
	"testing"
	"time"

	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

var epoch = time.Date(2030, 1, 1, 12, 0, 0, 0, time.UTC)

func record(authID, model string, retryAfter time.Duration) cliproxyauth.CooldownStateRecord {
	return cliproxyauth.CooldownStateRecord{
		Provider:       "claude",
		AuthID:         authID,
		Model:          model,
		NextRetryAfter: epoch.Add(retryAfter),
		UpdatedAt:      epoch,
	}
}

func newHost(t *testing.T, dir, host string, remote Remote) *CooldownStore {
	t.Helper()
	s, err := NewCooldownStore(CooldownConfig{Dir: dir, Host: host, Remote: remote})
	if err != nil {
		t.Fatalf("NewCooldownStore(%s) error = %v", host, err)
	}
	return s
}

func mustSave(t *testing.T, s *CooldownStore, records ...cliproxyauth.CooldownStateRecord) {
	t.Helper()
	if err := s.Save(context.Background(), records); err != nil {
		t.Fatalf("Save() error = %v", err)
	}
}

func mustSync(t *testing.T, s *CooldownStore) {
	t.Helper()
	if err := s.Sync(context.Background()); err != nil {
		t.Fatalf("Sync() error = %v", err)
	}
}

func loaded(t *testing.T, s *CooldownStore) map[string]time.Time {
	t.Helper()
	records, err := s.Load(context.Background())
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	out := map[string]time.Time{}
	for _, r := range records {
		out[r.AuthID+"|"+r.Model] = r.NextRetryAfter
	}
	return out
}

func TestOneHostLearnsAnotherHostsCooldown(t *testing.T) {
	remote := newFakeRemote()
	a := newHost(t, t.TempDir(), "host-a", remote)
	b := newHost(t, t.TempDir(), "host-b", remote)

	mustSave(t, a, record("login-1", "", time.Hour))
	mustSync(t, a)
	mustSync(t, b)

	got := loaded(t, b)
	if want := epoch.Add(time.Hour); !got["login-1|"].Equal(want) {
		t.Fatalf("host b sees login-1 cooled until %v, want %v", got["login-1|"], want)
	}
}

func TestTheLaterCooldownWinsWhicheverHostWroteIt(t *testing.T) {
	for _, order := range [][2]string{{"host-a", "host-b"}, {"host-b", "host-a"}} {
		remote := newFakeRemote()
		hosts := map[string]*CooldownStore{
			"host-a": newHost(t, t.TempDir(), "host-a", remote),
			"host-b": newHost(t, t.TempDir(), "host-b", remote),
		}
		mustSave(t, hosts["host-a"], record("login-1", "", 10*time.Minute))
		mustSave(t, hosts["host-b"], record("login-1", "", 40*time.Minute))
		for _, name := range order {
			mustSync(t, hosts[name])
		}
		for _, name := range order {
			mustSync(t, hosts[name])
		}
		for name, host := range hosts {
			got := loaded(t, host)["login-1|"]
			if want := epoch.Add(40 * time.Minute); !got.Equal(want) {
				t.Fatalf("order %v: %s sees %v, want the later %v", order, name, got, want)
			}
		}
	}
}

func TestAnEarlierPeerCooldownNeverLowersAHostsOwn(t *testing.T) {
	remote := newFakeRemote()
	a := newHost(t, t.TempDir(), "host-a", remote)
	b := newHost(t, t.TempDir(), "host-b", remote)

	mustSave(t, a, record("login-1", "", 5*time.Minute))
	mustSync(t, a)
	mustSave(t, b, record("login-1", "", time.Hour))
	mustSync(t, b)

	if got, want := loaded(t, b)["login-1|"], epoch.Add(time.Hour); !got.Equal(want) {
		t.Fatalf("host b sees %v after reading the earlier peer cooldown, want its own %v", got, want)
	}
}

func TestCooldownsKeepServingThroughAStoreOutage(t *testing.T) {
	remote := newFakeRemote()
	dirB := t.TempDir()
	a := newHost(t, t.TempDir(), "host-a", remote)
	b := newHost(t, dirB, "host-b", remote)
	mustSave(t, a, record("login-1", "", time.Hour))
	mustSync(t, a)
	mustSync(t, b)

	remote.setDown(true)
	if err := b.Sync(context.Background()); err == nil {
		t.Fatal("Sync() during the outage error = nil, want the store error")
	}
	if got := loaded(t, b)["login-1|"]; got.IsZero() {
		t.Fatal("host b lost the peer cooldown while the store was down")
	}
	mustSave(t, b, record("login-2", "", 2*time.Hour))
	if got := loaded(t, b)["login-2|"]; got.IsZero() {
		t.Fatal("host b could not record a new cooldown while the store was down")
	}

	restarted := newHost(t, dirB, "host-b", remote)
	got := loaded(t, restarted)
	if got["login-1|"].IsZero() || got["login-2|"].IsZero() {
		t.Fatalf("a restart during the outage lost state: %v", got)
	}

	remote.setDown(false)
	mustSync(t, restarted)
	mustSync(t, a)
	if got := loaded(t, a)["login-2|"]; got.IsZero() {
		t.Fatal("the cooldown recorded during the outage never reached the other host")
	}
}

func TestSavingAndLoadingNeverContactTheStore(t *testing.T) {
	remote := newFakeRemote()
	s := newHost(t, t.TempDir(), "host-a", remote)

	mustSave(t, s, record("login-1", "", time.Hour))
	loaded(t, s)

	if remote.callCount() != 0 {
		t.Fatalf("Save and Load made %d store calls, want none", remote.callCount())
	}
}

func TestAnUnchangedSnapshotIsUploadedOnce(t *testing.T) {
	remote := newFakeRemote()
	s := newHost(t, t.TempDir(), "host-a", remote)

	mustSave(t, s, record("login-1", "", time.Hour))
	mustSync(t, s)
	before := remote.version["cooldown/host-a.json"]
	mustSave(t, s, record("login-1", "", time.Hour))
	mustSync(t, s)

	if after := remote.version["cooldown/host-a.json"]; after != before {
		t.Fatalf("the snapshot was uploaded %d times, want once", after)
	}
}

func TestARestartUploadsTheSnapshotItHadNotSent(t *testing.T) {
	remote := newFakeRemote()
	dir := t.TempDir()
	s := newHost(t, dir, "host-a", remote)
	remote.setDown(true)
	mustSave(t, s, record("login-1", "", time.Hour))
	_ = s.Sync(context.Background())
	remote.setDown(false)

	restarted := newHost(t, dir, "host-a", remote)
	mustSync(t, restarted)

	if _, ok := remote.objects["cooldown/host-a.json"]; !ok {
		t.Fatal("the snapshot saved before the restart was never uploaded")
	}
}

func TestSyncSignalsOnlyWhenAnotherHostsStateChanged(t *testing.T) {
	remote := newFakeRemote()
	a := newHost(t, t.TempDir(), "host-a", remote)
	b := newHost(t, t.TempDir(), "host-b", remote)
	mustSave(t, a, record("login-1", "", time.Hour))
	mustSync(t, a)

	mustSync(t, b)
	select {
	case <-b.Changes():
	default:
		t.Fatal("no change signal after reading a new peer snapshot")
	}
	mustSync(t, b)
	select {
	case <-b.Changes():
		t.Fatal("change signal after a sync that read nothing new")
	default:
	}
	mustSync(t, a)
	select {
	case <-a.Changes():
		t.Fatal("a host was told about its own snapshot")
	default:
	}
}
