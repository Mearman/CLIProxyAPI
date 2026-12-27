package store

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/store/replica"
)

// startCascadeNode runs one real node serving a folder from a temporary directory, and returns how to reach it and how to lose it.
func startCascadeNode(t *testing.T, binary, name string) (replica.CascadeConfig, func()) {
	t.Helper()
	dir := t.TempDir()
	config, files := filepath.Join(dir, "config"), filepath.Join(dir, "files")
	for _, d := range []string{config, files} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	_ = listener.Close()
	write := func(file, content string) {
		if errWrite := os.WriteFile(filepath.Join(config, file), []byte(content), 0o600); errWrite != nil {
			t.Fatal(errWrite)
		}
	}
	write("config.toml", "[backends.logins]\nmount = \"logins\"\ntype = \"local\"\n\n[p2p]\nenabled = true\nexposure = \"lan-only\"\n")
	write("logins.toml", fmt.Sprintf("type = \"local\"\nid = \"logins\"\nroot_path = %q\n", files))

	daemon := exec.Command(binary, "--config", config, "start", "--api-only", "--web", "--web-bind", address)
	logFile, err := os.Create(filepath.Join(dir, "daemon.log"))
	if err != nil {
		t.Fatal(err)
	}
	daemon.Stdout, daemon.Stderr = logFile, logFile
	if err = daemon.Start(); err != nil {
		t.Fatal(err)
	}
	stop := func() {
		_ = daemon.Process.Kill()
		_, _ = daemon.Process.Wait()
	}
	t.Cleanup(stop)
	ready := false
	for attempt := 0; attempt < 600 && !ready; attempt++ {
		if resp, errGet := http.Get("http://" + address + "/v1/health"); errGet == nil {
			ready = resp.StatusCode == http.StatusOK
			_ = resp.Body.Close()
		}
		if !ready {
			time.Sleep(100 * time.Millisecond)
		}
	}
	if !ready {
		output, _ := os.ReadFile(logFile.Name())
		t.Fatalf("node %s did not become ready:\n%s", name, output)
	}

	token := func(capability string) string {
		out, errIssue := exec.Command(binary, "--config", config, "token", "issue", "test-device", "--cap", capability, "--scope", "logins",
			"--expires", time.Now().Add(time.Hour).UTC().Format(time.RFC3339), "--json").Output()
		var issued struct {
			Token string `json:"token"`
		}
		if errIssue != nil || json.Unmarshal(out, &issued) != nil || issued.Token == "" {
			t.Fatalf("node %s: issue a %s token: %v", name, capability, errIssue)
		}
		return issued.Token
	}
	return replica.CascadeConfig{
		Name: name, URL: "http://" + address, Folder: "logins", Device: "test-device",
		ReadToken: token("data:read"), WriteToken: token("data:write"), ListToken: token("status:read"),
	}, stop
}

// The store against real Cascade nodes. CASCADE_BIN names a released cascade binary; without it there is nothing to run against.
func TestReplicatedStoreOnCascadeNodes(t *testing.T) {
	binary := os.Getenv("CASCADE_BIN")
	if binary == "" {
		t.Skip("CASCADE_BIN is not set")
	}
	ctx := context.Background()
	var file replica.Config
	stops := make([]func(), 3)
	for i := range stops {
		var target replica.CascadeConfig
		target, stops[i] = startCascadeNode(t, binary, fmt.Sprintf("node%d", i+1))
		file.Targets = append(file.Targets, target)
	}
	data, err := json.Marshal(file)
	if err != nil {
		t.Fatal(err)
	}
	replicas := filepath.Join(t.TempDir(), "replicas.json")
	if err = os.WriteFile(replicas, data, 0o600); err != nil {
		t.Fatal(err)
	}

	writer := instance(t, replicas)
	if err = writer.PutShared(ctx, loginKey, []byte(madeUpLogin)); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"usage/host-a/1", "usage/host-a/2"} {
		if err = writer.PutShared(ctx, key, []byte("made-up")); err != nil {
			t.Fatal(err)
		}
	}
	if err = writer.deleteObject(ctx, "usage/host-a/1"); err != nil {
		t.Fatalf("delete a batch: %v", err)
	}
	if listed, errList := writer.ListShared(ctx, "usage/"); errList != nil || len(listed) != 1 {
		t.Fatalf("batches after deleting one: %v, %v", listed, errList)
	}
	if listed, errList := writer.ListShared(ctx, "cooldown/"); errList != nil || len(listed) != 0 {
		t.Fatalf("a prefix nothing was written to: %v, %v", listed, errList)
	}

	stops[0]()

	other := instance(t, replicas)
	if err = other.SyncAuth(ctx); err != nil {
		t.Fatalf("sync with a node lost: %v", err)
	}
	if got := readSpool(t, other); got != madeUpLogin {
		t.Fatalf("login read back with a node lost: %q", got)
	}
	key := strings.Repeat("b", 64)
	won, err := other.RefreshClaim(ctx, key)
	if err != nil || !won {
		t.Fatalf("claim with a node lost = %v, %v", won, err)
	}
	if again, errAgain := writer.RefreshClaim(ctx, key); errAgain != nil || again {
		t.Fatalf("second claim of the same grant = %v, %v", again, errAgain)
	}
	if err = other.PutShared(ctx, loginKey, []byte(madeUpRotated)); err != nil {
		t.Fatalf("write with a node lost: %v", err)
	}
	if got, errGet := writer.GetShared(ctx, loginKey); errGet != nil || string(got) != madeUpRotated {
		t.Fatalf("rotated login = %q, %v", got, errGet)
	}
}
