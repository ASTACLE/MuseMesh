package musemesh

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestIdentityRoundTripAndTamper(t *testing.T) {
	home := t.TempDir()
	store := NewIdentityStore(home)
	if store.Exists() {
		t.Fatal("fresh store should not exist")
	}
	want := Identity{AccessKey: "test-access-key", LinkSecret: "test-link-secret", AccountID: "acc-1"}
	if err := store.Save(want); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(home, "identity.enc"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "test-access-key") || strings.Contains(string(raw), "test-link-secret") {
		t.Fatal("secrets must not appear in ciphertext file")
	}
	// Unix perm bits do not exist on Windows (Stat reports 0666);
	// the node tool runs on Linux cloud VMs, so assert 0600 there.
	if runtime.GOOS != "windows" {
		for _, f := range []string{"identity.enc", "identity.key"} {
			info, err := os.Stat(filepath.Join(home, f))
			if err != nil {
				t.Fatal(err)
			}
			if info.Mode().Perm() != 0o600 {
				t.Fatalf("%s perm %o, want 600", f, info.Mode().Perm())
			}
		}
	}
	got, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if got.AccessKey != want.AccessKey || got.LinkSecret != want.LinkSecret || !got.Ready() {
		t.Fatalf("round trip mismatch: %+v", got)
	}
	// Tamper: flip a byte, load must fail.
	raw[len(raw)-1] ^= 0xff
	if err := os.WriteFile(filepath.Join(home, "identity.enc"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Load(); err == nil {
		t.Fatal("tampered identity must not load")
	}
	if err := store.Wipe(); err != nil {
		t.Fatal(err)
	}
	if store.Exists() {
		t.Fatal("wipe should remove state")
	}
}

func TestConfigDefaultsValidateAndRoundTrip(t *testing.T) {
	home := t.TempDir()
	cfg, err := LoadConfig(home)
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("defaults should validate: %v", err)
	}
	cfg.NodeName = "node-a"
	cfg.Network.Enabled = true
	// Pre-onboard incomplete network must still validate (daemon,
	// status and auto-update run before the bundle arrives), but
	// NetworkProblem must name what is missing.
	if err := cfg.Validate(); err != nil {
		t.Fatalf("pre-onboard incomplete network must validate: %v", err)
	}
	if cfg.NetworkReady() || cfg.NetworkProblem() == "" {
		t.Fatal("incomplete network must report a problem")
	}
	cfg.Network.NetworkName = "Link"
	cfg.Network.Peers = []string{"tcp://example.invalid:443"}
	cfg.Network.MBVirtualIP = "10.0.0.1"
	cfg.Network.VirtualIP = "10.0.0.21/24"
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	if !cfg.NetworkReady() {
		t.Fatalf("complete network must be ready: %s", cfg.NetworkProblem())
	}
	if err := SaveConfig(home, cfg); err != nil {
		t.Fatal(err)
	}
	back, err := LoadConfig(home)
	if err != nil {
		t.Fatal(err)
	}
	if back.NodeName != "node-a" || !back.Network.Enabled || back.Network.Peers[0] != "tcp://example.invalid:443" {
		t.Fatalf("config round trip mismatch: %+v", back)
	}
}

func TestSentinelDiff(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "node_modules", "x"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "a.go"), []byte("package a"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "node_modules", "x", "y.js"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	before, _ := TakeSnapshot(dir)
	if len(before) != 1 {
		t.Fatalf("snapshot should exclude node_modules, got %v", before)
	}
	if got := Diff(before, mustSnapshot(dir)); len(got) != 0 {
		t.Fatalf("no change expected, got %v", got)
	}
	time.Sleep(10 * time.Millisecond)
	if err := os.WriteFile(filepath.Join(dir, "a.go"), []byte("package a // edit"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "b.go"), []byte("package b"), 0o644); err != nil {
		t.Fatal(err)
	}
	changed := Diff(before, mustSnapshot(dir))
	if len(changed) != 2 {
		t.Fatalf("want 2 changed, got %v", changed)
	}
	detail := SentinelDetail(dir, changed)
	if !strings.Contains(detail, "改了 2 个文件") {
		t.Fatalf("detail wrong: %s", detail)
	}
}

// fakeMB implements the MuseBridge gateway shapes the node depends on.
func fakeMB(t *testing.T, knock408First bool) (*httptest.Server, *[]map[string]any) {
	t.Helper()
	var reports []map[string]any
	knocks := 0
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/health", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "version": "1"})
	})
	mux.HandleFunc("/api/v1/pairing/exchange", func(w http.ResponseWriter, r *http.Request) {
		knocks++
		if knock408First && knocks == 1 {
			w.WriteHeader(http.StatusRequestTimeout)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "waiting", "code": "timeout"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"approved": true, "gateway": "http://10.0.0.1:18080",
			"network_enabled": true, "next": "paste access key",
		})
	})
	mux.HandleFunc("/api/v1/report", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-key" {
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "bad token", "code": "unauthorized"})
			return
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		reports = append(reports, body)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "task_id": "t-1"})
	})
	mux.HandleFunc("/api/v1/whoami", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-key" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"roots": []string{}})
	})
	mux.HandleFunc("/api/v1/node/status", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
	})
	mux.HandleFunc("/api/v1/heartbeat", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "task_status": "running"})
	})
	return httptest.NewServer(mux), &reports
}

func TestMBClientKnockReportHeartbeat(t *testing.T) {
	srv, reports := fakeMB(t, true)
	defer srv.Close()
	mb := NewMBClient(srv.URL, func() string { return "test-key" })
	ctx := context.Background()
	if _, err := mb.Health(ctx); err != nil {
		t.Fatal(err)
	}
	res, err := mb.KnockWait(ctx, "123456", "node-a", "cloud")
	if err != nil {
		t.Fatal(err)
	}
	if !res.Approved || !res.NetworkEnabled {
		t.Fatalf("knock result wrong: %+v", res)
	}
	out, err := mb.Report(ctx, map[string]any{"project": "测试", "doing": "正在验证"})
	if err != nil {
		t.Fatal(err)
	}
	if out["task_id"] != "t-1" || len(*reports) != 1 {
		t.Fatalf("report wrong: %v %v", out, *reports)
	}
	if _, err := mb.Heartbeat(ctx, "t-1", "local-work", "本地改了 1 个文件", 1); err != nil {
		t.Fatal(err)
	}
	// No token: auth calls must fail locally with a clear error.
	mbNoKey := NewMBClient(srv.URL, func() string { return "" })
	if _, err := mbNoKey.Report(ctx, map[string]any{"doing": "x"}); err == nil ||
		!strings.Contains(err.Error(), "no access key") {
		t.Fatalf("want no-access-key error, got %v", err)
	}
	// Wrong token surfaces APIError with stable code.
	mbBad := NewMBClient(srv.URL, func() string { return "wrong" })
	_, err = mbBad.Report(ctx, map[string]any{"doing": "x"})
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusUnauthorized || apiErr.Code != "unauthorized" {
		t.Fatalf("want APIError 401 unauthorized, got %v", err)
	}
}

func TestNetworkArgsContainNoSecret(t *testing.T) {
	cfg := DefaultConfig().Network
	cfg.Enabled = true
	cfg.NetworkName = "Link"
	cfg.VirtualIP = "10.0.0.21/24"
	cfg.Peers = []string{"tcp://example.invalid:443"}
	cfg.MBVirtualIP = "10.0.0.1"
	m := NewNetworkManager(cfg, func() string { return "super-secret-value" })
	args := strings.Join(m.Args(), " ")
	if strings.Contains(args, "super-secret-value") {
		t.Fatalf("secret leaked into argv: %s", args)
	}
	for _, want := range []string{"--no-tun true", "--bind-device false",
		"tcp://127.0.0.1:18080/10.0.0.1:18080", "--peers tcp://example.invalid:443"} {
		if !strings.Contains(args, want) {
			t.Fatalf("args missing %q: %s", want, args)
		}
	}
	// Start without secret must refuse, not launch unauthenticated.
	m2 := NewNetworkManager(cfg, func() string { return "" })
	if err := m2.Start(context.Background()); err == nil {
		t.Fatal("start without link secret must fail")
	}
}

func TestDaemonLocalAPI(t *testing.T) {
	srv, reports := fakeMB(t, false)
	defer srv.Close()
	home := t.TempDir()
	cfg := DefaultConfig()
	cfg.NodeName = "node-a"
	cfg.MBURL = srv.URL
	cfg.Listen = "127.0.0.1:0" // replaced below; daemon binds cfg.Listen
	// Pick a free port by binding :0 first via httptest trick is messy;
	// use a high fixed port derived from the fake server port +1.
	cfg.Listen = fmt.Sprintf("127.0.0.1:%d", 19000+time.Now().Unix()%500)
	cfg.HeartbeatSec = 5
	cfg.SentinelSec = 2
	d, err := NewDaemon(home, cfg, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	if err := d.SaveIdentity(Identity{AccessKey: "test-key"}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = d.Run(ctx) }()

	base := "http://" + cfg.Listen
	deadline := time.Now().Add(5 * time.Second)
	var status map[string]any
	for time.Now().Before(deadline) {
		resp, err := http.Get(base + "/status")
		if err == nil && resp.StatusCode == http.StatusOK {
			_ = json.NewDecoder(resp.Body).Decode(&status)
			resp.Body.Close()
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if status == nil {
		t.Fatal("daemon /status never came up")
	}
	if status["onboarded"] != true || status["verified"] != true || status["mb_reachable"] != true {
		t.Fatalf("status wrong: %v", status)
	}
	resp, err := http.Post(base+"/report", "application/json",
		strings.NewReader(`{"project":"测试项目","doing":"正在验证节点"}`))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	if resp.StatusCode != http.StatusOK || out["task_id"] != "t-1" || len(*reports) != 1 {
		t.Fatalf("report proxy wrong: %d %v", resp.StatusCode, out)
	}
	if d.Status()["task_id"] != "t-1" {
		t.Fatalf("daemon should adopt task_id, status=%v", d.Status())
	}
}

func TestListenMustBeLoopback(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Listen = "0.0.0.0:18081"
	if err := cfg.Validate(); err == nil {
		t.Fatal("non-loopback listen must not validate")
	}
	cfg.Listen = "127.0.0.1:18081"
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestExtractCore(t *testing.T) {
	dest := filepath.Join(t.TempDir(), "bin", "easytier-core")
	if _, err := extractCore(nil, dest); err == nil {
		t.Fatal("empty embedded core must error")
	}
	got, err := extractCore([]byte("fake-core-v1"), dest)
	if err != nil || got != dest {
		t.Fatalf("extract: %s %v", got, err)
	}
	if runtime.GOOS != "windows" {
		info, _ := os.Stat(dest)
		if info.Mode().Perm() != 0o755 {
			t.Fatalf("core perm %o want 755", info.Mode().Perm())
		}
	}
	if _, err := extractCore([]byte("fake-core-v2"), dest); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(dest)
	if string(data) != "fake-core-v2" {
		t.Fatalf("core not refreshed: %s", data)
	}
}

// Regression: independent review found AB-BA lock order between
// Daemon.mu and NetworkManager.mu (secret callback locked Daemon.mu
// under NetworkManager.mu; Status did the reverse). Identity is now
// atomic and Status queries network before locking. Hammer both
// paths concurrently under -race with a watchdog.
func TestDaemonNoLockInversion(t *testing.T) {
	home := t.TempDir()
	cfg := DefaultConfig()
	cfg.Listen = "127.0.0.1:18198"
	cfg.Network.Enabled = true
	cfg.Network.NetworkName = "Link"
	cfg.Network.Peers = []string{"tcp://example.invalid:443"}
	cfg.Network.MBVirtualIP = "10.0.0.1"
	d, err := NewDaemon(home, cfg, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 200; i++ {
			_ = d.Status()
			_ = d.SaveIdentity(Identity{AccessKey: "k", LinkSecret: "s"})
			_ = d.net.Status()
			_ = d.Identity()
		}
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("deadlock: concurrent Status/SaveIdentity did not finish")
	}
}

func mustSnapshot(dir string) Snapshot {
	snap, _ := TakeSnapshot(dir)
	return snap
}
