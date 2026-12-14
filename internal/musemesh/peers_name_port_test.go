package musemesh

// Regression tests for the v0.3.2 node-side fixes: peers roster,
// collision-free default node name, EasyTier listen-port shift,
// and report project backfill.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

func TestMeshPeersEnvelopeAndAuth(t *testing.T) {
	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/mesh/peers" || r.Method != http.MethodGet {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		gotAuth = r.Header.Get("Authorization")
		_ = json.NewEncoder(w).Encode(map[string]any{"peers": []map[string]any{
			{"account_id": "acc-1", "name": "主号", "online": true, "virtual_ip": "10.0.0.22", "network_up": true, "version": "v0.3.2", "self": true},
			{"account_id": "acc-2", "name": "副账号", "online": false, "virtual_ip": "10.0.0.21", "network_up": false, "self": false},
		}})
	}))
	defer srv.Close()
	mb := NewMBClient(srv.URL, func() string { return "test-key" })
	peers, err := mb.MeshPeers(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if gotAuth != "Bearer test-key" {
		t.Fatalf("auth header %q", gotAuth)
	}
	if len(peers) != 2 || !peers[0].Self || !peers[0].Online || peers[0].VirtualIP != "10.0.0.22" ||
		peers[1].Name != "副账号" || peers[1].Online {
		t.Fatalf("peers wrong: %+v", peers)
	}
	out := FormatPeers(peers)
	for _, want := range []string{"主号", "在线", "10.0.0.22", "acc-1", "本节点", "副账号", "离线", "10.0.0.21"} {
		if !strings.Contains(out, want) {
			t.Fatalf("FormatPeers missing %q:\n%s", want, out)
		}
	}
	if strings.Count(out, "本节点") != 1 {
		t.Fatalf("self marker must appear once:\n%s", out)
	}
}

func TestMeshPeersBareArrayAndOldMB404(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`[{"account_id":"acc-1","name":"n","online":true,"virtual_ip":"10.0.0.2","self":true}]`))
	}))
	defer srv.Close()
	mb := NewMBClient(srv.URL, func() string { return "k" })
	peers, err := mb.MeshPeers(context.Background())
	if err != nil || len(peers) != 1 || peers[0].AccountID != "acc-1" {
		t.Fatalf("bare array: %+v err=%v", peers, err)
	}

	old := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": "not found"})
	}))
	defer old.Close()
	mbOld := NewMBClient(old.URL, func() string { return "k" })
	_, err = mbOld.MeshPeers(context.Background())
	if !errors.Is(err, ErrPeersUnsupported) {
		t.Fatalf("404 must map to ErrPeersUnsupported, got %v", err)
	}
	if !strings.Contains(err.Error(), "升级") || !strings.Contains(err.Error(), "MuseBridge") {
		t.Fatalf("404 error must tell the user to upgrade MB in plain words: %v", err)
	}
}

func TestDaemonPeersForwardAndReportProject(t *testing.T) {
	var reportBody map[string]any
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/mesh/peers", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"peers": []map[string]any{
			{"account_id": "acc-1", "name": "node-a", "online": true, "virtual_ip": "10.0.0.22", "self": true},
		}})
	})
	mux.HandleFunc("/api/v1/report", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&reportBody)
		_ = json.NewEncoder(w).Encode(map[string]any{"task_id": "t-1"})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	home := t.TempDir()
	cfg := DefaultConfig()
	cfg.NodeName = "htch-runtime-ab12"
	cfg.MBURL = srv.URL
	d, err := NewDaemon(home, cfg, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	if err := d.SaveIdentity(Identity{AccessKey: "test-key"}); err != nil {
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	d.handlePeers(rec, httptest.NewRequest(http.MethodGet, "/peers", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"acc-1"`) {
		t.Fatalf("GET /peers: %d %s", rec.Code, rec.Body.String())
	}

	// No project: backfilled from the node name.
	rec = httptest.NewRecorder()
	d.handleReport(rec, httptest.NewRequest(http.MethodPost, "/report",
		strings.NewReader(`{"doing":"正在修文件互传","plan":["查根因"]}`)))
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /report: %d %s", rec.Code, rec.Body.String())
	}
	if reportBody["project"] != "htch-runtime-ab12 任务" {
		t.Fatalf("project backfill wrong: %v", reportBody)
	}
	// Blank project: also backfilled. Supplied project: untouched.
	rec = httptest.NewRecorder()
	d.handleReport(rec, httptest.NewRequest(http.MethodPost, "/report",
		strings.NewReader(`{"project":"  ","doing":"x"}`)))
	if reportBody["project"] != "htch-runtime-ab12 任务" {
		t.Fatalf("blank project backfill wrong: %v", reportBody)
	}
	rec = httptest.NewRecorder()
	d.handleReport(rec, httptest.NewRequest(http.MethodPost, "/report",
		strings.NewReader(`{"project":"MuseMesh 修复","doing":"x"}`)))
	if reportBody["project"] != "MuseMesh 修复" {
		t.Fatalf("supplied project overwritten: %v", reportBody)
	}
}

func TestDaemonPeersOldMBHumanError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()
	cfg := DefaultConfig()
	cfg.NodeName = "node-a"
	cfg.MBURL = srv.URL
	d, err := NewDaemon(t.TempDir(), cfg, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	if err := d.SaveIdentity(Identity{AccessKey: "test-key"}); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	d.handlePeers(rec, httptest.NewRequest(http.MethodGet, "/peers", nil))
	if rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), "升级") {
		t.Fatalf("old MB /peers must surface upgrade hint: %d %s", rec.Code, rec.Body.String())
	}
}

func TestEnsureNodeNameGeneratedPersistedAndStable(t *testing.T) {
	home := t.TempDir()
	cfg := DefaultConfig()
	if err := EnsureNodeName(home, &cfg); err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`-[0-9a-f]{4}$`).MatchString(cfg.NodeName) {
		t.Fatalf("generated name must end -<4 hex>: %q", cfg.NodeName)
	}
	host, _ := os.Hostname()
	if cfg.NodeName == host {
		t.Fatalf("generated name must not be the bare hostname %q", host)
	}
	back, err := LoadConfig(home)
	if err != nil {
		t.Fatal(err)
	}
	if back.NodeName != cfg.NodeName {
		t.Fatalf("persisted name %q != generated %q", back.NodeName, cfg.NodeName)
	}
	// Restart: same name, no regeneration.
	cfg2 := back
	if err := EnsureNodeName(home, &cfg2); err != nil {
		t.Fatal(err)
	}
	if cfg2.NodeName != cfg.NodeName {
		t.Fatalf("name changed across restart: %q -> %q", cfg.NodeName, cfg2.NodeName)
	}
	// Configured name is never changed (and not rewritten).
	home2 := t.TempDir()
	cfg3 := DefaultConfig()
	cfg3.NodeName = "my-node"
	if err := EnsureNodeName(home2, &cfg3); err != nil {
		t.Fatal(err)
	}
	if cfg3.NodeName != "my-node" {
		t.Fatalf("configured name changed: %q", cfg3.NodeName)
	}
	if _, err := os.Stat(filepath.Join(home2, "config.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("existing name must not trigger a config write, stat err=%v", err)
	}
	// Pure builder: sanitizes and falls back.
	if got := defaultNodeName("htch runtime!", []byte{0xab, 0x12}); got != "htch-runtime-ab12" {
		t.Fatalf("defaultNodeName sanitize: %q", got)
	}
	if got := defaultNodeName("", []byte{0x00, 0xff}); got != "musemesh-node-00ff" {
		t.Fatalf("defaultNodeName fallback: %q", got)
	}
}

func TestOnboardEmptyNodeNameGeneratesAndReportsProject(t *testing.T) {
	f := newFakeMB(t)
	home := t.TempDir()
	cfg := f.config()
	cfg.NodeName = "" // the collision case: two clouds, same hostname
	res, err := Onboard(context.Background(), home, cfg, fakeCode, OnboardOptions{Sleep: instantSleep})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Verified {
		t.Fatalf("not verified: %+v", res)
	}
	if len(f.names) != 1 || !regexp.MustCompile(`-[0-9a-f]{4}$`).MatchString(f.names[0]) {
		t.Fatalf("knock name must be generated hostname-<4hex>: %v", f.names)
	}
	back, err := LoadConfig(home)
	if err != nil {
		t.Fatal(err)
	}
	if back.NodeName != f.names[0] {
		t.Fatalf("persisted name %q != knock name %q", back.NodeName, f.names[0])
	}
	if len(f.reportBodies) != 1 || f.reportBodies[0]["project"] != f.names[0]+" 接入验证" {
		t.Fatalf("verify report must carry project: %v", f.reportBodies)
	}
	// Idempotent re-onboard keeps the same name.
	if _, err := Onboard(context.Background(), home, back, "", OnboardOptions{Sleep: instantSleep}); err != nil {
		t.Fatal(err)
	}
	back2, _ := LoadConfig(home)
	if back2.NodeName != f.names[0] {
		t.Fatalf("name changed on re-onboard: %q -> %q", f.names[0], back2.NodeName)
	}
}

func TestPickListenPortShiftsPastOccupied(t *testing.T) {
	occupied := map[int]bool{11010: true, 11011: true}
	port, err := pickListenPort(11010, func(p int) bool { return !occupied[p] })
	if err != nil || port != 11012 {
		t.Fatalf("pick = %d, %v; want 11012", port, err)
	}
	if _, err := pickListenPort(11010, func(int) bool { return false }); err == nil {
		t.Fatal("all occupied must error, not invent a port")
	}
	// Real probe: a held TCP port reads occupied.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	held := ln.Addr().(*net.TCPAddr).Port
	if probePortFree(held) {
		t.Fatalf("probePortFree(%d) = true while held", held)
	}
	port, err = pickListenPort(held, nil)
	if err != nil || port == held {
		t.Fatalf("real pick past held port = %d, %v", port, err)
	}
}

func TestNetworkStartShiftsListenPortAndStatusReportsIt(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fake core is a shell script")
	}
	home := t.TempDir()
	core := filepath.Join(home, "easytier-core")
	if err := os.WriteFile(core, []byte("#!/bin/sh\nsleep 30\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig().Network
	cfg.Enabled = true
	cfg.CorePath = core
	cfg.NetworkName = "Link"
	cfg.VirtualIP = "10.0.0.22/24"
	cfg.Peers = []string{"tcp://relay.example:443"}
	cfg.MBVirtualIP = "10.0.0.1"
	cfg.EgressMode = "direct"
	m := NewNetworkManager(cfg, func() string { return "link-secret" })
	m.Home = home
	// Simulate the main cloud VM: another EasyTier holds 11010/11011.
	m.probePort = func(p int) bool { return p >= 11012 }
	if err := m.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer m.Stop()
	st := m.Status()
	if !st.Running || st.ListenPort != 11012 {
		t.Fatalf("status listen_port wrong: %+v", st)
	}
	args := strings.Join(st.Args, " ")
	for _, want := range []string{"--listeners tcp://0.0.0.0:11012", "--listeners udp://0.0.0.0:11012"} {
		if !strings.Contains(args, want) {
			t.Fatalf("args missing %q: %s", want, args)
		}
	}
	if strings.Contains(args, "11010") {
		t.Fatalf("args must not claim occupied 11010: %s", args)
	}
	// Args() agrees with the running choice.
	if got := strings.Join(m.Args(), " "); !strings.Contains(got, "0.0.0.0:11012") {
		t.Fatalf("Args() disagrees with status: %s", got)
	}
	raw, _ := json.Marshal(st)
	if !strings.Contains(string(raw), fmt.Sprintf(`"listen_port":%s`, strconv.Itoa(11012))) {
		t.Fatalf("status JSON missing listen_port: %s", raw)
	}
}

// Regression (independent re-review): postNodeStatus must report
// name=<node name>. Without it MB's registry node name stays equal
// to the account name and send-file by node name 404s for real.
func TestPostNodeStatusReportsNodeName(t *testing.T) {
	var statusBody map[string]any
	var gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		_ = json.NewDecoder(r.Body).Decode(&statusBody)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
	}))
	defer srv.Close()

	cfg := DefaultConfig()
	cfg.NodeName = "htch-runtime-ab12"
	cfg.MBURL = srv.URL
	d, err := NewDaemon(t.TempDir(), cfg, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	if err := d.SaveIdentity(Identity{AccessKey: "test-key"}); err != nil {
		t.Fatal(err)
	}
	d.postNodeStatus(context.Background())
	if gotPath != "/api/v1/node/status" {
		t.Fatalf("status posted to %q", gotPath)
	}
	if statusBody["name"] != "htch-runtime-ab12" {
		t.Fatalf("node status must carry name=node name, got %v", statusBody)
	}
}

// Regression (independent re-review): MeshPeer must keep MB's
// node_name/status fields, and FormatPeers must show the node name
// when it differs from the account name and mark a non-active
// account 已停用 instead of plain 离线.
func TestMeshPeersNodeNameAndDisabledStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"peers": []map[string]any{
			{"account_id": "acc-1", "name": "主号", "node_name": "htch-runtime-ab12", "status": "active", "online": true, "virtual_ip": "10.0.0.22", "self": true},
			{"account_id": "acc-2", "name": "副账号", "node_name": "副账号", "status": "disabled", "online": false, "virtual_ip": "10.0.0.21", "self": false},
			{"account_id": "acc-3", "name": "旧节点", "online": false, "virtual_ip": "10.0.0.23", "self": false},
		}})
	}))
	defer srv.Close()
	mb := NewMBClient(srv.URL, func() string { return "k" })
	peers, err := mb.MeshPeers(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(peers) != 3 || peers[0].NodeName != "htch-runtime-ab12" || peers[0].Status != "active" ||
		peers[1].NodeName != "副账号" || peers[1].Status != "disabled" {
		t.Fatalf("node_name/status dropped in parse: %+v", peers)
	}
	// Daemon /peers forwarding re-marshals MeshPeer: fields survive.
	raw, _ := json.Marshal(peers)
	for _, want := range []string{`"node_name":"htch-runtime-ab12"`, `"status":"disabled"`} {
		if !strings.Contains(string(raw), want) {
			t.Fatalf("re-marshaled peers missing %s: %s", want, raw)
		}
	}

	out := FormatPeers(peers)
	lines := strings.Split(strings.TrimRight(out, "\n"), "\n")
	if len(lines) != 4 {
		t.Fatalf("want header + 3 rows:\n%s", out)
	}
	// Node name differs from account name: both shown, active+online.
	if !strings.Contains(lines[1], "主号") || !strings.Contains(lines[1], "htch-runtime-ab12") ||
		!strings.Contains(lines[1], "在线") || strings.Contains(lines[1], "已停用") {
		t.Fatalf("self row wrong: %q", lines[1])
	}
	// Node name == account name: not duplicated; disabled is
	// explicit, not just 离线.
	if strings.Count(lines[2], "副账号") != 1 || !strings.Contains(lines[2], "已停用") ||
		strings.Contains(lines[2], "离线") {
		t.Fatalf("disabled row wrong: %q", lines[2])
	}
	// Old MB row without the new fields: plain 离线, no 已停用.
	if !strings.Contains(lines[3], "旧节点") || !strings.Contains(lines[3], "离线") ||
		strings.Contains(lines[3], "已停用") {
		t.Fatalf("legacy row wrong: %q", lines[3])
	}
}
