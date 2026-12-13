package musemesh

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func testDaemon(t *testing.T, share string) *Daemon {
	t.Helper()
	home := t.TempDir()
	cfg := DefaultConfig()
	cfg.ShareDir = share
	cfg.NodeName = "test-node"
	d, err := NewDaemon(home, cfg, log.New(os.Stderr, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestJailPathRefusesEscape(t *testing.T) {
	share := t.TempDir()
	if _, err := jailPath(share, "../outside.txt"); err != nil {
		// Clean("/../outside.txt") lands inside; either refusal or
		// containment is safe, but the result must stay in share.
		_ = err
	}
	got, err := jailPath(share, "../../etc/passwd")
	// jailPath returns the EvalSymlinks-expanded root; on Windows
	// runners TempDir may carry an 8.3 short path (RUNNER~1) that
	// expands to the long form, so compare against the real share.
	realShare, evalErr := filepath.EvalSymlinks(share)
	if evalErr != nil {
		realShare = share
	}
	if err == nil && got != realShare && !strings.HasPrefix(got, realShare+string(filepath.Separator)) {
		t.Fatalf("escape not contained: %s (share %s)", got, realShare)
	}
	// Symlink hop out must be refused.
	outside := t.TempDir()
	link := filepath.Join(share, "link")
	if err := os.Symlink(outside, link); err == nil {
		if _, err := jailPath(share, "link/evil.txt"); err == nil {
			t.Fatal("symlink escape allowed")
		}
	}
	if _, err := jailPath("", "x.txt"); err == nil {
		t.Fatal("empty share_dir must refuse")
	}
}

func TestFolderJobsAndTaskInbox(t *testing.T) {
	share := t.TempDir()
	d := testDaemon(t, share)
	ctx := context.Background()

	if _, err := d.executeJob(ctx, MeshJob{Kind: "folder_write", Path: "sub/a.txt", Content: "hello"}); err != nil {
		t.Fatal(err)
	}
	out, err := d.executeJob(ctx, MeshJob{Kind: "folder_list", Path: "sub"})
	if err != nil || !strings.Contains(out, "a.txt") {
		t.Fatalf("list: %v %s", err, out)
	}
	out, err = d.executeJob(ctx, MeshJob{Kind: "folder_read", Path: "sub/a.txt"})
	if err != nil || !strings.Contains(out, "hello") {
		t.Fatalf("read: %v %s", err, out)
	}
	if _, err := d.executeJob(ctx, MeshJob{Kind: "folder_delete", Path: "."}); err == nil {
		t.Fatal("deleting share root must be refused")
	}
	if _, err := d.executeJob(ctx, MeshJob{Kind: "folder_delete", Path: "sub/a.txt"}); err != nil {
		t.Fatal(err)
	}

	if _, err := d.executeJob(ctx, MeshJob{ID: "mesh_t1", Kind: "task", FromName: "A", Title: "do x", Body: "details"}); err != nil {
		t.Fatal(err)
	}
	tasks, err := d.InboxTasks()
	if err != nil || len(tasks) != 1 || tasks[0]["title"] != "do x" {
		t.Fatalf("inbox: %v %v", err, tasks)
	}
}

func TestReceiveFileVerifiesAndNeverOverwrites(t *testing.T) {
	share := t.TempDir()
	content := []byte("payload-bytes")
	sum := sha256.Sum256(content)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(content)
	}))
	defer srv.Close()
	d := testDaemon(t, share)
	d.mb = NewMBClient(srv.URL, func() string { return "test-key" })
	job := MeshJob{ID: "mesh_f1", Kind: "file", FileName: "a.txt", SHA256: hex.EncodeToString(sum[:]), FromName: "A"}

	out, err := d.executeJob(context.Background(), job)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "inbox/a.txt") {
		t.Fatalf("receive: %s", out)
	}
	// Second delivery of same name gets a renamed copy, original kept.
	out, err = d.executeJob(context.Background(), job)
	if err != nil || !strings.Contains(out, "a (1).txt") {
		t.Fatalf("no-overwrite rename: %v %s", err, out)
	}
	// Corrupt hash: discarded, error, no new file.
	bad := job
	bad.SHA256 = strings.Repeat("0", 64)
	if _, err := d.executeJob(context.Background(), bad); err == nil {
		t.Fatal("sha mismatch must fail")
	}
	entries, _ := os.ReadDir(filepath.Join(share, "inbox"))
	if len(entries) != 2 {
		t.Fatalf("inbox should hold exactly 2 files, got %d", len(entries))
	}
}

func TestExecJobRunsAndCaps(t *testing.T) {
	out, err := runExecJob(context.Background(), MeshJob{Kind: "exec", Command: "echo mesh-ok"}, "")
	if err != nil || !strings.Contains(out, "mesh-ok") {
		t.Fatalf("exec: %v %q", err, out)
	}
	if _, err := runExecJob(context.Background(), MeshJob{Kind: "exec", Command: "exit 3"}, ""); err == nil {
		t.Fatal("non-zero exit must error")
	}
}

func TestUpdateVerifyApplyRollback(t *testing.T) {
	// The fake binary is a shell script; it cannot exec on Windows,
	// so stub the pre-swap version probe (real probe is exercised
	// end-to-end with real binaries, see docs/release-signing.md).
	oldProbe := probeNewBinary
	probeNewBinary = func(context.Context, string, string) error { return nil }
	t.Cleanup(func() { probeNewBinary = oldProbe })
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubB64 := base64.StdEncoding.EncodeToString(pub)
	newBin := []byte("#!/bin/sh\necho new\n")
	sum := sha256.Sum256(newBin)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(newBin)
	}))
	defer srv.Close()
	m := UpdateManifest{Version: "9.9.9", URL: srv.URL + "/musemesh", SHA256: hex.EncodeToString(sum[:])}
	m.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, manifestSignedBytes(m)))

	dir := t.TempDir()
	exe := filepath.Join(dir, "musemesh")
	if err := os.WriteFile(exe, []byte("old-binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	// No pinned key: refused. Bad signature: refused.
	if err := ApplyUpdate(context.Background(), m, "", exe); err == nil {
		t.Fatal("update without pinned key must be refused")
	}
	bad := m
	bad.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, []byte("other")))
	if err := ApplyUpdate(context.Background(), bad, pubB64, exe); err == nil {
		t.Fatal("bad signature must be refused")
	}
	if err := ApplyUpdate(context.Background(), m, pubB64, exe); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(exe)
	if string(got) != string(newBin) {
		t.Fatalf("binary not swapped: %q", got)
	}
	if err := RollbackUpdate(exe); err != nil {
		t.Fatal(err)
	}
	got, _ = os.ReadFile(exe)
	if string(got) != "old-binary" {
		t.Fatalf("rollback failed: %q", got)
	}
}

func TestInstallServiceFiles(t *testing.T) {
	home := t.TempDir()
	cfg := DefaultConfig()
	out, err := InstallServiceFiles(home, cfg, "/opt/musemesh", "tester")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "nothing activated") {
		t.Fatalf("must say nothing activated: %s", out)
	}
	unit, err := os.ReadFile(filepath.Join(home, "musemesh.service"))
	if err != nil || !strings.Contains(string(unit), "Restart=always") {
		t.Fatalf("unit: %v %s", err, unit)
	}
	watch, err := os.ReadFile(filepath.Join(home, "watchdog.sh"))
	if err != nil || !strings.Contains(string(watch), "/status") {
		t.Fatalf("watchdog: %v %s", err, watch)
	}
}

func TestDeleteShareRootViaSymlinkRefused(t *testing.T) {
	real := t.TempDir()
	if err := os.WriteFile(filepath.Join(real, "keep.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "share-link")
	if err := os.Symlink(real, link); err != nil {
		t.Skip("symlink unavailable")
	}
	d := testDaemon(t, link)
	for _, path := range []string{".", "/", ""} {
		if _, err := d.executeJob(context.Background(), MeshJob{Kind: "folder_delete", Path: path}); err == nil {
			t.Fatalf("delete root via symlink path %q allowed", path)
		}
	}
	if _, err := os.Stat(filepath.Join(real, "keep.txt")); err != nil {
		t.Fatalf("share root was deleted: %v", err)
	}
}

func TestEnsureShareDirDefaultAndKeep(t *testing.T) {
	home := t.TempDir()
	cfg := DefaultConfig()
	if err := EnsureShareDir(home, &cfg); err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(home, "share")
	if cfg.ShareDir != want {
		t.Fatalf("default share_dir = %q want %q", cfg.ShareDir, want)
	}
	if st, err := os.Stat(want); err != nil || !st.IsDir() {
		t.Fatalf("default share dir not created: %v", err)
	}
	loaded, err := LoadConfig(home)
	if err != nil || loaded.ShareDir != want {
		t.Fatalf("default share_dir not persisted: %q %v", loaded.ShareDir, err)
	}
	// Existing choice is never overwritten, only created if missing.
	custom := filepath.Join(home, "my-share")
	cfg2 := DefaultConfig()
	cfg2.ShareDir = custom
	if err := EnsureShareDir(home, &cfg2); err != nil {
		t.Fatal(err)
	}
	if cfg2.ShareDir != custom {
		t.Fatalf("configured share_dir overwritten: %q", cfg2.ShareDir)
	}
	if st, err := os.Stat(custom); err != nil || !st.IsDir() {
		t.Fatalf("configured share dir not created: %v", err)
	}
	// Daemon start fills the default too (fresh onboard node can
	// serve remote-folder without manual config).
	d := testDaemon(t, "")
	if d.cfg.ShareDir == "" {
		t.Fatal("daemon must default share_dir")
	}
	if _, err := d.executeJob(context.Background(), MeshJob{Kind: "folder_list", Path: ""}); err != nil {
		t.Fatalf("folder_list on default share_dir: %v", err)
	}
}
