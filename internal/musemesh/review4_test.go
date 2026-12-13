package musemesh

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Review round 4, medium 5: cooldown distinguishes a defective
// version (long) from a transient failure (short), carries an
// expiry, decodes the legacy boolean format, and the state file is
// written atomically with no temp leftovers.
func TestUpdateCooldownClassesExpiryAndAtomicState(t *testing.T) {
	d := testDaemon(t, "")
	now := time.Now()
	st := updateState{}
	st.cool("v9.9.9", now.Add(badVersionCooldown))
	st.cool("v9.9.8", now.Add(transientCooldown))
	st.cool("v0.0.1", now.Add(-time.Hour)) // already expired
	if !st.cooled("v9.9.9", now) || !st.cooled("v9.9.8", now) {
		t.Fatal("fresh cooldowns must be active")
	}
	if st.cooled("v9.9.8", now.Add(2*time.Hour)) {
		t.Fatal("transient cooldown must expire")
	}
	if !st.cooled("v9.9.9", now.Add(24*time.Hour)) {
		t.Fatal("bad-version cooldown must outlast a day")
	}
	if st.cooled("v0.0.1", now) {
		t.Fatal("expired cooldown must not block")
	}
	if badVersionCooldown <= transientCooldown {
		t.Fatal("bad version must cool longer than transient")
	}

	d.saveUpdateState(st)
	loaded := d.loadUpdateState()
	if !loaded.cooled("v9.9.9", now) || !loaded.cooled("v9.9.8", now) {
		t.Fatalf("cooldowns lost in save/load: %+v", loaded.Cooled)
	}
	entries, err := os.ReadDir(d.home)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".update-state-") {
			t.Fatalf("atomic save left temp file %s", e.Name())
		}
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(d.updateStatePath())
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("update-state mode %o want 600", info.Mode().Perm())
		}
	}
	// Overwrite in place (rename over existing) keeps working.
	st.AppliedVersion = "v9.9.10"
	d.saveUpdateState(st)
	if got := d.loadUpdateState().AppliedVersion; got != "v9.9.10" {
		t.Fatalf("applied version after overwrite: %q", got)
	}

	// Legacy v0.1.1 boolean format decodes to a bounded cooldown,
	// not forever and not a load failure.
	if err := os.WriteFile(d.updateStatePath(),
		[]byte(`{"applied_version":"v0.1.1","cooled":{"v0.1.2":true}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	legacy := d.loadUpdateState()
	if legacy.AppliedVersion != "v0.1.1" {
		t.Fatalf("legacy applied version lost: %+v", legacy)
	}
	if !legacy.cooled("v0.1.2", now) || legacy.cooled("v0.1.2", now.Add(48*time.Hour)) {
		t.Fatal("legacy cooldown must be active now and expire within days")
	}
}

// Failure classification: server/network trouble is transient, a
// hash mismatch against the signed manifest is a bad version.
func TestApplyUpdateFailureClassification(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubB64 := base64.StdEncoding.EncodeToString(pub)
	mkManifest := func(url string, body []byte) UpdateManifest {
		sum := sha256.Sum256(body)
		m := UpdateManifest{Version: "v9.9.9", URL: url, SHA256: hex.EncodeToString(sum[:])}
		m.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, manifestSignedBytes(m)))
		return m
	}
	exe := filepath.Join(t.TempDir(), "musemesh")
	if err := os.WriteFile(exe, []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}

	// HTTP 500 from the download server: transient.
	srv500 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv500.Close()
	err = ApplyUpdate(context.Background(), mkManifest(srv500.URL+"/musemesh", []byte("new")), pubB64, exe)
	if err == nil || isBadVersion(err) {
		t.Fatalf("http 500 must be transient, got %v", err)
	}

	// Bytes that do not match the signed hash: bad version.
	srvBad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("tampered"))
	}))
	defer srvBad.Close()
	err = ApplyUpdate(context.Background(), mkManifest(srvBad.URL+"/musemesh", []byte("expected")), pubB64, exe)
	if err == nil || !isBadVersion(err) {
		t.Fatalf("sha mismatch must be bad version, got %v", err)
	}
}

// Redirects may never downgrade https to plaintext http off-loopback.
func TestUpdateRedirectDowngradeRefused(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://example.com/musemesh", http.StatusFound)
	}))
	defer srv.Close()
	_, err := updateHTTPClient(5 * time.Second).Get(srv.URL + "/manifest.json")
	if err == nil || !strings.Contains(err.Error(), "https") {
		t.Fatalf("downgrade redirect must be refused, got %v", err)
	}
	// Same-scheme loopback redirect still works (local test servers).
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/a" {
			http.Redirect(w, r, "/b", http.StatusFound)
			return
		}
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv2.Close()
	resp, err := updateHTTPClient(5 * time.Second).Get(srv2.URL + "/a")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "ok" {
		t.Fatalf("loopback redirect body %q", body)
	}
}

// The version probe matches the whole report exactly: v0.1.20 must
// not pass for a v0.1.2 manifest.
func TestProbeNewBinaryExactVersion(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell-script fake binary")
	}
	dir := t.TempDir()
	script := filepath.Join(dir, "musemesh")
	write := func(version string) {
		content := fmt.Sprintf("#!/bin/sh\necho 'musemesh %s'\n", version)
		if err := os.WriteFile(script, []byte(content), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write("v0.1.20")
	if err := probeNewBinary(context.Background(), script, "v0.1.2"); err == nil {
		t.Fatal("v0.1.20 must not pass probe for v0.1.2")
	}
	write("v0.1.2")
	if err := probeNewBinary(context.Background(), script, "v0.1.2"); err != nil {
		t.Fatalf("exact version must pass probe: %v", err)
	}
}

// A huge Retry-After must cap, never overflow into a negative wait.
func TestParseRetryAfterOverflow(t *testing.T) {
	now := time.Now()
	d, ok := parseRetryAfter("9999999999", now)
	if !ok || d <= 0 || d > 31*24*time.Hour {
		t.Fatalf("huge Retry-After: %v ok=%v", d, ok)
	}
	if got := retryWait(0, "9999999999"); got != maxRetryWait {
		t.Fatalf("retryWait huge hint: %v want cap %v", got, maxRetryWait)
	}
	if _, ok := parseRetryAfter("99999999999999999999999", now); ok {
		t.Fatal("unparseable huge hint must fall back to backoff")
	}
}

// Review round 4, medium 6: large uploads send Expect: 100-continue
// so a pre-body refusal (429 here, body never read by the server)
// reaches the client as a status it can back off from, and the
// retry then delivers the whole file.
func TestSendMeshFileExpectContinue429(t *testing.T) {
	var calls atomic.Int32
	var sawExpect atomic.Bool
	var retryBytes atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Expect") == "100-continue" {
			sawExpect.Store(true)
		}
		if calls.Add(1) == 1 {
			// Refuse before reading the body, like MB's limit checks.
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"error":"too many transfers"}`))
			return
		}
		n, _ := io.Copy(io.Discard, r.Body)
		retryBytes.Store(n)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()
	path := filepath.Join(t.TempDir(), "big.bin")
	content := make([]byte, 4<<20)
	for i := range content {
		content[i] = byte(i)
	}
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	var waits []time.Duration
	c := NewMBClient(srv.URL, func() string { return "k" })
	c.retrySleep = recordingSleeper(&waits)
	if _, err := c.SendMeshFile(context.Background(), "peer", path); err != nil {
		t.Fatal(err)
	}
	if !sawExpect.Load() {
		t.Fatal("upload did not send Expect: 100-continue")
	}
	if calls.Load() != 2 || retryBytes.Load() != int64(len(content)) {
		t.Fatalf("calls=%d retryBytes=%d want 2/%d", calls.Load(), retryBytes.Load(), len(content))
	}
}
