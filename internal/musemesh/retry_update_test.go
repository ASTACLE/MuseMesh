package musemesh

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

// recordingSleeper captures backoff waits without really sleeping.
func recordingSleeper(waits *[]time.Duration) func(context.Context, time.Duration) error {
	return func(_ context.Context, d time.Duration) error {
		*waits = append(*waits, d)
		return nil
	}
}

func TestRetry429HonorsRetryAfter(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) <= 2 {
			w.Header().Set("Retry-After", "10")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"error":"too many transfers"}`))
			return
		}
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()
	var waits []time.Duration
	c := NewMBClient(srv.URL, func() string { return "k" })
	c.retrySleep = recordingSleeper(&waits)
	if _, err := c.Heartbeat(context.Background(), "t-1", "alive", "x", 0); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 3 {
		t.Fatalf("calls=%d want 3", calls.Load())
	}
	if len(waits) != 2 || waits[0] != 10*time.Second || waits[1] != 10*time.Second {
		t.Fatalf("waits=%v want [10s 10s]", waits)
	}
}

func TestRetry429BackoffWithoutHeaderAndCap(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"error":"busy"}`))
	}))
	defer srv.Close()
	var waits []time.Duration
	c := NewMBClient(srv.URL, func() string { return "k" })
	c.retrySleep = recordingSleeper(&waits)
	_, err := c.Health(context.Background())
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusTooManyRequests {
		t.Fatalf("err=%v want 429 APIError", err)
	}
	if calls.Load() != 4 { // 1 initial + 3 retries, then give up
		t.Fatalf("calls=%d want 4", calls.Load())
	}
	want := []time.Duration{time.Second, 2 * time.Second, 4 * time.Second}
	if len(waits) != len(want) {
		t.Fatalf("waits=%v want %v", waits, want)
	}
	for i := range want {
		if waits[i] != want[i] {
			t.Fatalf("waits=%v want %v", waits, want)
		}
	}
}

func TestRetryAfterParsingAndWaitCap(t *testing.T) {
	now := time.Now()
	if d, ok := parseRetryAfter("7", now); !ok || d != 7*time.Second {
		t.Fatalf("seconds: %v %v", d, ok)
	}
	date := now.Add(90 * time.Second).UTC().Format(http.TimeFormat)
	if d, ok := parseRetryAfter(date, now); !ok || d < 80*time.Second || d > 90*time.Second {
		t.Fatalf("http-date: %v %v", d, ok)
	}
	if _, ok := parseRetryAfter("garbage", now); ok {
		t.Fatal("garbage must not parse")
	}
	if got := retryWait(0, "99999"); got != maxRetryWait {
		t.Fatalf("huge Retry-After must cap at %v, got %v", maxRetryWait, got)
	}
}

func TestKnock429NotRetried(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Retry-After", "1")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"error":"busy"}`))
	}))
	defer srv.Close()
	var waits []time.Duration
	c := NewMBClient(srv.URL, func() string { return "" })
	c.retrySleep = recordingSleeper(&waits)
	_, err := c.Knock(context.Background(), "CODE", "n", "cloud")
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusTooManyRequests {
		t.Fatalf("err=%v want 429", err)
	}
	if calls.Load() != 1 || len(waits) != 0 {
		t.Fatalf("knock must not 429-retry: calls=%d waits=%v", calls.Load(), waits)
	}
	if apiErr.RetryAfter != time.Second {
		t.Fatalf("RetryAfter=%v want 1s", apiErr.RetryAfter)
	}
}

func TestRetryWaitContextCancel(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "60")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()
	c := NewMBClient(srv.URL, func() string { return "k" })
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := c.Health(ctx); err == nil {
		t.Fatal("cancelled wait must error")
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("wait ignored ctx cancellation")
	}
}

func TestSendMeshFile429RewindsAndRetries(t *testing.T) {
	var calls atomic.Int32
	var bodies [][]byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data := make([]byte, 64)
		n, _ := r.Body.Read(data)
		bodies = append(bodies, data[:n])
		if calls.Add(1) == 1 {
			w.Header().Set("Retry-After", "10")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"error":"transfer limit"}`))
			return
		}
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()
	path := filepath.Join(t.TempDir(), "f.bin")
	if err := os.WriteFile(path, []byte("hello-mesh"), 0o600); err != nil {
		t.Fatal(err)
	}
	var waits []time.Duration
	c := NewMBClient(srv.URL, func() string { return "k" })
	c.retrySleep = recordingSleeper(&waits)
	if _, err := c.SendMeshFile(context.Background(), "peer", path); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 2 || len(waits) != 1 || waits[0] != 10*time.Second {
		t.Fatalf("calls=%d waits=%v", calls.Load(), waits)
	}
	if string(bodies[1]) != "hello-mesh" {
		t.Fatalf("retry body not rewound: %q", bodies[1])
	}
}

func TestUpdateProbeFailureKeepsOldBinary(t *testing.T) {
	oldProbe := probeNewBinary
	probeNewBinary = func(context.Context, string, string) error {
		return fmt.Errorf("new binary version probe failed: boom")
	}
	t.Cleanup(func() { probeNewBinary = oldProbe })
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	newBin := []byte("not-a-real-binary")
	sum := sha256.Sum256(newBin)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(newBin)
	}))
	defer srv.Close()
	m := UpdateManifest{Version: "v9.9.9", URL: srv.URL + "/musemesh", SHA256: hex.EncodeToString(sum[:])}
	m.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, manifestSignedBytes(m)))
	dir := t.TempDir()
	exe := filepath.Join(dir, "musemesh")
	if err := os.WriteFile(exe, []byte("old-binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := ApplyUpdate(context.Background(), m, base64.StdEncoding.EncodeToString(pub), exe); err == nil {
		t.Fatal("probe failure must refuse update")
	}
	got, _ := os.ReadFile(exe)
	if string(got) != "old-binary" {
		t.Fatalf("old binary must stay in place, got %q", got)
	}
	if _, err := os.Stat(exe + ".old"); !os.IsNotExist(err) {
		t.Fatal(".old must not be created when probe fails pre-swap")
	}
}

func TestValidateUpdateURL(t *testing.T) {
	for _, ok := range []string{
		"https://example.com/musemesh",
		"http://127.0.0.1:8080/musemesh",
		"http://localhost:8080/manifest.json",
	} {
		if err := validateUpdateURL(ok); err != nil {
			t.Fatalf("%s should pass: %v", ok, err)
		}
	}
	for _, bad := range []string{
		"http://example.com/musemesh",
		"ftp://example.com/musemesh",
		"not-a-url",
		"",
	} {
		if err := validateUpdateURL(bad); err == nil {
			t.Fatalf("%s should be refused", bad)
		}
	}
}

func TestPostUpdateCheckVersionMismatch(t *testing.T) {
	d := testDaemon(t, "")
	oldVersion := Version
	t.Cleanup(func() { Version = oldVersion })
	Version = "v0.1.1"
	if err := d.postUpdateCheckError(updateState{AppliedVersion: "v0.1.1", PendingCheck: true}); err != nil {
		t.Fatalf("matching version must pass: %v", err)
	}
	if err := d.postUpdateCheckError(updateState{AppliedVersion: "v0.2.0", PendingCheck: true}); err == nil {
		t.Fatal("version mismatch must fail the health gate")
	}
	Version = "dev"
	if err := d.postUpdateCheckError(updateState{AppliedVersion: "v0.2.0", PendingCheck: true}); err != nil {
		t.Fatalf("dev build skips version check: %v", err)
	}
}
