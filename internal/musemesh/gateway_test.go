package musemesh

import (
	"context"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func gatewayTestDaemon(t *testing.T, mb http.Handler) *Daemon {
	t.Helper()
	srv := httptest.NewServer(mb)
	t.Cleanup(srv.Close)
	cfg := DefaultConfig()
	cfg.NodeName = "gw-test"
	cfg.MBURL = srv.URL
	d, err := NewDaemon(t.TempDir(), cfg, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	if err := d.SaveIdentity(Identity{AccessKey: "gw-secret-key"}); err != nil {
		t.Fatal(err)
	}
	return d
}

func gatewayCall(t *testing.T, d *Daemon, payload string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/gateway", strings.NewReader(payload))
	req.RemoteAddr = "127.0.0.1:54321"
	d.handleGateway(rec, req)
	return rec
}

// Whitelist: only /api/v1/... may pass. Management surfaces, absolute
// URLs, backslashes and traversal (raw or encoded) are refused
// before anything reaches MB.
func TestGatewayWhitelistRejects(t *testing.T) {
	hit := false
	d := gatewayTestDaemon(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hit = true
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
	}))
	for _, path := range []string{
		"/local/v1/accounts", "/api/v1", "/api/v2/report", "/",
		"https://example.com/api/v1/roots", "//example.com/api/v1/roots",
		"/api/v1/../local/v1/accounts", "/api/v1/%2e%2e/local/v1/accounts",
		`/api/v1\roots`, "api/v1/roots", "",
	} {
		payload, _ := json.Marshal(map[string]any{"method": "GET", "path": path})
		rec := gatewayCall(t, d, string(payload))
		if rec.Code != http.StatusForbidden && rec.Code != http.StatusBadRequest {
			t.Errorf("path %q: got %d %s, want refusal", path, rec.Code, rec.Body.String())
		}
	}
	if hit {
		t.Fatal("refused paths must never reach MB")
	}
	// Method whitelist.
	rec := gatewayCall(t, d, `{"method":"DELETE","path":"/api/v1/roots"}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("DELETE: got %d, want 400", rec.Code)
	}
	// Non-loopback caller refused even for a whitelisted path.
	rec = httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/gateway",
		strings.NewReader(`{"method":"GET","path":"/api/v1/roots"}`))
	req.RemoteAddr = "192.168.1.50:54321"
	d.handleGateway(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("non-loopback: got %d, want 403", rec.Code)
	}
	if hit {
		t.Fatal("non-loopback call must never reach MB")
	}
}

// Forwarding attaches the node's access key, passes method/path/
// query/body through, and returns MB's status + body verbatim —
// including refusals (report gate 403) the caller must act on. The
// key never appears in the response.
func TestGatewayForwardsWithAuthAndPassthrough(t *testing.T) {
	var gotAuth, gotMethod, gotURI string
	var gotBody map[string]any
	d := gatewayTestDaemon(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotMethod = r.Method
		gotURI = r.URL.RequestURI()
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		if r.URL.Path == "/api/v1/exec" {
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "先报计划", "code": "report_required"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"roots": []string{"muse"}})
	}))

	rec := gatewayCall(t, d, `{"method":"GET","path":"/api/v1/list?root=muse&path=."}`)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"muse"`) {
		t.Fatalf("GET forward: %d %s", rec.Code, rec.Body.String())
	}
	if gotAuth != "Bearer gw-secret-key" {
		t.Fatalf("auth not attached by daemon: %q", gotAuth)
	}
	if gotMethod != http.MethodGet || gotURI != "/api/v1/list?root=muse&path=." {
		t.Fatalf("method/uri mangled: %s %s", gotMethod, gotURI)
	}
	if strings.Contains(rec.Body.String(), "gw-secret-key") {
		t.Fatal("access key echoed in response")
	}

	rec = gatewayCall(t, d, `{"method":"POST","path":"/api/v1/exec","body":{"command":"echo hi","task_id":"t-1"}}`)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("MB 403 must pass through, got %d %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "report_required") {
		t.Fatalf("MB refusal body must pass through: %s", rec.Body.String())
	}
	if gotBody["command"] != "echo hi" || gotBody["task_id"] != "t-1" {
		t.Fatalf("body mangled: %v", gotBody)
	}
}

// Egress auto-probe root-cause regression: an interceptor that
// accepts TCP and immediately sends a banner must NOT count as
// direct-reachable (that misjudgment left the main node's ET
// forward dead); a silent peer (real EasyTier waits for the client
// handshake) does.
func TestDirectProbeRejectsInterceptorBanner(t *testing.T) {
	banner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer banner.Close()
	go func() {
		for {
			c, err := banner.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte("muse: Other TCP connections is turned off\r\n"))
			_ = c.Close()
		}
	}()
	if anyDirectReachable(context.Background(), []string{"tcp://" + banner.Addr().String()}) {
		t.Fatal("banner-sending interceptor counted as direct reachable")
	}

	silent, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	go func() {
		for {
			c, err := silent.Accept()
			if err != nil {
				return
			}
			go func() {
				time.Sleep(2 * time.Second)
				_ = c.Close()
			}()
		}
	}()
	if !anyDirectReachable(context.Background(), []string{"tcp://" + silent.Addr().String()}) {
		t.Fatal("silent peer must count as direct reachable")
	}
}
