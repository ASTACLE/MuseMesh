package musemesh

// End-to-end simulation of pairing v2: a fake MuseBridge that
// seals the onboarding bundle exactly per docs/protocol.md, behind
// a fake knock relay that only passes ciphertext through. No real
// secret appears anywhere; the fake bundle values are test strings
// asserted absent from every file and status payload.

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const (
	fakeAccessKey  = "fake-access-key-do-not-leak"
	fakeLinkSecret = "fake-link-secret-do-not-leak"
	fakeCode       = "ABCD-1234"
)

func fakeBundle() PairingBundle {
	return PairingBundle{
		AccessKey: fakeAccessKey, AccountID: "acc-9", AccountName: "副账号",
		LinkNetworkName: "Link", LinkSecret: fakeLinkSecret,
		VirtualIP: "10.0.0.21/24", Peers: []string{"tcp://relay.example:443"},
		MBVirtualIP: "10.0.0.1", MBPort: 18080,
	}
}

// sealBundle is the MB side of the v2 construction, written from
// the protocol spec independently of decryptBundle.
func sealBundle(t *testing.T, nodePubB64, code string, bundle PairingBundle) knockV2Response {
	t.Helper()
	nodePubRaw, err := base64.StdEncoding.DecodeString(nodePubB64)
	if err != nil {
		t.Fatal(err)
	}
	nodePub, err := ecdh.X25519().NewPublicKey(nodePubRaw)
	if err != nil {
		t.Fatal(err)
	}
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	shared, err := eph.ECDH(nodePub)
	if err != nil {
		t.Fatal(err)
	}
	codeHash := sha256.Sum256([]byte(NormalizeInviteCode(code)))
	key, err := hkdf.Key(sha256.New, shared, codeHash[:], "musemesh-pairing-v2", 32)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := gcm(key)
	if err != nil {
		t.Fatal(err)
	}
	plain, _ := json.Marshal(bundle)
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		t.Fatal(err)
	}
	aad := append(append([]byte{}, codeHash[:]...), nodePubRaw...)
	ct := aead.Seal(nil, nonce, plain, aad)
	return knockV2Response{
		Approved:        true,
		EphemeralPubKey: base64.StdEncoding.EncodeToString(eph.PublicKey().Bytes()),
		Nonce:           base64.StdEncoding.EncodeToString(nonce),
		Ciphertext:      base64.StdEncoding.EncodeToString(ct),
	}
}

type fakeMBv2 struct {
	srv          *httptest.Server
	relay        *httptest.Server
	exchanges    atomic.Int32
	reports      atomic.Int32
	pubkeys      []string
	names        []string
	reportBodies []map[string]any
	// behavior knobs
	knock408First int32 // answer 408 this many times first
	always408     atomic.Bool
	rejectCode    atomic.Bool
	tamper        atomic.Bool
	unsigned      atomic.Bool // omit the signature envelope
	signPriv      ed25519.PrivateKey
	signPubB64    string
}

func newFakeMB(t *testing.T) *fakeMBv2 {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeMBv2{signPriv: priv, signPubB64: base64.StdEncoding.EncodeToString(pub)}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v2/pairing/exchange", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Code       string `json:"code"`
			Name       string `json:"name"`
			Avatar     string `json:"avatar"`
			Device     string `json:"device"`
			NodePubKey string `json:"node_pubkey"`
			Protocol   int    `json:"protocol"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		n := f.exchanges.Add(1)
		f.pubkeys = append(f.pubkeys, req.NodePubKey)
		f.names = append(f.names, req.Name)
		if req.Protocol != 2 || req.NodePubKey == "" || req.Name == "" {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "bad v2 knock"})
			return
		}
		if f.rejectCode.Load() || NormalizeInviteCode(req.Code) != NormalizeInviteCode(fakeCode) {
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "invite invalid", "code": "bad_invite"})
			return
		}
		if f.always408.Load() || n <= f.knock408First {
			w.WriteHeader(http.StatusRequestTimeout) // not approved yet: no bundle
			return
		}
		resp := sealBundle(t, req.NodePubKey, req.Code, fakeBundle())
		if !f.unsigned.Load() {
			signFakeBundle(t, f.signPriv, &resp, req.Code, req.NodePubKey)
		}
		if f.tamper.Load() {
			ct, _ := base64.StdEncoding.DecodeString(resp.Ciphertext)
			ct[0] ^= 0xff
			resp.Ciphertext = base64.StdEncoding.EncodeToString(ct)
		}
		_ = json.NewEncoder(w).Encode(resp)
	})
	mux.HandleFunc("/api/v1/health", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "version": "fake"})
	})
	mux.HandleFunc("/api/v1/whoami", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+fakeAccessKey {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"account_id": "acc-9"})
	})
	mux.HandleFunc("/api/v1/report", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+fakeAccessKey {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.reportBodies = append(f.reportBodies, body)
		f.reports.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{"task_id": "t-verify"})
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	// Fake Osaka relay: dumb passthrough under /musemesh-knock.
	target, _ := url.Parse(f.srv.URL)
	proxy := httputil.NewSingleHostReverseProxy(target)
	f.relay = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.URL.Path = strings.TrimPrefix(r.URL.Path, "/musemesh-knock")
		proxy.ServeHTTP(w, r)
	}))
	t.Cleanup(f.relay.Close)
	return f
}

// signFakeBundle stamps the signature envelope exactly as
// MuseBridge signing.go does (independent reimplementation).
func signFakeBundle(t *testing.T, priv ed25519.PrivateKey, resp *knockV2Response, code, nodePubB64 string) {
	t.Helper()
	pub := priv.Public().(ed25519.PublicKey)
	resp.KeyID = KeyFingerprint(pub)
	resp.IssuedAt = time.Now().Unix()
	nonce := make([]byte, 16)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		t.Fatal(err)
	}
	resp.BundleNonce = base64.StdEncoding.EncodeToString(nonce)
	codeHash := sha256.Sum256([]byte(NormalizeInviteCode(code)))
	msg := []byte(strings.Join([]string{
		"musemesh-pairing-v2-bundle", resp.KeyID,
		strconv.FormatInt(resp.IssuedAt, 10), resp.BundleNonce,
		resp.EphemeralPubKey, resp.Nonce, resp.Ciphertext,
		hex.EncodeToString(codeHash[:]), nodePubB64,
	}, "\n"))
	resp.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, msg))
}

func (f *fakeMBv2) config() Config {
	cfg := DefaultConfig()
	cfg.MBSignPubKeys = []string{f.signPubB64}
	cfg.NodeName = "node-test"
	cfg.Device = "cloud"
	cfg.KnockURL = f.relay.URL + "/musemesh-knock"
	cfg.MBURL = f.srv.URL // direct in tests; production reaches MB via the forward
	return cfg
}

func instantSleep(ctx context.Context, d time.Duration) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	default:
		return nil
	}
}

func assertNoPlaintext(t *testing.T, home string) {
	t.Helper()
	err := filepath.Walk(home, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return err
		}
		data, rerr := os.ReadFile(path)
		if rerr != nil {
			return rerr
		}
		for _, secret := range []string{fakeAccessKey, fakeLinkSecret, fakeCode} {
			if strings.Contains(string(data), secret) {
				t.Fatalf("plaintext %q found in %s", secret, path)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestOnboardV2EndToEnd(t *testing.T) {
	f := newFakeMB(t)
	f.knock408First = 1 // unapproved first: 408, no bundle, retry same code
	home := t.TempDir()
	cfg := f.config()
	var logs []string
	res, err := Onboard(context.Background(), home, cfg, " abcd-1234 ", OnboardOptions{
		Sleep: instantSleep,
		Logf:  func(format string, a ...any) { logs = append(logs, format) },
	})
	if err != nil {
		t.Fatal(err)
	}
	if !res.KeyStored || !res.Verified || res.AccountID != "acc-9" || res.VirtualIP != "10.0.0.21/24" {
		t.Fatalf("result wrong: %+v", res)
	}
	if f.exchanges.Load() != 2 || f.reports.Load() != 1 {
		t.Fatalf("exchanges=%d reports=%d", f.exchanges.Load(), f.reports.Load())
	}
	if f.pubkeys[0] == "" || f.pubkeys[0] != f.pubkeys[1] {
		t.Fatalf("retry must reuse same node pubkey: %v", f.pubkeys)
	}
	// Config: network assignment from bundle, no secrets.
	back, err := LoadConfig(home)
	if err != nil {
		t.Fatal(err)
	}
	n := back.Network
	if !n.Enabled || n.NetworkName != "Link" || n.VirtualIP != "10.0.0.21/24" ||
		len(n.Peers) != 1 || n.Peers[0] != "tcp://relay.example:443" ||
		n.MBVirtualIP != "10.0.0.1" || n.MBPort != 18080 {
		t.Fatalf("config network wrong: %+v", n)
	}
	// Identity: secrets + node key, encrypted.
	id, err := NewIdentityStore(home).Load()
	if err != nil {
		t.Fatal(err)
	}
	if id.AccessKey != fakeAccessKey || id.LinkSecret != fakeLinkSecret || id.NodePrivateKey == "" || id.AccountName != "副账号" {
		t.Fatalf("identity wrong: %+v", id)
	}
	assertNoPlaintext(t, home)
	for _, line := range logs {
		if strings.Contains(line, fakeCode) || strings.Contains(line, fakeAccessKey) {
			t.Fatalf("secret in log line: %s", line)
		}
	}
	// Status separates stored/verified/network, leaks nothing.
	d, err := NewDaemon(home, back, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	st := d.Status()
	if st["key_stored"] != true || st["link_secret_stored"] != true || st["node_key_stored"] != true {
		t.Fatalf("status stored fields wrong: %v", st)
	}
	raw, _ := json.Marshal(st)
	if strings.Contains(string(raw), fakeAccessKey) || strings.Contains(string(raw), fakeLinkSecret) {
		t.Fatalf("secret in status: %s", raw)
	}

	// Idempotent: no new invite consumed, re-verifies.
	res2, err := Onboard(context.Background(), home, back, "", OnboardOptions{Sleep: instantSleep})
	if err != nil || !res2.AlreadyOnboarded || !res2.Verified {
		t.Fatalf("idempotent onboard: %+v err=%v", res2, err)
	}
	if f.exchanges.Load() != 2 {
		t.Fatalf("idempotent onboard must not knock again, exchanges=%d", f.exchanges.Load())
	}

	// Bundle re-fetch (--force, same code): same node pubkey, so MB
	// can re-seal; succeeds and keeps the same identity.
	res3, err := Onboard(context.Background(), home, back, fakeCode, OnboardOptions{Sleep: instantSleep, Force: true})
	if err != nil || !res3.Verified {
		t.Fatalf("re-fetch: %+v err=%v", res3, err)
	}
	last := f.pubkeys[len(f.pubkeys)-1]
	if last != f.pubkeys[0] {
		t.Fatalf("re-fetch must reuse node pubkey: %s vs %s", last, f.pubkeys[0])
	}
	assertNoPlaintext(t, home)
}

func TestOnboardWrongCodeRejected(t *testing.T) {
	f := newFakeMB(t)
	home := t.TempDir()
	_, err := Onboard(context.Background(), home, f.config(), "WRONG-CODE", OnboardOptions{Sleep: instantSleep})
	if err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("wrong code must be rejected, err=%v", err)
	}
	id, _ := NewIdentityStore(home).Load()
	if id.AccessKey != "" || id.LinkSecret != "" {
		t.Fatalf("nothing may be stored on wrong code: %+v", id)
	}
	if id.NodePrivateKey == "" {
		t.Fatal("node keypair should persist for retry with a fresh invite")
	}
	cfg, _ := LoadConfig(home)
	if len(cfg.Network.Peers) != 0 || cfg.Network.VirtualIP != "" {
		t.Fatalf("config must stay unassigned: %+v", cfg.Network)
	}
}

func TestOnboardUnapprovedTimeoutThenRetry(t *testing.T) {
	f := newFakeMB(t)
	f.always408.Store(true)
	home := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	blockingSleep := func(ctx context.Context, d time.Duration) error {
		<-ctx.Done()
		return ctx.Err()
	}
	_, err := Onboard(ctx, home, f.config(), fakeCode, OnboardOptions{Sleep: blockingSleep})
	if err == nil {
		t.Fatal("unapproved knock must time out, not onboard")
	}
	id, _ := NewIdentityStore(home).Load()
	if id.AccessKey != "" {
		t.Fatal("no bundle may be stored before approval")
	}
	// Approval arrives later; same code + same pubkey now succeeds.
	f.always408.Store(false)
	res, err := Onboard(context.Background(), home, f.config(), fakeCode, OnboardOptions{Sleep: instantSleep})
	if err != nil || !res.Verified {
		t.Fatalf("retry after approval: %+v err=%v", res, err)
	}
	if f.pubkeys[0] != f.pubkeys[len(f.pubkeys)-1] {
		t.Fatal("pubkey must be stable across timeout retry")
	}
}

func TestOnboardTamperedBundleRejected(t *testing.T) {
	f := newFakeMB(t)
	f.tamper.Store(true)
	home := t.TempDir()
	_, err := Onboard(context.Background(), home, f.config(), fakeCode, OnboardOptions{Sleep: instantSleep})
	// Signature verification runs before decryption, so a
	// tampered ciphertext is caught as a forged bundle.
	if err == nil || !strings.Contains(err.Error(), "signature verification failed") {
		t.Fatalf("tampered bundle must fail signature verification, err=%v", err)
	}
	id, _ := NewIdentityStore(home).Load()
	if id.AccessKey != "" || id.LinkSecret != "" {
		t.Fatalf("tampered bundle must not persist: %+v", id)
	}
	cfg, _ := LoadConfig(home)
	if len(cfg.Network.Peers) != 0 {
		t.Fatalf("tampered bundle must not write config: %+v", cfg.Network)
	}
	assertNoPlaintext(t, home)
}

func TestDecryptBundleWrongCodeAndNode(t *testing.T) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubB64 := base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes())
	resp := sealBundle(t, pubB64, fakeCode, fakeBundle())
	if _, err := decryptBundle(priv, "OTHER-CODE", resp.EphemeralPubKey, resp.Nonce, resp.Ciphertext); err == nil {
		t.Fatal("wrong invite code must not decrypt")
	}
	other, _ := ecdh.X25519().GenerateKey(rand.Reader)
	if _, err := decryptBundle(other, fakeCode, resp.EphemeralPubKey, resp.Nonce, resp.Ciphertext); err == nil {
		t.Fatal("bundle sealed to another node must not decrypt")
	}
	got, err := decryptBundle(priv, " abcd-1234 ", resp.EphemeralPubKey, resp.Nonce, resp.Ciphertext)
	if err != nil || got.AccessKey != fakeAccessKey {
		t.Fatalf("normalized code must decrypt: %+v err=%v", got, err)
	}
}

func TestNodeKeyPersistsAcrossRestart(t *testing.T) {
	home := t.TempDir()
	store := NewIdentityStore(home)
	k1, _, err := ensureNodeKey(store)
	if err != nil {
		t.Fatal(err)
	}
	k2, _, err := ensureNodeKey(NewIdentityStore(home)) // fresh store = restart
	if err != nil {
		t.Fatal(err)
	}
	if string(k1.PublicKey().Bytes()) != string(k2.PublicKey().Bytes()) {
		t.Fatal("node key must be reused across restarts")
	}
	// Unix perm bits do not exist on Windows (Stat reports 0666);
	// the node tool runs on Linux cloud VMs, so assert 0600 there.
	if runtime.GOOS != "windows" {
		info, err := os.Stat(filepath.Join(home, "identity.enc"))
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("identity.enc mode %o want 600", info.Mode().Perm())
		}
	}
}

// A not-yet-onboarded node (network enabled but no peers/secret —
// the stuck v0.1.2 state) must still be able to check for updates
// and run the daemon/status; update availability never depends on
// onboarding.
func TestUpdateCheckBeforeOnboard(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	body := []byte("fake-new-binary")
	sum := sha256.Sum256(body)
	mux := http.NewServeMux()
	var srv *httptest.Server
	mux.HandleFunc("/manifest.json", func(w http.ResponseWriter, r *http.Request) {
		m := UpdateManifest{Version: "v9.9.9", URL: srv.URL + "/musemesh", SHA256: hex.EncodeToString(sum[:])}
		m.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, manifestSignedBytes(m)))
		_ = json.NewEncoder(w).Encode(m)
	})
	srv = httptest.NewServer(mux)
	defer srv.Close()

	home := t.TempDir()
	cfg := DefaultConfig()
	cfg.Network.Enabled = true // enabled but unassigned: pre-onboard
	cfg.UpdateManifestURL = srv.URL + "/manifest.json"
	cfg.UpdatePubKey = base64.StdEncoding.EncodeToString(pub)
	if err := cfg.Validate(); err != nil {
		t.Fatalf("pre-onboard config must validate: %v", err)
	}
	m, err := CheckUpdate(context.Background(), home, cfg)
	if err != nil || m == nil || m.Version != "v9.9.9" {
		t.Fatalf("standalone update check pre-onboard: %+v err=%v", m, err)
	}
	d, err := NewDaemon(home, cfg, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatalf("daemon must construct pre-onboard: %v", err)
	}
	st := d.Status()
	if st["key_stored"] != false || st["onboarded"] != false {
		t.Fatalf("pre-onboard status wrong: %v", st)
	}
	netSt, _ := st["network"].(NetworkStatus)
	if netSt.Ready || netSt.Problem == "" || netSt.Running {
		t.Fatalf("network must honestly report not-ready: %+v", netSt)
	}
	if err := d.net.Start(context.Background()); err == nil {
		t.Fatal("incomplete network must refuse to start")
	}
}

func TestNormalizeInviteCodeMatchesMuseBridgeCanonical(t *testing.T) {
	// MuseBridge canonicalCode: uppercase, spaces and hyphens stripped.
	for in, want := range map[string]string{
		"0123456789abcdef":      "0123456789ABCDEF",
		"0123 4567 89ab cdef":   "0123456789ABCDEF",
		"0123-4567-89AB-CDEF":   "0123456789ABCDEF",
		" 0123-4567 89ab-cdef ": "0123456789ABCDEF",
	} {
		if got := NormalizeInviteCode(in); got != want {
			t.Errorf("NormalizeInviteCode(%q) = %q, want %q", in, got, want)
		}
	}
}
