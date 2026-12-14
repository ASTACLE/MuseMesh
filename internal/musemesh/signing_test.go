package musemesh

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Forged bundle: sealed correctly to the node key (anyone can do
// that) but signed by an attacker's key, or not signed at all.
// Both must be refused before decryption and nothing persisted.
func TestOnboardForgedAndUnsignedBundleRejected(t *testing.T) {
	// Unsigned (old MB / relay fabrication).
	f := newFakeMB(t)
	f.unsigned.Store(true)
	home := t.TempDir()
	_, err := Onboard(context.Background(), home, f.config(), fakeCode,
		OnboardOptions{Sleep: instantSleep})
	if err == nil || !strings.Contains(err.Error(), "unsigned") {
		t.Fatalf("unsigned bundle must be refused, err=%v", err)
	}
	if id, _ := NewIdentityStore(home).Load(); id.AccessKey != "" {
		t.Fatal("unsigned bundle persisted secrets")
	}
	// Signed by a different (attacker) key than the pinned one.
	f2 := newFakeMB(t)
	_, attackerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f2.signPriv = attackerPriv // config() still pins the real key
	home2 := t.TempDir()
	_, err = Onboard(context.Background(), home2, f2.config(), fakeCode,
		OnboardOptions{Sleep: instantSleep})
	if err == nil || !strings.Contains(err.Error(), "unknown key") {
		t.Fatalf("attacker-signed bundle must be refused, err=%v", err)
	}
	if id, _ := NewIdentityStore(home2).Load(); id.AccessKey != "" {
		t.Fatal("forged bundle persisted secrets")
	}
	// No pin at all: refuse before knocking.
	f3 := newFakeMB(t)
	cfg := f3.config()
	cfg.MBSignPubKeys = nil
	// Built-in pin may be filled in release builds; only assert
	// the refusal when it is empty.
	if len(PinnedMBSignPubKeys) == 0 {
		if _, err := Onboard(context.Background(), t.TempDir(), cfg, fakeCode,
			OnboardOptions{Sleep: instantSleep}); err == nil ||
			!strings.Contains(err.Error(), "no MuseBridge signing key pinned") {
			t.Fatalf("unpinned onboard must refuse, err=%v", err)
		}
		if f3.exchanges.Load() != 0 {
			t.Fatal("unpinned onboard must not knock")
		}
	}
}

// Replay window + binding: stale issued_at, wrong invite code,
// and a bundle signed for another node all fail verification.
func TestVerifyBundleSignatureWindowAndBinding(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keys := map[string]ed25519.PublicKey{KeyFingerprint(pub): pub}
	nodePub := make([]byte, 32)
	for i := range nodePub {
		nodePub[i] = byte(i + 1)
	}
	mk := func(issuedAt int64) knockV2Response {
		resp := knockV2Response{
			Approved: true, EphemeralPubKey: "eph", Nonce: "n", Ciphertext: "ct",
		}
		signFakeBundle(t, priv, &resp, fakeCode, base64.StdEncoding.EncodeToString(nodePub))
		if issuedAt != 0 {
			// Re-sign with the shifted timestamp so only the
			// window check can fail.
			resp.IssuedAt = issuedAt
			codeHash := sha256.Sum256([]byte(NormalizeInviteCode(fakeCode)))
			msg := []byte(strings.Join([]string{
				"musemesh-pairing-v2-bundle", resp.KeyID,
				jsonNumber(issuedAt), resp.BundleNonce,
				resp.EphemeralPubKey, resp.Nonce, resp.Ciphertext,
				hex.EncodeToString(codeHash[:]),
				base64.StdEncoding.EncodeToString(nodePub),
			}, "\n"))
			resp.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, msg))
		}
		return resp
	}
	now := time.Now()
	if err := verifyBundleSignature(mk(0), fakeCode, nodePub, keys, now); err != nil {
		t.Fatalf("fresh signed bundle must verify: %v", err)
	}
	if err := verifyBundleSignature(mk(now.Add(-time.Hour).Unix()), fakeCode, nodePub, keys, now); err == nil ||
		!strings.Contains(err.Error(), "replay window") {
		t.Fatalf("stale bundle must be refused, err=%v", err)
	}
	if err := verifyBundleSignature(mk(now.Add(time.Hour).Unix()), fakeCode, nodePub, keys, now); err == nil ||
		!strings.Contains(err.Error(), "replay window") {
		t.Fatalf("future bundle must be refused, err=%v", err)
	}
	if err := verifyBundleSignature(mk(0), "OTHER-CODE", nodePub, keys, now); err == nil {
		t.Fatal("bundle signed for another invite code must fail")
	}
	otherNode := make([]byte, 32)
	if err := verifyBundleSignature(mk(0), fakeCode, otherNode, keys, now); err == nil {
		t.Fatal("bundle signed for another node must fail")
	}
}

func jsonNumber(v int64) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// Update manifest v2: tampering any signed field fails; unknown
// key fails; legacy manifests still verify; a downgrade replay
// older than the highest seen version is refused by CheckUpdate.
func TestUpdateManifestV2TamperAndDowngrade(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubB64 := base64.StdEncoding.EncodeToString(pub)
	sign := func(m UpdateManifest) UpdateManifest {
		m.KeyID = KeyFingerprint(pub)
		m.IssuedAt = time.Now().Unix()
		m.Signature = base64.StdEncoding.EncodeToString(
			ed25519.Sign(priv, manifestSignedBytes(m)))
		return m
	}
	good := sign(UpdateManifest{
		Version: "v9.9.9", URL: "https://example.invalid/musemesh",
		SHA256: strings.Repeat("a", 64),
	})
	if err := VerifyManifestWithKeys(good, []string{pubB64}); err != nil {
		t.Fatalf("v2 manifest must verify: %v", err)
	}
	for name, mutate := range map[string]func(*UpdateManifest){
		"version":   func(m *UpdateManifest) { m.Version = "v9.9.10" },
		"url":       func(m *UpdateManifest) { m.URL = "https://evil.invalid/x" },
		"sha256":    func(m *UpdateManifest) { m.SHA256 = strings.Repeat("b", 64) },
		"issued_at": func(m *UpdateManifest) { m.IssuedAt++ },
		"key_id":    func(m *UpdateManifest) { m.KeyID = "0000000000000000" },
	} {
		m := good
		mutate(&m)
		if err := VerifyManifestWithKeys(m, []string{pubB64}); err == nil {
			t.Errorf("tampered %s must fail verification", name)
		}
	}
	if err := VerifyManifestWithKeys(good, nil); err == nil {
		t.Error("no trusted key must refuse")
	}
	// Legacy manifest (pre-v2 signing) still verifies.
	legacy := UpdateManifest{
		Version: "v9.9.8", URL: "https://example.invalid/musemesh",
		SHA256: strings.Repeat("c", 64),
	}
	legacy.Signature = base64.StdEncoding.EncodeToString(
		ed25519.Sign(priv, manifestSignedBytes(legacy)))
	if err := VerifyManifestWithKeys(legacy, []string{pubB64}); err != nil {
		t.Fatalf("legacy manifest must verify: %v", err)
	}

	// Downgrade replay: node has seen v9.9.9 verified; a manifest
	// for v9.9.8 (validly signed, newer than the running dev
	// build) must be refused as older than highest-seen.
	home := t.TempDir()
	d := &Daemon{home: home, cfg: DefaultConfig()}
	st := d.loadUpdateState()
	st.HighestSeenVersion = "v9.9.9"
	d.saveUpdateState(st)
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m := sign(UpdateManifest{
			Version: "v9.9.8", URL: srv.URL + "/musemesh",
			SHA256: strings.Repeat("d", 64),
		})
		_ = json.NewEncoder(w).Encode(m)
	}))
	defer srv.Close()
	cfg := DefaultConfig()
	cfg.UpdateManifestURL = srv.URL + "/manifest.json"
	cfg.UpdatePubKey = pubB64
	if _, err := CheckUpdate(context.Background(), home, cfg); err == nil ||
		!strings.Contains(err.Error(), "downgrade replay") {
		t.Fatalf("downgrade replay must be refused, err=%v", err)
	}
}
