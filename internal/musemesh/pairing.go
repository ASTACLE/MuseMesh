package musemesh

// Pairing protocol v2 (docs/protocol.md): the node generates an
// X25519 keypair locally, knocks on the public https knock endpoint
// with only the invite code + node public key, and after the user
// approves in MuseBridge, MB returns the onboarding bundle
// (access key, link secret, network assignment) sealed to the node
// public key. No secret ever travels in plaintext, and no human has
// to paste a key or a network password into a dialog: the private
// key never leaves this machine, the knock relay only forwards
// ciphertext, and the invite code is bound into the key derivation
// so a bundle sealed for another code/node cannot be opened here.
//
// Construction (sealed-box shape, cf. libsodium sealed boxes /
// HPKE RFC 9180; see docs/protocol.md 社区依据): MB picks a fresh
// ephemeral X25519 keypair per bundle, ECDH against the node public
// key, HKDF-SHA256 (salt = sha256(normalized invite code),
// info = "musemesh-pairing-v2") derives the AES-256-GCM key, and
// AAD = sha256(normalized invite code) || node public key bytes
// binds the ciphertext to this invite and this node.

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// DefaultKnockURL is the public https knock relay (Osaka). It only
// forwards the exchange to MuseBridge; the bundle it carries back
// is sealed to the node key, so the relay cannot read it.
// Parameterized via config knock_url; nothing else about the
// deployment is baked in.
const DefaultKnockURL = "https://celiitae.dynv6.net:8443/musemesh-knock"

const pairingInfo = "musemesh-pairing-v2"

// NormalizeInviteCode is the one spelling of an invite code, byte-
// identical to MuseBridge's canonicalCode: upper-case, grouping
// spaces/hyphens stripped. The code the user copies, the code sent
// on the wire, and the code bound into the bundle derivation must
// all match, or decryption fails after a successful knock.
func NormalizeInviteCode(code string) string {
	c := strings.ToUpper(strings.Join(strings.Fields(code), ""))
	return strings.ReplaceAll(c, "-", "")
}

// PairingBundle is the decrypted v2 onboarding bundle. AccessKey and
// LinkSecret go to the encrypted identity store only; the rest is
// non-secret network assignment written to config.json.
type PairingBundle struct {
	AccessKey       string   `json:"access_key"`
	AccountID       string   `json:"account_id"`
	AccountName     string   `json:"account_name"`
	LinkNetworkName string   `json:"link_network_name"`
	LinkSecret      string   `json:"link_secret"`
	VirtualIP       string   `json:"virtual_ip"`
	Peers           []string `json:"peers"`
	MBVirtualIP     string   `json:"mb_virtual_ip"`
	MBPort          int      `json:"mb_port"`
}

// validate checks the bundle is complete and sane before anything
// is persisted: a malformed bundle must not half-onboard the node.
func (b PairingBundle) validate() error {
	if strings.TrimSpace(b.AccessKey) == "" {
		return errors.New("pairing bundle missing access_key")
	}
	if strings.TrimSpace(b.LinkSecret) == "" {
		return errors.New("pairing bundle missing link_secret")
	}
	if strings.TrimSpace(b.LinkNetworkName) == "" {
		return errors.New("pairing bundle missing link_network_name")
	}
	if ip, _, err := net.ParseCIDR(strings.TrimSpace(b.VirtualIP)); err != nil || ip == nil {
		if net.ParseIP(strings.TrimSpace(b.VirtualIP)) == nil {
			return fmt.Errorf("pairing bundle virtual_ip %q is not an IP/CIDR", b.VirtualIP)
		}
	}
	if len(b.Peers) == 0 {
		return errors.New("pairing bundle missing peers")
	}
	for _, p := range b.Peers {
		u, err := url.Parse(strings.TrimSpace(p))
		if err != nil || u.Host == "" || (u.Scheme != "tcp" && u.Scheme != "udp" && u.Scheme != "ws" && u.Scheme != "wss") {
			return fmt.Errorf("pairing bundle peer %q is not a tcp/udp/ws/wss URI", p)
		}
	}
	if net.ParseIP(strings.TrimSpace(b.MBVirtualIP)) == nil {
		return fmt.Errorf("pairing bundle mb_virtual_ip %q is not an IP", b.MBVirtualIP)
	}
	if b.MBPort <= 0 || b.MBPort > 65535 {
		return fmt.Errorf("pairing bundle mb_port %d out of range", b.MBPort)
	}
	return nil
}

// ensureNodeKey returns the node's long-lived X25519 private key,
// generating and persisting it (inside the encrypted identity) on
// first use. Restarts and bundle re-fetches reuse the same keypair,
// so MB can re-seal to the same public key. An unreadable existing
// identity is never overwritten.
func ensureNodeKey(store *IdentityStore) (*ecdh.PrivateKey, Identity, error) {
	id, err := store.Load()
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, Identity{}, fmt.Errorf("existing identity unreadable, refusing to overwrite: %w", err)
	}
	if id.NodePrivateKey != "" {
		raw, derr := base64.StdEncoding.DecodeString(id.NodePrivateKey)
		if derr != nil {
			return nil, Identity{}, fmt.Errorf("stored node key corrupt: %w", derr)
		}
		priv, kerr := ecdh.X25519().NewPrivateKey(raw)
		if kerr != nil {
			return nil, Identity{}, fmt.Errorf("stored node key invalid: %w", kerr)
		}
		return priv, id, nil
	}
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, Identity{}, err
	}
	id.NodePrivateKey = base64.StdEncoding.EncodeToString(priv.Bytes())
	if err := store.Save(id); err != nil {
		return nil, Identity{}, fmt.Errorf("persist node key: %w", err)
	}
	return priv, id, nil
}

// decryptBundle opens a v2 sealed bundle. Any tampering, wrong
// invite code, or bundle sealed to another node fails here and
// nothing is persisted by the caller.
func decryptBundle(priv *ecdh.PrivateKey, code, ephemeralB64, nonceB64, ciphertextB64 string) (PairingBundle, error) {
	var bundle PairingBundle
	ephRaw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(ephemeralB64))
	if err != nil || len(ephRaw) != 32 {
		return bundle, errors.New("pairing response ephemeral_pubkey invalid")
	}
	nonce, err := base64.StdEncoding.DecodeString(strings.TrimSpace(nonceB64))
	if err != nil || len(nonce) != 12 {
		return bundle, errors.New("pairing response nonce invalid")
	}
	ciphertext, err := base64.StdEncoding.DecodeString(strings.TrimSpace(ciphertextB64))
	if err != nil || len(ciphertext) < 16 {
		return bundle, errors.New("pairing response ciphertext invalid")
	}
	ephPub, err := ecdh.X25519().NewPublicKey(ephRaw)
	if err != nil {
		return bundle, fmt.Errorf("pairing response ephemeral_pubkey invalid: %w", err)
	}
	shared, err := priv.ECDH(ephPub)
	if err != nil {
		return bundle, fmt.Errorf("pairing ECDH failed: %w", err)
	}
	codeHash := sha256.Sum256([]byte(NormalizeInviteCode(code)))
	key, err := hkdf.Key(sha256.New, shared, codeHash[:], pairingInfo, 32)
	if err != nil {
		return bundle, err
	}
	aead, err := gcm(key)
	if err != nil {
		return bundle, err
	}
	aad := append(append([]byte{}, codeHash[:]...), priv.PublicKey().Bytes()...)
	plain, err := aead.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return bundle, errors.New("pairing bundle decrypt failed (tampered, wrong invite code, or sealed to another node); nothing stored")
	}
	if err := json.Unmarshal(plain, &bundle); err != nil {
		return bundle, fmt.Errorf("pairing bundle parse: %w", err)
	}
	if err := bundle.validate(); err != nil {
		return bundle, err
	}
	return bundle, nil
}

// knockV2Response is the wire shape of POST /api/v2/pairing/exchange.
type knockV2Response struct {
	Approved        bool   `json:"approved"`
	EphemeralPubKey string `json:"ephemeral_pubkey"`
	Nonce           string `json:"nonce"`
	Ciphertext      string `json:"ciphertext"`
	// Signature envelope: verified against the pinned MB bundle
	// keys BEFORE decryptBundle runs. Absent = old MB or a forged
	// bundle; both are refused (upgrade MuseBridge first).
	KeyID       string `json:"key_id"`
	IssuedAt    int64  `json:"issued_at"`
	BundleNonce string `json:"bundle_nonce"`
	Signature   string `json:"signature"`
	Error       string `json:"error"`
	Code        string `json:"code"`
}

// bundleSignDomain / bundleSignedBytes must match MuseBridge
// signing.go byte for byte.
const bundleSignDomain = "musemesh-pairing-v2-bundle"

// Bundle replay window: MB allows re-fetching the identical
// bundle for 10 minutes (lost-response safety), so the node
// accepts issued_at up to 15 minutes old and 5 minutes of clock
// skew into the future. Older = replay, refused.
const (
	bundleMaxAge  = 15 * time.Minute
	bundleMaxSkew = 5 * time.Minute
)

// verifyBundleSignature checks the MB signature over the sealed
// bundle. It runs before decryption: a forged bundle (compromised
// knock relay, MITM) is rejected without touching the plaintext
// path, and nothing is persisted by the caller on failure.
func verifyBundleSignature(resp knockV2Response, code string, nodePub []byte, keys map[string]ed25519.PublicKey, now time.Time) error {
	if len(keys) == 0 {
		return errors.New("no MuseBridge signing key pinned (built-in pin empty and config mb_sign_pubkeys unset); refusing unsigned-trust onboarding — set mb_sign_pubkeys from MuseBridge 设置/签名密钥 or upgrade the node tool")
	}
	if resp.Signature == "" || resp.KeyID == "" || resp.BundleNonce == "" || resp.IssuedAt == 0 {
		return errors.New("pairing bundle is unsigned (old MuseBridge or forged bundle); refusing — upgrade MuseBridge first, then re-knock")
	}
	pub, ok := keys[resp.KeyID]
	if !ok {
		return fmt.Errorf("pairing bundle signed by unknown key %s (pinned: %s); refusing — if MuseBridge rotated keys, upgrade the node tool or update mb_sign_pubkeys", resp.KeyID, pinnedFingerprints(keys))
	}
	issued := time.Unix(resp.IssuedAt, 0)
	if now.Sub(issued) > bundleMaxAge || issued.Sub(now) > bundleMaxSkew {
		return fmt.Errorf("pairing bundle issued_at %s outside the replay window; refusing (re-knock for a fresh bundle)", issued.Format(time.RFC3339))
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(resp.Signature))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return errors.New("pairing bundle signature malformed; refusing")
	}
	codeHash := sha256.Sum256([]byte(NormalizeInviteCode(code)))
	msg := []byte(strings.Join([]string{
		bundleSignDomain,
		resp.KeyID,
		strconv.FormatInt(resp.IssuedAt, 10),
		resp.BundleNonce,
		resp.EphemeralPubKey,
		resp.Nonce,
		resp.Ciphertext,
		hex.EncodeToString(codeHash[:]),
		base64.StdEncoding.EncodeToString(nodePub),
	}, "\n"))
	if !ed25519.Verify(pub, msg, sig) {
		return errors.New("pairing bundle signature verification failed (forged or tampered bundle); nothing stored")
	}
	return nil
}

func pinnedFingerprints(keys map[string]ed25519.PublicKey) string {
	ids := make([]string, 0, len(keys))
	for id := range keys {
		ids = append(ids, id)
	}
	// Deterministic order for logs/errors.
	for i := 0; i < len(ids); i++ {
		for j := i + 1; j < len(ids); j++ {
			if ids[j] < ids[i] {
				ids[i], ids[j] = ids[j], ids[i]
			}
		}
	}
	return strings.Join(ids, ",")
}

// OnboardOptions tunes Onboard; zero values are the production
// defaults. Sleep/HTTPClient exist for tests.
type OnboardOptions struct {
	// Force re-knocks even when the node already looks onboarded
	// (re-invite / rotation). Without it, an onboarded node is a
	// no-op success (idempotent), optionally re-verifying.
	Force bool
	// SkipVerify skips the post-onboard network+whoami+report
	// verification. Verification failure never un-stores the
	// bundle; it is reported in the result and as an error.
	SkipVerify bool
	// VerifyTimeout bounds network start + whoami + report.
	VerifyTimeout time.Duration
	HTTPClient    *http.Client
	Sleep         func(ctx context.Context, d time.Duration) error
	// Logf receives progress lines. It never sees the invite code
	// or any secret.
	Logf func(format string, args ...any)
}

// OnboardResult reports each stage separately, mirroring /status:
// stored is not verified, verified is not "daemon running".
type OnboardResult struct {
	AlreadyOnboarded bool
	AccountID        string
	AccountName      string
	VirtualIP        string
	KeyStored        bool
	Verified         bool
	VerifyError      string
	NetworkStarted   bool // temporary verification network was started (and stopped)
	Config           Config
}

func (o OnboardOptions) logf(format string, args ...any) {
	if o.Logf != nil {
		o.Logf(format, args...)
	}
}

func (o OnboardOptions) sleep(ctx context.Context, d time.Duration) error {
	if o.Sleep != nil {
		return o.Sleep(ctx, d)
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// onboardedAlready reports whether identity + config already hold a
// complete v2 (or equivalent manual) onboarding.
func onboardedAlready(id Identity, cfg Config) bool {
	return id.AccessKey != "" && id.LinkSecret != "" &&
		cfg.Network.Enabled && cfg.Network.NetworkName != "" &&
		cfg.Network.VirtualIP != "" && len(cfg.Network.Peers) > 0 &&
		cfg.Network.MBVirtualIP != ""
}

// Onboard runs the full v2 flow: ensure node keypair, knock and
// wait for approval (408/network/429/5xx retry with backoff, same
// code and same public key, until ctx ends — callers bound ctx to
// cover the 30-minute invite), decrypt the bundle, persist secrets
// to the encrypted identity and the network assignment to
// config.json, then (unless SkipVerify) start the network if
// needed and verify whoami + report a plan to MuseBridge.
//
// The invite code is never logged. On decrypt/validation failure
// nothing from the bundle is persisted.
func Onboard(ctx context.Context, home string, cfg Config, code string, opts OnboardOptions) (OnboardResult, error) {
	store := NewIdentityStore(home)
	id, err := store.Load()
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return OnboardResult{}, fmt.Errorf("existing identity unreadable, refusing to overwrite: %w", err)
	}
	// Default node name first, persisted before anything else:
	// the knock, the already-onboarded verify report and every
	// later restart must agree on one collision-free name
	// (bare hostnames collide across cloud computers).
	if err := EnsureNodeName(home, &cfg); err != nil {
		return OnboardResult{Config: cfg}, err
	}
	res := OnboardResult{Config: cfg}
	if onboardedAlready(id, cfg) && !opts.Force {
		res.AlreadyOnboarded = true
		res.KeyStored = true
		res.AccountID, res.AccountName = id.AccountID, id.AccountName
		res.VirtualIP = cfg.Network.VirtualIP
		opts.logf("musemesh: already onboarded (account %s, virtual_ip %s); use --force to re-knock with a new invite", id.AccountID, cfg.Network.VirtualIP)
		if !opts.SkipVerify {
			verifyOnboard(ctx, home, cfg, id, opts, &res)
			if !res.Verified {
				return res, fmt.Errorf("already onboarded but verification failed: %s", res.VerifyError)
			}
		}
		return res, nil
	}

	code = NormalizeInviteCode(code)
	if code == "" {
		return res, errors.New("invite code required (stdin) for onboard")
	}
	priv, id, err := ensureNodeKey(store)
	if err != nil {
		return res, err
	}
	knockURL := strings.TrimRight(strings.TrimSpace(cfg.KnockURL), "/")
	if knockURL == "" {
		knockURL = DefaultKnockURL
	}
	if err := validateHTTPSOrLoopback(knockURL, "knock_url"); err != nil {
		return res, err
	}
	name := strings.TrimSpace(cfg.NodeName) // EnsureNodeName above guarantees non-empty
	device := strings.TrimSpace(cfg.Device)
	if device == "" {
		device = "cloud"
	}
	signKeys, err := cfg.mbSignKeys()
	if err != nil {
		return res, err
	}
	if len(signKeys) == 0 {
		return res, errors.New("no MuseBridge signing key pinned (built-in pin empty and config mb_sign_pubkeys unset); refusing to knock — set mb_sign_pubkeys from MuseBridge 设置/签名密钥 or upgrade the node tool")
	}
	// Fingerprints up front so the user can compare them with
	// MuseBridge while the approval is pending.
	opts.logf("musemesh: trusting MuseBridge signing key fingerprint(s) %s (compare with MuseBridge 设置/签名密钥)", pinnedFingerprints(signKeys))
	opts.logf("musemesh: knocking via %s, waiting for approval in MuseBridge (invite valid 30 minutes)...", knockURL)
	resp, err := knockV2Wait(ctx, knockURL, map[string]any{
		"code":        code,
		"name":        name,
		"avatar":      cfg.Avatar,
		"device":      device,
		"node_pubkey": base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes()),
		"protocol":    2,
	}, opts)
	if err != nil {
		return res, err
	}
	if !resp.Approved {
		return res, errors.New("pairing not approved in MuseBridge; nothing stored")
	}
	// Verify first, decrypt second: never open a bundle MB did
	// not sign, however well-formed the ciphertext looks.
	if err := verifyBundleSignature(resp, code, priv.PublicKey().Bytes(), signKeys, time.Now()); err != nil {
		return res, err
	}
	opts.logf("musemesh: bundle signature verified (MuseBridge key fingerprint %s)", resp.KeyID)
	bundle, err := decryptBundle(priv, code, resp.EphemeralPubKey, resp.Nonce, resp.Ciphertext)
	if err != nil {
		return res, err
	}

	// Persist: secrets only into the encrypted identity; network
	// assignment (no secrets) into config.json.
	id.AccessKey = bundle.AccessKey
	id.LinkSecret = bundle.LinkSecret
	id.AccountID = bundle.AccountID
	id.AccountName = bundle.AccountName
	id.NetworkEnabled = true
	id.ApprovedAt = time.Now()
	if err := store.Save(id); err != nil {
		return res, fmt.Errorf("persist identity: %w", err)
	}
	oldForwardPort := cfg.Network.ForwardPort
	cfg.NodeName = name
	cfg.Device = device
	cfg.Network.Enabled = true
	cfg.Network.NetworkName = bundle.LinkNetworkName
	cfg.Network.VirtualIP = bundle.VirtualIP
	cfg.Network.Peers = bundle.Peers
	cfg.Network.MBVirtualIP = bundle.MBVirtualIP
	cfg.Network.MBPort = bundle.MBPort
	if cfg.Network.ForwardPort <= 0 {
		cfg.Network.ForwardPort = bundle.MBPort
	}
	if cfg.Network.RPCPort <= 0 {
		cfg.Network.RPCPort = DefaultConfig().Network.RPCPort
	}
	// mb_url follows the local forward only when it already pointed
	// at that forward (loopback + old forward port, the default
	// shape). A deliberate direct/LAN mb_url is left alone.
	if u, uerr := url.Parse(cfg.MBURL); uerr == nil && isLoopbackHost(u.Hostname()) &&
		u.Port() == fmt.Sprint(oldForwardPort) {
		cfg.MBURL = fmt.Sprintf("http://127.0.0.1:%d", cfg.Network.ForwardPort)
	}
	if err := EnsureShareDir(home, &cfg); err != nil {
		opts.logf("musemesh: share_dir setup failed: %v", err)
	}
	if err := SaveConfig(home, cfg); err != nil {
		return res, fmt.Errorf("identity stored but config save failed: %w", err)
	}
	res.Config = cfg
	res.KeyStored = true
	res.AccountID, res.AccountName = bundle.AccountID, bundle.AccountName
	res.VirtualIP = bundle.VirtualIP
	opts.logf("musemesh: approved; bundle decrypted and stored (account %s, virtual_ip %s)", bundle.AccountID, bundle.VirtualIP)

	if !opts.SkipVerify {
		verifyOnboard(ctx, home, cfg, id, opts, &res)
		if !res.Verified {
			return res, fmt.Errorf("onboarded and stored, but verification failed: %s (start the daemon with `musemesh run` and check `musemesh status`)", res.VerifyError)
		}
	}
	return res, nil
}

// knockV2Wait posts the exchange, retrying the identical request
// (same code, same node public key — bundle re-fetch relies on it)
// on 408 (still waiting for approval), 429, 5xx and network
// errors, with backoff, until ctx ends. Other 4xx (wrong/expired
// code, rejected) are terminal.
func knockV2Wait(ctx context.Context, knockURL string, payload map[string]any, opts OnboardOptions) (knockV2Response, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return knockV2Response{}, err
	}
	client := opts.HTTPClient
	if client == nil {
		// The server blocks waiting for a human; allow for that.
		client = &http.Client{Timeout: 130 * time.Second}
	}
	backoff := 2 * time.Second
	for attempt := 0; ; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, knockURL+"/api/v2/pairing/exchange", bytes.NewReader(body))
		if err != nil {
			return knockV2Response{}, err
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			if ctx.Err() != nil {
				return knockV2Response{}, fmt.Errorf("knock wait ended: %w", ctx.Err())
			}
			opts.logf("musemesh: knock attempt %d network error, retrying: %v", attempt+1, err)
			if serr := opts.sleep(ctx, backoff); serr != nil {
				return knockV2Response{}, fmt.Errorf("knock wait ended: %w", serr)
			}
			backoff = min(backoff*2, 30*time.Second)
			continue
		}
		data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		_ = resp.Body.Close()
		switch {
		case resp.StatusCode >= 200 && resp.StatusCode < 300:
			var out knockV2Response
			if err := json.Unmarshal(data, &out); err != nil {
				return knockV2Response{}, fmt.Errorf("pairing response is not JSON (knock endpoint misconfigured or not deployed yet): %w", err)
			}
			return out, nil
		case resp.StatusCode == http.StatusRequestTimeout:
			// Still waiting for the user to approve; retry same code.
			if serr := opts.sleep(ctx, 2*time.Second); serr != nil {
				return knockV2Response{}, fmt.Errorf("knock wait ended (invite may have expired; ask for a new invite): %w", serr)
			}
			continue
		case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500:
			wait := backoff
			if d, ok := parseRetryAfter(resp.Header.Get("Retry-After"), time.Now()); ok && d > wait {
				wait = min(d, maxRetryWait)
			}
			opts.logf("musemesh: knock attempt %d http %d, retrying in %s", attempt+1, resp.StatusCode, wait)
			if serr := opts.sleep(ctx, wait); serr != nil {
				return knockV2Response{}, fmt.Errorf("knock wait ended: %w", serr)
			}
			backoff = min(backoff*2, 30*time.Second)
			continue
		default:
			var out knockV2Response
			_ = json.Unmarshal(data, &out)
			msg := out.Error
			if msg == "" {
				msg = strings.TrimSpace(string(data))
			}
			return knockV2Response{}, &APIError{Status: resp.StatusCode, Code: out.Code, Message: msg}
		}
	}
}

// verifyOnboard proves the stored bundle actually works: whoami
// against MuseBridge (starting the EasyTier network temporarily
// when MB is not already reachable through a running daemon's
// forward), then a plan report. The temporary network is stopped
// before returning; the daemon (`musemesh run`) owns it long-term.
func verifyOnboard(ctx context.Context, home string, cfg Config, id Identity, opts OnboardOptions, res *OnboardResult) {
	timeout := opts.VerifyTimeout
	if timeout <= 0 {
		timeout = 90 * time.Second
	}
	vctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	mb := NewMBClient(cfg.MBURL, func() string { return id.AccessKey })
	if opts.HTTPClient != nil {
		mb.HTTP = opts.HTTPClient
	}
	tryVerify := func() error {
		hctx, hcancel := context.WithTimeout(vctx, 10*time.Second)
		defer hcancel()
		if _, err := mb.Health(hctx); err != nil {
			return fmt.Errorf("musebridge health: %w", err)
		}
		if err := mb.Verify(hctx); err != nil {
			return fmt.Errorf("whoami: %w", err)
		}
		return nil
	}
	err := tryVerify()
	if err != nil && cfg.Network.Enabled {
		// MB not reachable yet: start the network ourselves for
		// verification (forward to MB only), poll until whoami
		// passes or the verify budget runs out.
		nm := NewNetworkManager(cfg.Network, func() string { return id.LinkSecret })
		nm.Home = home
		if serr := nm.Start(vctx); serr != nil {
			res.VerifyError = fmt.Sprintf("%v; network start: %v", err, serr)
			return
		}
		res.NetworkStarted = true
		defer nm.Stop()
		opts.logf("musemesh: network started for verification, waiting for MuseBridge...")
		for err != nil {
			if serr := opts.sleep(vctx, 2*time.Second); serr != nil {
				break
			}
			err = tryVerify()
		}
	}
	if err != nil {
		res.VerifyError = err.Error()
		return
	}
	rctx, rcancel := context.WithTimeout(vctx, 15*time.Second)
	defer rcancel()
	project := strings.TrimSpace(cfg.NodeName)
	if project == "" {
		project = "MuseMesh"
	}
	if _, err := mb.Report(rctx, map[string]any{
		"project": project + " 接入验证",
		"doing":   "MuseMesh 接入验证",
		"plan":    []string{"接入验证"},
	}); err != nil {
		res.VerifyError = fmt.Sprintf("whoami ok but plan report failed: %v", err)
		return
	}
	res.Verified = true
	opts.logf("musemesh: verified: whoami ok, plan reported to MuseBridge")
}

func isLoopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// validateHTTPSOrLoopback allows https anywhere, http only on
// loopback (local tests). Used for knock and update URLs: both
// carry material that must not cross the network in plaintext
// (invite code; update manifest/binary channel).
func validateHTTPSOrLoopback(raw, what string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return fmt.Errorf("bad %s %q", what, raw)
	}
	if u.Scheme == "https" {
		return nil
	}
	if u.Scheme == "http" && isLoopbackHost(u.Hostname()) {
		return nil
	}
	return fmt.Errorf("%s must be https (http only on loopback): %q", what, raw)
}
