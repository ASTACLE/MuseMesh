package musemesh

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/ASTACLE/MuseMesh/internal/procwin"
)

// Self-update. The manifest is a small JSON document (full
// format + signing/key custody: docs/release-signing.md):
//
//	{"version":"v0.5.0","url":"https://.../musemesh-v0.5.0-linux-amd64",
//	 "sha256":"<hex>","key_id":"<fingerprint>","issued_at":1234567890,
//	 "signature":"<base64 ed25519 over the v2 signed bytes>"}
//
// v2 signed bytes: "musemesh-update-manifest-v2\nversion\n
// sha256-lower\nurl\nkey_id\nissued_at". Legacy manifests
// (no key_id/issued_at, signed over version\nsha256\nurl) still
// verify for compatibility, but new releases sign v2. The
// signing key is separate from the MB bundle key (pinned.go):
// compromising the online bundle key cannot sign code.
// Rules: checksum alone is not enough (same-source swap), so a
// signature by a pinned/configured public key is mandatory;
// downgrades and replays of an older-than-seen version are
// refused (highest-seen version is persisted); the previous
// binary is kept as .old and a failed post-update self-check
// rolls back. No manifest URL or no public key = updates
// refused, honestly reported, never silent.

type UpdateManifest struct {
	Version   string `json:"version"`
	URL       string `json:"url"`
	SHA256    string `json:"sha256"`
	KeyID     string `json:"key_id,omitempty"`
	IssuedAt  int64  `json:"issued_at,omitempty"`
	Signature string `json:"signature"`
}

const updateSignDomain = "musemesh-update-manifest-v2"

// manifestSignedBytes is the exact signed byte string: v2 when
// key_id/issued_at are present, legacy otherwise. Must match
// MuseBridge signing.go signManifest and tools/sign-manifest.go.
func manifestSignedBytes(m UpdateManifest) []byte {
	if m.KeyID != "" || m.IssuedAt != 0 {
		return []byte(strings.Join([]string{
			updateSignDomain, m.Version, strings.ToLower(m.SHA256), m.URL,
			m.KeyID, fmt.Sprint(m.IssuedAt),
		}, "\n"))
	}
	return []byte(m.Version + "\n" + strings.ToLower(m.SHA256) + "\n" + m.URL)
}

// VerifyManifest checks the signature against one public key.
func VerifyManifest(m UpdateManifest, pubKeyB64 string) error {
	return VerifyManifestWithKeys(m, []string{pubKeyB64})
}

// VerifyManifestWithKeys checks the signature against any of the
// trusted keys (config + built-in pin, rotation overlap). A v2
// manifest must name a trusted key_id; tampering with any signed
// field (version/url/sha256/key_id/issued_at) fails verification.
func VerifyManifestWithKeys(m UpdateManifest, pubKeysB64 []string) error {
	keys, err := parsePubKeys(pubKeysB64)
	if err != nil {
		return err
	}
	if len(keys) == 0 {
		return fmt.Errorf("no update public key pinned (config update_pubkey empty and no built-in pin): refusing update")
	}
	if len(m.SHA256) != 64 || m.Version == "" || m.URL == "" {
		return fmt.Errorf("update manifest incomplete")
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(m.Signature))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return fmt.Errorf("update manifest signature verification failed")
	}
	if m.KeyID != "" {
		pub, ok := keys[m.KeyID]
		if !ok {
			return fmt.Errorf("update manifest signed by unknown key %s (trusted: %s): refusing", m.KeyID, pinnedFingerprints(keys))
		}
		if m.IssuedAt <= 0 {
			return fmt.Errorf("update manifest missing issued_at: refusing")
		}
		if !ed25519.Verify(pub, manifestSignedBytes(m), sig) {
			return fmt.Errorf("update manifest signature verification failed")
		}
		return nil
	}
	// Legacy manifest: try every trusted key.
	for _, pub := range keys {
		if ed25519.Verify(pub, manifestSignedBytes(m), sig) {
			return nil
		}
	}
	return fmt.Errorf("update manifest signature verification failed")
}

// validateUpdateURL allows https anywhere, http only on loopback
// (local test servers). The signature already protects integrity;
// this keeps a manifest from silently downgrading the download
// channel to plaintext on the open network.
func validateUpdateURL(raw string) error {
	return validateHTTPSOrLoopback(raw, "update url")
}

// probeNewBinary runs the downloaded binary's `version` command
// before it replaces the running one: catches wrong-arch/corrupt/
// non-starting builds while the old binary is still in place. The
// binary is signature- and sha256-verified before this runs, so
// executing it adds no trust beyond the pinned key. A var so tests
// can stub it (a shell-script fake cannot exec on Windows).
var probeNewBinary = func(ctx context.Context, path, wantVersion string) error {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, "version")
	procwin.Hide(cmd) // no console flash on Windows desktops
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("new binary version probe failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	// Exact match on the whole report ("musemesh v0.1.2"): a
	// substring check would accept v0.1.20 for a v0.1.2 manifest.
	got := strings.TrimSpace(string(out))
	if wantVersion == "" || got != "musemesh "+wantVersion {
		return fmt.Errorf("new binary reports %q, manifest says %s", got, wantVersion)
	}
	return nil
}

// updateFailure classifies an ApplyUpdate error for cooldown:
// bad=true means this version itself is defective (signature, hash,
// probe) and retrying the same bytes cannot help; bad=false is a
// transient failure (network, server, local filesystem) where the
// same version may well succeed later.
type updateFailure struct {
	bad bool
	err error
}

func (e *updateFailure) Error() string { return e.err.Error() }
func (e *updateFailure) Unwrap() error { return e.err }

func badVersion(err error) error { return &updateFailure{bad: true, err: err} }
func transient(err error) error  { return &updateFailure{bad: false, err: err} }
func isBadVersion(err error) bool {
	var f *updateFailure
	return errors.As(err, &f) && f.bad
}

// updateHTTPClient refuses redirect downgrades: every hop must pass
// validateUpdateURL, so an https manifest/binary URL can never be
// redirected to plaintext http off-loopback.
func updateHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return fmt.Errorf("too many update redirects")
			}
			return validateUpdateURL(req.URL.String())
		},
	}
}

// ApplyUpdate downloads, verifies and swaps the running binary,
// keeping the previous one at <exe>.old for rollback. It does not
// restart the process; the caller (service manager / watchdog) does,
// and RollbackUpdate restores .old if the new binary fails its
// self-check.
func ApplyUpdate(ctx context.Context, m UpdateManifest, pubKeyB64, exePath string) error {
	return ApplyUpdateWithKeys(ctx, m, []string{pubKeyB64}, exePath)
}

// ApplyUpdateWithKeys is ApplyUpdate trusting any of pubKeysB64.
func ApplyUpdateWithKeys(ctx context.Context, m UpdateManifest, pubKeysB64 []string, exePath string) error {
	if err := VerifyManifestWithKeys(m, pubKeysB64); err != nil {
		return badVersion(err)
	}
	if err := validateUpdateURL(m.URL); err != nil {
		return badVersion(err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, m.URL, nil)
	if err != nil {
		return err
	}
	resp, err := updateHTTPClient(5 * time.Minute).Do(req)
	if err != nil {
		return transient(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return transient(fmt.Errorf("update download http %d", resp.StatusCode))
	}
	dir := filepath.Dir(exePath)
	pattern := ".musemesh-update-*"
	if runtime.GOOS == "windows" {
		pattern += ".exe" // exec probe needs the suffix on Windows
	}
	tmp, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(resp.Body, 512<<20)); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return transient(err)
	}
	_ = tmp.Close()
	if hex.EncodeToString(h.Sum(nil)) != strings.ToLower(m.SHA256) {
		_ = os.Remove(tmpName)
		return badVersion(fmt.Errorf("update binary sha256 mismatch, discarded"))
	}
	if err := os.Chmod(tmpName, 0o755); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	// Pre-swap self-check: the new binary must start and report the
	// manifest version, or it is discarded with the old one intact.
	if err := probeNewBinary(ctx, tmpName, m.Version); err != nil {
		_ = os.Remove(tmpName)
		return badVersion(err)
	}
	oldPath := exePath + ".old"
	_ = os.Remove(oldPath)
	if err := os.Rename(exePath, oldPath); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("keep previous binary: %w", err)
	}
	if err := os.Rename(tmpName, exePath); err != nil {
		_ = os.Rename(oldPath, exePath) // roll back the swap itself
		return fmt.Errorf("install new binary: %w", err)
	}
	return nil
}

// RollbackUpdate restores <exe>.old over the current binary.
func RollbackUpdate(exePath string) error {
	oldPath := exePath + ".old"
	if _, err := os.Stat(oldPath); err != nil {
		return fmt.Errorf("no previous binary to roll back to")
	}
	bad := exePath + ".bad"
	_ = os.Remove(bad)
	if err := os.Rename(exePath, bad); err != nil {
		return err
	}
	if err := os.Rename(oldPath, exePath); err != nil {
		_ = os.Rename(bad, exePath)
		return err
	}
	_ = os.Remove(bad)
	return nil
}

// CheckUpdate fetches and verifies the manifest; returns it only when
// it names a different version than the running one.
func (d *Daemon) CheckUpdate(ctx context.Context) (*UpdateManifest, error) {
	return CheckUpdate(ctx, d.home, d.cfg)
}

// CheckUpdate is the standalone form: it deliberately does not need
// a valid daemon config, an identity, or a working network, so a
// not-yet-onboarded node (no link secret, no peers yet) can still
// check for and receive updates. Update availability must never
// depend on onboarding state.
func CheckUpdate(ctx context.Context, home string, cfg Config) (*UpdateManifest, error) {
	d := &Daemon{home: home, cfg: cfg}
	if strings.TrimSpace(d.cfg.UpdateManifestURL) == "off" {
		return nil, nil // explicit opt-out
	}
	if strings.TrimSpace(d.cfg.UpdateManifestURL) == "" {
		// Default release manifest (signed; verification below is
		// what makes a public URL safe to poll). Existing configs
		// with an empty field get updates without hand-editing;
		// set "off" to disable.
		d.cfg.UpdateManifestURL = DefaultUpdateManifestURL()
	}
	if err := validateUpdateURL(d.cfg.UpdateManifestURL); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, d.cfg.UpdateManifestURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := updateHTTPClient(30 * time.Second).Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("update manifest http %d", resp.StatusCode)
	}
	var m UpdateManifest
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&m); err != nil {
		return nil, err
	}
	if err := VerifyManifestWithKeys(m, d.cfg.updateKeys()); err != nil {
		return nil, err
	}
	if !versionNewer(m.Version, Version) {
		return nil, nil // same or downgrade replay: refused
	}
	st := d.loadUpdateState()
	// Anti-downgrade beyond "newer than running": a replayed old
	// (but validly signed) manifest for a version older than the
	// highest this node has ever seen verified is refused, so a
	// compromised manifest host cannot roll nodes back to a
	// known-vulnerable release they already passed.
	if st.HighestSeenVersion != "" && versionNewer(st.HighestSeenVersion, m.Version) {
		return nil, fmt.Errorf("update manifest %s is older than highest seen %s: refusing downgrade replay", m.Version, st.HighestSeenVersion)
	}
	if st.HighestSeenVersion == "" || versionNewer(m.Version, st.HighestSeenVersion) {
		st.HighestSeenVersion = m.Version
		d.saveUpdateState(st)
	}
	if st.AppliedVersion == m.Version || st.cooled(m.Version, time.Now()) {
		return nil, nil // already applied (awaiting restart) or still cooled
	}
	return &m, nil
}

// updateLoop checks daily-ish. Applying requires a restart to take
// effect, so the loop only downloads+swaps and reports; the service
// layer restarts, and the new binary's first /status self-check is
// the health gate (see docs/musemesh.md). A version that fails once
// is cooled down in-process to avoid update/rollback loops.
func (d *Daemon) updateLoop(ctx context.Context) {
	if strings.TrimSpace(d.cfg.UpdateManifestURL) == "off" {
		d.log.Printf("musemesh: auto-update disabled by config (update_manifest_url=off)")
		return
	}
	if len(d.cfg.updateKeys()) == 0 {
		d.log.Printf("musemesh: auto-update refused: no update public key pinned (config update_pubkey empty, no built-in pin)")
		return
	}
	ticker := time.NewTicker(6 * time.Hour)
	defer ticker.Stop()
	for {
		m, err := d.CheckUpdate(ctx)
		switch {
		case err != nil:
			d.log.Printf("musemesh: update check failed: %v", err)
		case m != nil:
			exe, err := os.Executable()
			if err != nil {
				d.log.Printf("musemesh: update: locate executable: %v", err)
				break
			}
			if err := ApplyUpdateWithKeys(ctx, *m, d.cfg.updateKeys(), exe); err != nil {
				st := d.loadUpdateState()
				kind := "transient"
				cool := transientCooldown
				if isBadVersion(err) {
					kind, cool = "bad version", badVersionCooldown
				}
				st.cool(m.Version, time.Now().Add(cool))
				d.saveUpdateState(st)
				d.log.Printf("musemesh: update to %s failed (%s, cooled %s): %v", m.Version, kind, cool, err)
			} else {
				st := d.loadUpdateState()
				st.AppliedVersion = m.Version
				st.PendingCheck = true
				d.saveUpdateState(st)
				d.log.Printf("musemesh: updated binary to %s, exiting so the service layer restarts it; previous kept as .old", m.Version)
				os.Exit(0)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// Cooldown lengths by failure class: a defective version stays out
// for a week (a fixed re-release under a new version number is the
// way back; expiry also unblocks a corrected same-version manifest),
// a transient failure only until shortly after the next check tick.
const (
	badVersionCooldown = 7 * 24 * time.Hour
	transientCooldown  = time.Hour
)

// cooledVersions maps version -> cooldown expiry. The v0.1.1 format
// stored plain booleans (cooled forever); those decode as a one-day
// cooldown from load time so old state neither breaks nor blocks a
// version permanently.
type cooledVersions map[string]time.Time

func (c *cooledVersions) UnmarshalJSON(data []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	out := cooledVersions{}
	for v, msg := range raw {
		var expiry time.Time
		if err := json.Unmarshal(msg, &expiry); err == nil {
			out[v] = expiry
			continue
		}
		var legacy bool
		if err := json.Unmarshal(msg, &legacy); err == nil && legacy {
			out[v] = time.Now().Add(24 * time.Hour)
		}
	}
	*c = out
	return nil
}

// updateState persists applied/cooled versions across restarts so a
// swapped-but-not-restarted binary is never re-applied over .old.
type updateState struct {
	AppliedVersion string         `json:"applied_version,omitempty"`
	PendingCheck   bool           `json:"pending_check,omitempty"`
	Cooled         cooledVersions `json:"cooled,omitempty"`
	// HighestSeenVersion is the newest version whose manifest
	// signature verified on this node (anti-downgrade replay).
	HighestSeenVersion string `json:"highest_seen_version,omitempty"`
}

// DefaultUpdateManifestURL is the signed release manifest for
// this platform. Manifests live in the repository (docs/manifests/)
// so publishing one needs only a normal signed commit through the
// mirror, no release-asset upload credential; the binary itself
// still comes from the GitHub Release named inside the manifest.
// Polling a public URL is safe only because VerifyManifestWithKeys
// gates everything it returns: a tampered manifest fails the
// signature check, and a stale one is refused by anti-downgrade.
func DefaultUpdateManifestURL() string {
	return "https://raw.githubusercontent.com/ASTACLE/MuseMesh/main/docs/manifests/manifest-" +
		runtime.GOOS + "-" + runtime.GOARCH + ".json"
}

// cooled reports whether version is inside its cooldown at now.
func (st updateState) cooled(version string, now time.Time) bool {
	expiry, ok := st.Cooled[version]
	return ok && now.Before(expiry)
}

// cool records a cooldown expiry, pruning entries already expired so
// the state file stays bounded.
func (st *updateState) cool(version string, expiry time.Time) {
	if st.Cooled == nil {
		st.Cooled = cooledVersions{}
	}
	now := time.Now()
	for v, e := range st.Cooled {
		if !now.Before(e) {
			delete(st.Cooled, v)
		}
	}
	st.Cooled[version] = expiry
}

func (d *Daemon) updateStatePath() string { return filepath.Join(d.home, "update-state.json") }

func (d *Daemon) loadUpdateState() updateState {
	var st updateState
	if data, err := os.ReadFile(d.updateStatePath()); err == nil {
		_ = json.Unmarshal(data, &st)
	}
	if st.Cooled == nil {
		st.Cooled = cooledVersions{}
	}
	return st
}

// saveUpdateState writes atomically (same-directory temp + fsync +
// rename, 0600): a crash mid-write must never leave a truncated
// state that loses the applied version or a cooldown.
func (d *Daemon) saveUpdateState(st updateState) {
	data, err := json.Marshal(st)
	if err != nil {
		d.log.Printf("musemesh: encode update state: %v", err)
		return
	}
	path := d.updateStatePath()
	tmp, err := os.CreateTemp(filepath.Dir(path), ".update-state-*")
	if err != nil {
		d.log.Printf("musemesh: save update state: %v", err)
		return
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		d.log.Printf("musemesh: save update state: %v", err)
		return
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		d.log.Printf("musemesh: save update state: %v", err)
		return
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		d.log.Printf("musemesh: save update state: %v", err)
		return
	}
	if err := tmp.Close(); err != nil {
		d.log.Printf("musemesh: save update state: %v", err)
		return
	}
	if err := os.Rename(tmpName, path); err != nil {
		d.log.Printf("musemesh: save update state: %v", err)
	}
}

// versionNewer compares dotted numeric versions (v prefix optional).
// An unparseable running version (dev builds) accepts any manifest
// version except an exact repeat.
func versionNewer(candidate, current string) bool {
	parse := func(v string) ([]int, bool) {
		v = strings.TrimPrefix(strings.TrimSpace(v), "v")
		parts := strings.Split(v, ".")
		if len(parts) == 0 || len(parts) > 4 {
			return nil, false
		}
		out := make([]int, len(parts))
		for i, p := range parts {
			n := 0
			if p == "" {
				return nil, false
			}
			for _, c := range p {
				if c < '0' || c > '9' {
					return nil, false
				}
				n = n*10 + int(c-'0')
			}
			out[i] = n
		}
		return out, true
	}
	cand, ok1 := parse(candidate)
	cur, ok2 := parse(current)
	if !ok1 {
		return false
	}
	if !ok2 {
		return candidate != current
	}
	for i := 0; i < len(cand) || i < len(cur); i++ {
		var a, b int
		if i < len(cand) {
			a = cand[i]
		}
		if i < len(cur) {
			b = cur[i]
		}
		if a != b {
			return a > b
		}
	}
	return false
}

// postUpdateCheckError is the first-start health gate after an
// update swap: config must validate, the encrypted identity must
// still load (absent identity = not onboarded yet, not a failure),
// and the running binary must actually be the applied version
// (dev builds skip the version check).
func (d *Daemon) postUpdateCheckError(st updateState) error {
	if err := d.cfg.Validate(); err != nil {
		return fmt.Errorf("config invalid after update: %w", err)
	}
	if _, err := d.store.Load(); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("identity unreadable after update: %w", err)
	}
	if Version != "dev" && st.AppliedVersion != "" &&
		strings.TrimPrefix(Version, "v") != strings.TrimPrefix(st.AppliedVersion, "v") {
		return fmt.Errorf("running %s but update applied %s", Version, st.AppliedVersion)
	}
	return nil
}

// selfCheckAfterUpdate runs at daemon start: if the previous run
// applied an update and this binary fails the health gate, roll
// back to .old, cool the bad version, and exit so the service layer
// restarts the old binary. A healthy start clears the pending flag.
func (d *Daemon) selfCheckAfterUpdate() {
	st := d.loadUpdateState()
	if !st.PendingCheck {
		return
	}
	if err := d.postUpdateCheckError(st); err != nil {
		exe, _ := os.Executable()
		d.log.Printf("musemesh: post-update self-check failed (%v), rolling back", err)
		if rerr := RollbackUpdate(exe); rerr == nil {
			st.cool(st.AppliedVersion, time.Now().Add(badVersionCooldown))
			st.PendingCheck = false
			d.saveUpdateState(st)
			os.Exit(1) // service/watchdog restarts the rolled-back binary
		}
		d.log.Printf("musemesh: rollback failed, staying on new binary")
		return
	}
	st.PendingCheck = false
	d.saveUpdateState(st)
	d.log.Printf("musemesh: post-update self-check ok, now %s", Version)
}
