package musemesh

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
)

// Identity is the node's long-lived credential material. It is only
// ever stored encrypted (see IdentityStore) and never logged.
//
// AccessKey is the MuseBridge account access key and LinkSecret the
// mesh network secret. In pairing v2 both arrive inside the bundle
// sealed to the node key (pairing.go) after the user approves in MB;
// the legacy v1 path delivers them through secure input (set-key).
// Either may be empty before onboarding completes.
type Identity struct {
	AccessKey  string `json:"access_key,omitempty"`
	LinkSecret string `json:"link_secret,omitempty"`
	// NodePrivateKey is the base64 X25519 private key for pairing
	// v2 (pairing.go). Generated locally on first knock, reused
	// across restarts so MB can re-seal the bundle to the same
	// public key. It never leaves this machine.
	NodePrivateKey string    `json:"node_private_key,omitempty"`
	AccountID      string    `json:"account_id,omitempty"`
	AccountName    string    `json:"account_name,omitempty"`
	Gateway        string    `json:"gateway,omitempty"`
	ApprovedAt     time.Time `json:"approved_at,omitempty"`
	NetworkEnabled bool      `json:"network_enabled,omitempty"`
}

// Ready reports whether the node can authenticate to MuseBridge.
func (id Identity) Ready() bool { return id.AccessKey != "" }

// IdentityStore persists Identity encrypted with AES-256-GCM. The data
// key is a random 32-byte file (0600) beside the ciphertext.
//
// Honest limits (community consensus for unattended sidecars): this
// protects against the state file alone leaking (backup, sync, casual
// copy) and keeps secrets out of plaintext files, logs and argv. It
// does not protect against an attacker who already owns the same OS
// user — nothing unattended can. Revocation on the MuseBridge side is
// the real kill switch.
type IdentityStore struct {
	home string
}

func NewIdentityStore(home string) *IdentityStore { return &IdentityStore{home: home} }

func (s *IdentityStore) keyPath() string   { return filepath.Join(s.home, "identity.key") }
func (s *IdentityStore) statePath() string { return filepath.Join(s.home, "identity.enc") }

// Exists reports whether an identity has been stored.
func (s *IdentityStore) Exists() bool {
	_, err := os.Stat(s.statePath())
	return err == nil
}

func (s *IdentityStore) loadOrCreateKey() ([]byte, error) {
	if data, err := os.ReadFile(s.keyPath()); err == nil {
		_ = os.Chmod(s.keyPath(), 0o600)
		if len(data) != 32 {
			return nil, fmt.Errorf("identity key file corrupt: %d bytes", len(data))
		}
		return data, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err := os.MkdirAll(s.home, 0o700); err != nil {
		return nil, err
	}
	key := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return nil, err
	}
	if err := os.WriteFile(s.keyPath(), key, 0o600); err != nil {
		return nil, err
	}
	return key, nil
}

func gcm(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// Save encrypts and atomically replaces the stored identity.
func (s *IdentityStore) Save(id Identity) error {
	key, err := s.loadOrCreateKey()
	if err != nil {
		return err
	}
	aead, err := gcm(key)
	if err != nil {
		return err
	}
	plain, err := json.Marshal(id)
	if err != nil {
		return err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return err
	}
	sealed := aead.Seal(nonce, nonce, plain, nil)
	tmp := s.statePath() + ".tmp"
	if err := os.WriteFile(tmp, sealed, 0o600); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0o600); err != nil { // pre-existing tmp may carry looser perms
		return err
	}
	return os.Rename(tmp, s.statePath())
}

// Load decrypts the stored identity. Missing state returns
// os.ErrNotExist wrapped, so first-run code can branch on it.
func (s *IdentityStore) Load() (Identity, error) {
	var id Identity
	sealed, err := os.ReadFile(s.statePath())
	if err != nil {
		return id, err
	}
	key, err := os.ReadFile(s.keyPath())
	if err != nil {
		return id, fmt.Errorf("identity state exists but key unreadable: %w", err)
	}
	aead, err := gcm(key)
	if err != nil {
		return id, err
	}
	if len(sealed) < aead.NonceSize() {
		return id, errors.New("identity state corrupt: too short")
	}
	plain, err := aead.Open(nil, sealed[:aead.NonceSize()], sealed[aead.NonceSize():], nil)
	if err != nil {
		return id, fmt.Errorf("identity state decrypt failed (tampered or wrong key): %w", err)
	}
	if err := json.Unmarshal(plain, &id); err != nil {
		return id, fmt.Errorf("identity state parse: %w", err)
	}
	return id, nil
}

// Wipe removes stored identity and key (revocation / re-onboard).
func (s *IdentityStore) Wipe() error {
	var first error
	for _, p := range []string{s.statePath(), s.keyPath()} {
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) && first == nil {
			first = err
		}
	}
	return first
}
