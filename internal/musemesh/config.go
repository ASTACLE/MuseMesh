// Package musemesh is the MuseMesh node tool: a single-file agent that
// runs on each Muse cloud computer, joins the Link network through an
// embedded/managed EasyTier core (no-tun), holds the node's identity so
// the Muse process itself never touches credentials, watches the project
// directory for real changes (sentinel), and forwards reports and
// heartbeats to MuseBridge.
//
// Everything machine-specific is parameterized through Config; nothing
// about a particular user, host, or network is baked into the binary.
package musemesh

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
)

// Version is stamped at build time via
// -ldflags -X github.com/ASTACLE/MuseMesh/internal/musemesh.Version=x.y.z
var Version = "dev"

// NetworkConfig describes how the node joins the mesh network.
// Peers are initial-node URIs (e.g. tcp://host:443); at least one is
// required when Enabled. LinkSecret is NOT stored here: it lives in the
// encrypted identity store and is handed to easytier-core through the
// ET_NETWORK_SECRET environment variable, never argv.
type NetworkConfig struct {
	Enabled     bool     `json:"enabled"`
	CorePath    string   `json:"core_path"`     // easytier-core binary; empty = look beside musemesh, then PATH
	NetworkName string   `json:"network_name"`  // e.g. "Link"
	VirtualIP   string   `json:"virtual_ip"`    // assigned by MuseBridge, e.g. "10.0.0.21/24"
	Peers       []string `json:"peers"`         // initial node URIs
	MBVirtualIP string   `json:"mb_virtual_ip"` // MuseBridge node address in the mesh
	MBPort      int      `json:"mb_port"`       // MuseBridge gateway port
	ForwardPort int      `json:"forward_port"`  // local loopback port forwarded to MB
	RPCPort     int      `json:"rpc_port"`      // easytier rpc portal on loopback
	// EgressMode: "" / "auto" (probe direct, fall back to proxy),
	// "direct" (never proxy), "proxy" (always via egress proxy).
	// For cloud computers whose raw TCP egress is blocked and only
	// an HTTP CONNECT / SOCKS5 proxy lets traffic out.
	EgressMode string `json:"egress_mode,omitempty"`
	// EgressProxy is the proxy URL (http/https/socks5). Empty =
	// HTTPS_PROXY/ALL_PROXY/HTTP_PROXY environment. Prefer env:
	// credentials in config sit on disk (0600) and are redacted
	// from every log/status surface either way.
	EgressProxy string `json:"egress_proxy,omitempty"`
}

// Config is the node tool's on-disk configuration (no secrets).
type Config struct {
	NodeName string `json:"node_name"`
	Device   string `json:"device"`
	Avatar   string `json:"avatar,omitempty"` // optional avatar image/data shown on the MB node card at knock time
	// KnockURL is the public https knock relay base for pairing v2
	// (POST {knock_url}/api/v2/pairing/exchange). Empty = DefaultKnockURL.
	KnockURL string `json:"knock_url,omitempty"`
	MBURL    string `json:"mb_url"` // gateway base URL the node talks to (usually the local forward)
	Listen   string `json:"listen"` // local loopback API for the Muse process
	WatchDir string `json:"watch_dir"`
	// ShareDir is the only directory remote-folder and file-receive
	// jobs may touch. Empty at load = EnsureShareDir fills the
	// default <home>/share (onboard/daemon start), so a freshly
	// onboarded node can serve remote-folder immediately instead
	// of failing with "share_dir not configured".
	ShareDir string `json:"share_dir"`
	// UpdateManifestURL, when set, is polled for a signed update
	// manifest. UpdatePubKey is the base64 ed25519 public key that
	// must have signed it; without a key updates are refused.
	UpdateManifestURL string `json:"update_manifest_url"`
	UpdatePubKey      string `json:"update_pubkey"`
	// MBSignPubKeys overrides the built-in pinned MuseBridge
	// bundle-signing public keys (base64 ed25519, active+backup).
	// For a different/self-hosted MuseBridge; empty = use pin.
	MBSignPubKeys []string      `json:"mb_sign_pubkeys,omitempty"`
	TaskID        string        `json:"task_id"`
	HeartbeatSec  int           `json:"heartbeat_sec"`
	SentinelSec   int           `json:"sentinel_sec"`
	Network       NetworkConfig `json:"network"`
}

// DefaultConfig returns parameterized defaults. MBURL points at the
// local EasyTier forward; it can be overridden for direct/LAN setups.
func DefaultConfig() Config {
	return Config{
		KnockURL:     DefaultKnockURL,
		MBURL:        "http://127.0.0.1:18080",
		Listen:       "127.0.0.1:18081",
		HeartbeatSec: 60,
		SentinelSec:  20,
		Network: NetworkConfig{
			MBPort:      18080,
			ForwardPort: 18080,
			RPCPort:     15889,
		},
	}
}

// HomeDir resolves the node state directory: explicit flag value wins,
// then MUSEMESH_HOME, then ~/.musemesh.
func HomeDir(explicit string) (string, error) {
	if strings.TrimSpace(explicit) != "" {
		return explicit, nil
	}
	if v := strings.TrimSpace(os.Getenv("MUSEMESH_HOME")); v != "" {
		return v, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home dir: %w", err)
	}
	return filepath.Join(home, ".musemesh"), nil
}

func configPath(home string) string { return filepath.Join(home, "config.json") }

// LoadConfig reads config.json under home, layering it over defaults.
// A missing file yields defaults (first run), not an error.
func LoadConfig(home string) (Config, error) {
	cfg := DefaultConfig()
	data, err := os.ReadFile(configPath(home))
	if errors.Is(err, os.ErrNotExist) {
		return cfg, nil
	}
	if err != nil {
		return cfg, err
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		return cfg, fmt.Errorf("parse %s: %w", configPath(home), err)
	}
	return cfg, nil
}

// SaveConfig writes config.json (0600; it holds no secrets but there is
// no reason for other local users to read node topology).
func SaveConfig(home string, cfg Config) error {
	if err := os.MkdirAll(home, 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	// Atomic replace: onboard writes config while a daemon may be
	// reading it; a crash must not leave a truncated file.
	tmp, err := os.CreateTemp(home, ".config-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(append(data, '\n')); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, configPath(home))
}

// Validate reports configuration problems that would make the node
// silently useless. It never invents values.
func (c Config) Validate() error {
	if strings.TrimSpace(c.MBURL) == "" {
		return errors.New("mb_url is empty")
	}
	// The local API carries report/knock power; it must never bind
	// beyond loopback, whatever the config file says.
	host, _, err := net.SplitHostPort(c.Listen)
	if err != nil {
		return fmt.Errorf("listen %q: %w", c.Listen, err)
	}
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("listen %q must be a loopback address", c.Listen)
	}
	if c.HeartbeatSec < 5 || c.HeartbeatSec > 120 {
		// Upper bound keeps MB's 3-minute offline threshold honest:
		// a slower heartbeat would flap the node fake-offline.
		return fmt.Errorf("heartbeat_sec %d out of range (5-120)", c.HeartbeatSec)
	}
	if c.SentinelSec < 2 {
		return fmt.Errorf("sentinel_sec %d too small (min 2)", c.SentinelSec)
	}
	if strings.TrimSpace(c.KnockURL) != "" {
		if err := validateHTTPSOrLoopback(c.KnockURL, "knock_url"); err != nil {
			return err
		}
	}
	// An enabled-but-incomplete network (pre-onboard: peers/virtual_ip
	// arrive with the v2 bundle) is NOT a config error: the daemon,
	// /status and the auto-update loop must run before onboarding so
	// a stuck node can still update itself and report honestly.
	// NetworkProblem() names what is missing; the daemon refuses to
	// start the network child until it is empty.
	switch strings.ToLower(strings.TrimSpace(c.Network.EgressMode)) {
	case "", "auto", "direct", "proxy":
	default:
		return fmt.Errorf("network.egress_mode %q invalid (auto|direct|proxy)", c.Network.EgressMode)
	}
	for _, port := range []int{c.Network.ForwardPort, c.Network.MBPort, c.Network.RPCPort} {
		if port < 0 || port > 65535 {
			return fmt.Errorf("network port %d out of range", port)
		}
	}
	return nil
}

// NetworkProblem returns "" when the network assignment is complete
// enough to start EasyTier, else a human-readable reason. It is
// reported in /status, never silently papered over.
func (c Config) NetworkProblem() string {
	n := c.Network
	if !n.Enabled {
		return "network disabled in config"
	}
	switch {
	case strings.TrimSpace(n.NetworkName) == "":
		return "network.network_name is empty (awaiting onboarding bundle or manual config)"
	case len(n.Peers) == 0:
		return "network.peers is empty (awaiting onboarding bundle or manual config)"
	case strings.TrimSpace(n.VirtualIP) == "":
		return "network.virtual_ip is empty (awaiting onboarding bundle or manual config)"
	case strings.TrimSpace(n.MBVirtualIP) == "":
		return "network.mb_virtual_ip is empty (awaiting onboarding bundle or manual config)"
	case n.ForwardPort <= 0 || n.MBPort <= 0:
		return "network forward/mb port must be positive"
	}
	return ""
}

// NetworkReady reports whether EasyTier can be started.
func (c Config) NetworkReady() bool { return c.NetworkProblem() == "" }

// defaultNodeName builds the generated node name: sanitized
// hostname + "-" + 4 hex chars of entropy. The bare hostname is
// NOT unique across cloud computers (every Muse VM reports the
// same hostname), so two nodes onboarded with defaults collided
// in MB's node list and name-based target resolution. The suffix
// is generated once and persisted by EnsureNodeName, so restarts
// and re-knocks keep the same name.
func defaultNodeName(hostname string, entropy []byte) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(hostname) {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	host := strings.Trim(b.String(), "-")
	if host == "" {
		host = "musemesh-node"
	}
	return host + "-" + hex.EncodeToString(entropy)
}

// EnsureNodeName guarantees cfg.NodeName is non-empty. A configured
// name is never changed. An empty one gets a generated
// hostname-<4 hex> name, persisted to config.json immediately so
// the knock, the daemon, report project fallback and later
// restarts all use (and keep) the same name.
func EnsureNodeName(home string, cfg *Config) error {
	if strings.TrimSpace(cfg.NodeName) != "" {
		return nil
	}
	entropy := make([]byte, 2)
	if _, err := rand.Read(entropy); err != nil {
		return fmt.Errorf("generate node name suffix: %w", err)
	}
	host, _ := os.Hostname()
	cfg.NodeName = defaultNodeName(host, entropy)
	if err := SaveConfig(home, *cfg); err != nil {
		return fmt.Errorf("persist generated node_name %q: %w", cfg.NodeName, err)
	}
	return nil
}

// EnsureShareDir guarantees cfg.ShareDir is set and exists. An
// explicitly configured directory is kept (only created if missing);
// an empty one defaults to <home>/share and is persisted so status
// and later runs agree. Never overwrites an existing choice.
func EnsureShareDir(home string, cfg *Config) error {
	if strings.TrimSpace(cfg.ShareDir) == "" {
		cfg.ShareDir = filepath.Join(home, "share")
		if err := os.MkdirAll(cfg.ShareDir, 0o700); err != nil {
			return fmt.Errorf("create default share_dir: %w", err)
		}
		return SaveConfig(home, *cfg)
	}
	if err := os.MkdirAll(cfg.ShareDir, 0o700); err != nil {
		return fmt.Errorf("create share_dir: %w", err)
	}
	return nil
}
