package musemesh

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ASTACLE/MuseMesh/internal/procwin"
)

// NetworkManager runs easytier-core in no-tun mode as a child process:
//
//   - no TUN device, no system network changes, no VPN slot;
//   - the mesh is reachable through a loopback port-forward to the
//     configured MuseBridge target only. There is deliberately no
//     socks5: it would let local processes reach any mesh member,
//     breaking the single-target guarantee. The target itself is a
//     config value (parameterization), so "only MB" is a config
//     convention enforced by onboarding, not a code constant;
//   - the network secret goes through ET_NETWORK_SECRET env, never
//     argv (argv is world-readable in the process list).
//
// How the core binary ships (go:embed release vs download-on-install
// vs linked library) is a packaging decision tracked in
// docs/musemesh-research.md; this manager only needs a path, resolved
// from config, then beside the musemesh binary, then PATH.
type NetworkManager struct {
	cfg    NetworkConfig
	secret func() string
	Home   string // node state dir; embedded core extracts under Home/bin

	mu      sync.Mutex
	egress  *egressPlan // active outbound plan (forwarders live here)
	cmd     *exec.Cmd
	done    chan struct{} // closed when the core process exits
	started time.Time
	lastErr string
}

func NewNetworkManager(cfg NetworkConfig, secret func() string) *NetworkManager {
	return &NetworkManager{cfg: cfg, secret: secret}
}

// ResolveCorePath finds the easytier-core binary.
func (m *NetworkManager) ResolveCorePath() (string, error) {
	if p := strings.TrimSpace(m.cfg.CorePath); p != "" {
		if _, err := os.Stat(p); err != nil {
			return "", fmt.Errorf("configured easytier-core %s: %w", p, err)
		}
		return p, nil
	}
	if exe, err := os.Executable(); err == nil {
		beside := filepath.Join(filepath.Dir(exe), "easytier-core")
		if _, err := os.Stat(beside); err == nil {
			return beside, nil
		}
	}
	if p, err := exec.LookPath("easytier-core"); err == nil {
		return p, nil
	}
	if data := EmbeddedCore(); len(data) > 0 && m.Home != "" {
		return extractCore(data, filepath.Join(m.Home, "bin", "easytier-core"))
	}
	return "", fmt.Errorf("easytier-core not found (set network.core_path)")
}

// Args builds the easytier-core argument list. Exported for tests and
// for the status endpoint; contains no secret by construction.
func (m *NetworkManager) Args() []string { return m.argsWithPeers(m.cfg.Peers) }

func (m *NetworkManager) argsWithPeers(peers []string) []string {
	n := m.cfg
	args := []string{
		"--console-log-level", "warn",
		"--network-name", n.NetworkName,
		"--no-tun", "true",
		"--bind-device", "false",
		"--disable-ipv6", "true",
		"--rpc-portal", "127.0.0.1:" + strconv.Itoa(n.RPCPort),
		"--port-forward", fmt.Sprintf("tcp://127.0.0.1:%d/%s:%d", n.ForwardPort, n.MBVirtualIP, n.MBPort),
	}
	if n.VirtualIP != "" {
		args = append(args, "--ipv4", n.VirtualIP)
	}
	for _, peer := range peers {
		args = append(args, "--peers", peer)
	}
	return args
}

// Start launches easytier-core if not already running.
func (m *NetworkManager) Start(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.runningLocked() {
		return nil
	}
	if problem := (Config{Network: m.cfg}).NetworkProblem(); problem != "" {
		m.lastErr = problem
		return fmt.Errorf("network not ready: %s", problem)
	}
	secret := ""
	if m.secret != nil {
		secret = m.secret()
	}
	if secret == "" {
		return fmt.Errorf("no link secret stored yet: finish onboarding first")
	}
	core, err := m.ResolveCorePath()
	if err != nil {
		return err
	}
	// Egress: direct if reachable, else embedded CONNECT/SOCKS5
	// forwarding to the peers (cloud egress-proxy environments).
	// Re-planned on every start, so daemon self-heal re-probes.
	plan, err := planEgress(ctx, m.cfg)
	if err != nil {
		m.lastErr = err.Error()
		return err
	}
	cmd := exec.CommandContext(ctx, core, m.argsWithPeers(plan.peers)...)
	procwin.Hide(cmd) // no console flash if ever run on Windows
	cmd.Env = append(os.Environ(), "ET_NETWORK_SECRET="+secret)
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		plan.close()
		m.lastErr = err.Error()
		return fmt.Errorf("start easytier-core: %w", err)
	}
	if m.egress != nil && m.egress != plan {
		m.egress.close() // core-exit race: never orphan old forwarders
	}
	m.egress = plan
	m.cmd = cmd
	m.done = make(chan struct{})
	m.started = time.Now()
	m.lastErr = ""
	done := m.done
	go func() {
		err := cmd.Wait()
		close(done)
		m.mu.Lock()
		defer m.mu.Unlock()
		if m.egress == plan {
			plan.close()
			m.egress = nil
		}
		if err != nil {
			m.lastErr = err.Error()
		}
	}()
	return nil
}

// Stop terminates the core process.
// runningLocked reports core liveness via the done channel, never
// cmd.ProcessState (written by Wait without our lock: data race).
func (m *NetworkManager) runningLocked() bool {
	if m.cmd == nil || m.done == nil {
		return false
	}
	select {
	case <-m.done:
		return false
	default:
		return true
	}
}

func (m *NetworkManager) Stop() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.runningLocked() {
		_ = m.cmd.Process.Kill()
	}
	if m.egress != nil {
		m.egress.close()
		m.egress = nil
	}
	m.cmd = nil
	m.done = nil
}

// NetworkStatus is the honest, queryable network state. Running only
// means the core process is alive; reachability of MuseBridge is
// proven separately by the daemon's health checks — never conflated.
type NetworkStatus struct {
	Enabled     bool      `json:"enabled"`
	Ready       bool      `json:"ready"` // assignment complete enough to start
	Problem     string    `json:"problem,omitempty"`
	Running     bool      `json:"running"`
	Since       time.Time `json:"since,omitempty"`
	LastErr     string    `json:"last_err,omitempty"`
	NetworkName string    `json:"network_name,omitempty"`
	VirtualIP   string    `json:"virtual_ip,omitempty"`
	Peers       []string  `json:"peers,omitempty"`
	Args        []string  `json:"args,omitempty"`
	Egress      string    `json:"egress,omitempty"`       // direct | proxy (active plan)
	EgressProxy string    `json:"egress_proxy,omitempty"` // redacted scheme://host
}

func (m *NetworkManager) Status() NetworkStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	problem := Config{Network: m.cfg}.NetworkProblem()
	st := NetworkStatus{
		Enabled: m.cfg.Enabled, Ready: problem == "", Problem: problem,
		LastErr: m.lastErr, NetworkName: m.cfg.NetworkName,
		VirtualIP: m.cfg.VirtualIP, Peers: m.cfg.Peers,
	}
	if m.runningLocked() {
		st.Running = true
		st.Since = m.started
		if m.egress != nil {
			st.Args = m.argsWithPeers(m.egress.peers)
			st.Egress = m.egress.mode
			st.EgressProxy = m.egress.proxyLabel
		} else {
			st.Args = m.Args()
		}
	}
	return st
}
