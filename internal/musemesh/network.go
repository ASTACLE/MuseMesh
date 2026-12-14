package musemesh

import (
	"context"
	"fmt"
	"net"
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

	mu     sync.Mutex
	egress *egressPlan // active outbound plan (forwarders live here)
	// listenPort is the EasyTier listener port chosen at Start
	// (default 11010, shifted when occupied). probePort is the
	// free-port probe, injectable for tests.
	listenPort int
	probePort  func(port int) bool
	cmd        *exec.Cmd
	done       chan struct{} // closed when the core process exits
	started    time.Time
	lastErr    string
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

// defaultListenPort is EasyTier's stock listener port. A cloud
// computer may already run another EasyTier on it (the main
// account's VM does), so Start probes and shifts instead of
// letting the core die on bind.
const defaultListenPort = 11010

// probePortFree reports whether both TCP and UDP can bind the
// port. Binding is the only honest probe: a connect check
// cannot see a UDP occupant. Both the wildcard and the loopback
// address are probed: on Windows a wildcard bind succeeds even
// while 127.0.0.1:port is held (and vice versa), so probing
// only 0.0.0.0 reported occupied ports free there.
func probePortFree(port int) bool {
	for _, host := range []string{"0.0.0.0", "127.0.0.1"} {
		tcp, err := net.Listen("tcp", host+":"+strconv.Itoa(port))
		if err != nil {
			return false
		}
		_ = tcp.Close()
		udp, err := net.ListenPacket("udp", host+":"+strconv.Itoa(port))
		if err != nil {
			return false
		}
		_ = udp.Close()
	}
	return true
}

// pickListenPort returns the first free port at or after
// preferred (scanning 100 ports), so an occupied 11010 shifts
// deterministically to the next free port.
func pickListenPort(preferred int, probe func(port int) bool) (int, error) {
	if probe == nil {
		probe = probePortFree
	}
	for port := preferred; port < preferred+100 && port <= 65535; port++ {
		if probe(port) {
			return port, nil
		}
	}
	return 0, fmt.Errorf("no free EasyTier listen port in %d-%d (all occupied?)", preferred, preferred+99)
}

// Args builds the easytier-core argument list. Exported for tests and
// for the status endpoint; contains no secret by construction.
func (m *NetworkManager) Args() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	port := m.listenPort
	if port <= 0 {
		port = defaultListenPort
	}
	mode := strings.ToLower(strings.TrimSpace(m.cfg.EgressMode))
	if m.egress != nil {
		mode = m.egress.mode // active plan wins over configured intent
	}
	return m.argsWithPeers(m.cfg.Peers, port, mode)
}

func (m *NetworkManager) argsWithPeers(peers []string, listenPort int, egressMode string) []string {
	n := m.cfg
	args := []string{
		"--console-log-level", "warn",
		"--network-name", n.NetworkName,
		"--no-tun", "true",
		"--bind-device", "false",
		"--disable-ipv6", "true",
		"--rpc-portal", "127.0.0.1:" + strconv.Itoa(n.RPCPort),
		// Explicit listeners (verified against easytier-core
		// --help and a live core: repeated --listeners with
		// tcp://+udp:// URLs binds both). Naming the port is
		// what makes the 11010-occupied shift possible, and
		// tcp+udp only drops the stock ws/wg listeners this
		// no-tun node never serves.
		"--listeners", fmt.Sprintf("tcp://0.0.0.0:%d", listenPort),
		"--listeners", fmt.Sprintf("udp://0.0.0.0:%d", listenPort),
		"--port-forward", fmt.Sprintf("tcp://127.0.0.1:%d/%s:%d", n.ForwardPort, n.MBVirtualIP, n.MBPort),
	}
	if egressMode == "proxy" {
		// Raw UDP cannot ride a CONNECT/SOCKS5 egress proxy, so UDP
		// hole punching can never succeed here; left on, the core
		// retries STUN/DNS/hole-punch forever and spams the daemon
		// log (~145MB/day observed on the main node, 2026-12-14).
		// TCP hole punching and relay paths are unaffected.
		// Empty STUN server lists disable UDP and TCP STUN probing
		// for the same reason (its DNS lookups were the remaining
		// spam; empty-list form verified against a live core).
		args = append(args, "--disable-udp-hole-punching", "true",
			"--stun-servers", "--tcp-stun-servers")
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
	// Re-probed on every start (self-heal included): another
	// EasyTier may have taken 11010 since the last run. The
	// probe/bind race is inherent; if the core still dies on
	// bind, heartbeat restart re-probes.
	port, err := pickListenPort(defaultListenPort, m.probePort)
	if err != nil {
		plan.close()
		m.lastErr = err.Error()
		return err
	}
	cmd := exec.CommandContext(ctx, core, m.argsWithPeers(plan.peers, port, plan.mode)...)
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
	m.listenPort = port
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
	ListenPort  int       `json:"listen_port,omitempty"` // actual EasyTier listener port while running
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
		st.ListenPort = m.listenPort
		peers := m.cfg.Peers
		if m.egress != nil {
			peers = m.egress.peers
			st.Egress = m.egress.mode
			st.EgressProxy = m.egress.proxyLabel
		}
		port := m.listenPort
		if port <= 0 {
			port = defaultListenPort
		}
		st.Args = m.argsWithPeers(peers, port, st.Egress)
	}
	return st
}
