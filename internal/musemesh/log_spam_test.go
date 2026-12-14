package musemesh

import (
	"strings"
	"testing"
	"time"
)

// Regression (2026-12-14 main node): in proxy-egress cloud VMs raw UDP
// cannot leave, yet easytier-core kept retrying UDP hole punching and
// STUN/DNS lookups, spamming daemon.log at ~1.7KB/s (~145MB/day).
// Proxy mode must disable UDP hole punching; direct mode keeps it.
func TestProxyEgressDisablesUDPHolePunching(t *testing.T) {
	cfg := DefaultConfig().Network
	cfg.Enabled = true
	cfg.NetworkName = "Link"
	cfg.VirtualIP = "10.0.0.22/24"
	cfg.Peers = []string{"tcp://example.invalid:443"}
	cfg.MBVirtualIP = "10.0.0.1"

	cfg.EgressMode = "proxy"
	m := NewNetworkManager(cfg, func() string { return "x" })
	args := strings.Join(m.Args(), " ")
	if !strings.Contains(args, "--disable-udp-hole-punching true") {
		t.Fatalf("proxy egress must disable UDP hole punching: %s", args)
	}
	// Empty STUN lists disable UDP+TCP STUN (verified against a live
	// core): direct STUN cannot leave a proxy-only VM either, and its
	// DNS lookups were the remaining log spam after hole punching off.
	if !strings.Contains(args, "--stun-servers --tcp-stun-servers") {
		t.Fatalf("proxy egress must disable STUN probing: %s", args)
	}

	cfg.EgressMode = "direct"
	m = NewNetworkManager(cfg, func() string { return "x" })
	args = strings.Join(m.Args(), " ")
	if strings.Contains(args, "--disable-udp-hole-punching") || strings.Contains(args, "--stun-servers") {
		t.Fatalf("direct egress must keep UDP hole punching and STUN: %s", args)
	}
}

// While MB is unreachable each claim attempt also makes easytier-core
// log a port-forward ERROR, so the poll itself must back off, not
// just its own log line. Cap keeps recovery detection within 30s.
func TestClaimPollBackoff(t *testing.T) {
	want := []time.Duration{3, 6, 12, 24, 30, 30}
	for failures, w := range want {
		if got := claimPollWait(failures); got != w*time.Second {
			t.Fatalf("claimPollWait(%d) = %v, want %v", failures, got, w*time.Second)
		}
	}
}

// Regression (same incident): jobLoop logged every 3s claim failure
// while MB/PC was offline, forever. First failure logs, repeats are
// counted and summarized at most once per interval, recovery logs.
func TestFailureLogGate(t *testing.T) {
	g := &failureLogGate{interval: 5 * time.Minute}
	t0 := time.Date(2026, 12, 14, 12, 19, 0, 0, time.UTC)

	if log, suppressed := g.failure(t0); !log || suppressed != 0 {
		t.Fatalf("first failure must log: log=%v suppressed=%d", log, suppressed)
	}
	for i := 1; i <= 10; i++ {
		if log, _ := g.failure(t0.Add(time.Duration(i) * 3 * time.Second)); log {
			t.Fatalf("repeat failure %d inside interval must not log", i)
		}
	}
	if log, suppressed := g.failure(t0.Add(5 * time.Minute)); !log || suppressed != 10 {
		t.Fatalf("after interval must summarize: log=%v suppressed=%d", log, suppressed)
	}
	if recovered, _ := g.success(); !recovered {
		t.Fatal("success after failures must report recovery")
	}
	if recovered, _ := g.success(); recovered {
		t.Fatal("steady success must not report recovery again")
	}
	if log, suppressed := g.failure(t0.Add(6 * time.Minute)); !log || suppressed != 0 {
		t.Fatalf("new outage must log immediately: log=%v suppressed=%d", log, suppressed)
	}
}
