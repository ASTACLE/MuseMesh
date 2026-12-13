package musemesh

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

// echoServer is a fake EasyTier peer: echoes bytes back.
func echoServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(c, c); _ = c.Close() }()
		}
	}()
	return ln.Addr().String()
}

// fakeConnectProxy records CONNECT target + auth, then dials the
// target for real (tests point it at the echo server).
func fakeConnectProxy(t *testing.T, gotTarget, gotAuth *string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				br := bufio.NewReader(c)
				line, err := br.ReadString('\n')
				if err != nil {
					return
				}
				parts := strings.Fields(line)
				if len(parts) < 2 || parts[0] != "CONNECT" {
					return
				}
				*gotTarget = parts[1]
				for {
					h, err := br.ReadString('\n')
					if err != nil || h == "\r\n" {
						break
					}
					if strings.HasPrefix(strings.ToLower(h), "proxy-authorization:") {
						*gotAuth = strings.TrimSpace(h[len("proxy-authorization:"):])
					}
				}
				up, err := net.Dial("tcp", *gotTarget)
				if err != nil {
					_, _ = io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
					return
				}
				defer func() { _ = up.Close() }()
				_, _ = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
				go func() { _, _ = io.Copy(up, br) }()
				_, _ = io.Copy(c, up)
			}(c)
		}
	}()
	return ln.Addr().String()
}

func roundTrip(t *testing.T, addr, msg string) string {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.WriteString(c, msg); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(c, buf); err != nil {
		t.Fatal(err)
	}
	return string(buf)
}

func TestEgressProxyForwarderConnect(t *testing.T) {
	peer := echoServer(t)
	var target, auth string
	proxy := fakeConnectProxy(t, &target, &auth)
	cfg := NetworkConfig{
		Peers:       []string{"tcp://" + peer, "udp://127.0.0.1:11010"},
		EgressMode:  "proxy",
		EgressProxy: "http://user:s3cret@" + proxy,
	}
	plan, err := planEgress(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer plan.close()
	if plan.mode != "proxy" || len(plan.forwarders) != 1 {
		t.Fatalf("plan = %+v", plan)
	}
	if plan.peers[1] != "udp://127.0.0.1:11010" {
		t.Fatalf("udp peer must pass through direct, got %v", plan.peers)
	}
	local := strings.TrimPrefix(plan.peers[0], "tcp://")
	if got := roundTrip(t, local, "hello-mesh"); got != "hello-mesh" {
		t.Fatalf("echo = %q", got)
	}
	if target != peer {
		t.Fatalf("CONNECT target = %q want %q", target, peer)
	}
	wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("user:s3cret"))
	if auth != wantAuth {
		t.Fatalf("auth = %q want %q", auth, wantAuth)
	}
	if strings.Contains(plan.proxyLabel, "s3cret") || strings.Contains(plan.proxyLabel, "user") {
		t.Fatalf("proxy label leaks credentials: %q", plan.proxyLabel)
	}
	plan.close() // idempotent
	plan.close()
}

func TestEgressAutoDirectReachable(t *testing.T) {
	peer := echoServer(t)
	cfg := NetworkConfig{Peers: []string{"tcp://" + peer}, EgressProxy: "http://127.0.0.1:1"}
	plan, err := planEgress(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer plan.close()
	if plan.mode != "direct" || plan.peers[0] != "tcp://"+peer {
		t.Fatalf("direct reachable must stay direct: %+v", plan)
	}
}

func TestEgressAutoFallsBackToProxy(t *testing.T) {
	peer := echoServer(t)
	// Peer URI points at a closed port so the direct probe fails;
	// the mapping proxy dials the real echo peer regardless.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dead := ln.Addr().String()
	_ = ln.Close() // now refuses direct dials
	// Proxy that ignores target and dials echo.
	mapProxy := mappingProxy(t, peer)
	cfg := NetworkConfig{Peers: []string{"tcp://" + dead}, EgressProxy: "http://" + mapProxy}
	plan, err := planEgress(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer plan.close()
	if plan.mode != "proxy" {
		t.Fatalf("auto with blocked direct must fall back to proxy, got %s", plan.mode)
	}
	local := strings.TrimPrefix(plan.peers[0], "tcp://")
	if got := roundTrip(t, local, "via-proxy"); got != "via-proxy" {
		t.Fatalf("echo = %q", got)
	}
}

func mappingProxy(t *testing.T, real string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				br := bufio.NewReader(c)
				if _, err := br.ReadString('\n'); err != nil {
					return
				}
				for {
					h, err := br.ReadString('\n')
					if err != nil || h == "\r\n" {
						break
					}
				}
				up, err := net.Dial("tcp", real)
				if err != nil {
					return
				}
				defer func() { _ = up.Close() }()
				_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\n\r\n")
				go func() { _, _ = io.Copy(up, br) }()
				_, _ = io.Copy(c, up)
			}(c)
		}
	}()
	return ln.Addr().String()
}

func TestEgressForcedProxyWithoutProxyErrors(t *testing.T) {
	for _, k := range []string{"HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy", "HTTP_PROXY", "http_proxy"} {
		t.Setenv(k, "")
	}
	cfg := NetworkConfig{Peers: []string{"tcp://127.0.0.1:443"}, EgressMode: "proxy"}
	if _, err := planEgress(context.Background(), cfg); err == nil {
		t.Fatal("forced proxy without proxy must error, not silently go direct")
	}
}

func TestEgressEnvProxyAndRedaction(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://u:p@proxy.example:3128")
	raw, src := resolveProxyURL(NetworkConfig{})
	if raw == "" || src != "env:HTTPS_PROXY" {
		t.Fatalf("env proxy not resolved: %q %q", raw, src)
	}
	if got := redactProxy(raw); got != "http://proxy.example:3128" {
		t.Fatalf("redact = %q", got)
	}
	// Config wins over env.
	raw, src = resolveProxyURL(NetworkConfig{EgressProxy: "socks5://127.0.0.1:1080"})
	if src != "config" || !strings.HasPrefix(raw, "socks5://") {
		t.Fatalf("config proxy must win: %q %q", raw, src)
	}
}

// fakeSOCKS5 is a minimal no-auth SOCKS5 server dialing for real.
func fakeSOCKS5(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				head := make([]byte, 2)
				if _, err := io.ReadFull(c, head); err != nil {
					return
				}
				if _, err := io.CopyN(io.Discard, c, int64(head[1])); err != nil {
					return
				}
				_, _ = c.Write([]byte{0x05, 0x00})
				req := make([]byte, 4)
				if _, err := io.ReadFull(c, req); err != nil {
					return
				}
				var host string
				switch req[3] {
				case 0x01:
					b := make([]byte, 4)
					_, _ = io.ReadFull(c, b)
					host = net.IP(b).String()
				case 0x03:
					lb := make([]byte, 1)
					_, _ = io.ReadFull(c, lb)
					b := make([]byte, int(lb[0]))
					_, _ = io.ReadFull(c, b)
					host = string(b)
				default:
					return
				}
				pb := make([]byte, 2)
				_, _ = io.ReadFull(c, pb)
				port := int(pb[0])<<8 | int(pb[1])
				up, err := net.Dial("tcp", net.JoinHostPort(host, itoa(port)))
				if err != nil {
					_, _ = c.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
					return
				}
				defer func() { _ = up.Close() }()
				_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0})
				go func() { _, _ = io.Copy(up, c) }()
				_, _ = io.Copy(c, up)
			}(c)
		}
	}()
	return ln.Addr().String()
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b []byte
	for i > 0 {
		b = append([]byte{byte('0' + i%10)}, b...)
		i /= 10
	}
	return string(b)
}

func TestEgressSOCKS5Forwarder(t *testing.T) {
	peer := echoServer(t)
	socks := fakeSOCKS5(t)
	cfg := NetworkConfig{
		Peers:       []string{"tcp://" + peer},
		EgressMode:  "proxy",
		EgressProxy: "socks5://" + socks,
	}
	plan, err := planEgress(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer plan.close()
	local := strings.TrimPrefix(plan.peers[0], "tcp://")
	if got := roundTrip(t, local, "socks-ok"); got != "socks-ok" {
		t.Fatalf("echo = %q", got)
	}
}

// TestEgressRealProxySmoke runs only when explicitly pointed at a
// real peer in a real egress-proxy environment:
// MUSEMESH_EGRESS_SMOKE=tcp://host:443 go test -run TestEgressRealProxySmoke
func TestEgressRealProxySmoke(t *testing.T) {
	peer := os.Getenv("MUSEMESH_EGRESS_SMOKE")
	if peer == "" {
		t.Skip("set MUSEMESH_EGRESS_SMOKE=tcp://host:port")
	}
	cfg := NetworkConfig{Peers: []string{peer}, EgressMode: "proxy"}
	plan, err := planEgress(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer plan.close()
	local := strings.TrimPrefix(plan.peers[0], "tcp://")
	c, err := net.DialTimeout("tcp", local, 10*time.Second)
	if err != nil {
		t.Fatalf("dial through forwarder: %v", err)
	}
	defer func() { _ = c.Close() }()
	// Dialing the loopback listener proves nothing; the tunnel is
	// real only if the connection stays open (peer waits for the
	// EasyTier handshake) instead of EOF from a failed CONNECT.
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Fatal("unexpected data from peer")
	} else {
		var ne net.Error
		if !errors.As(err, &ne) || !ne.Timeout() {
			t.Fatalf("tunnel closed immediately (CONNECT failed?): %v", err)
		}
	}
	t.Logf("egress smoke ok via %s", plan.proxyLabel)
}

func TestEgressAutoUDPOnlyStaysDirect(t *testing.T) {
	// Regression: UDP-only peers + proxy env must not hard-fail.
	cfg := NetworkConfig{Peers: []string{"udp://127.0.0.1:11010"}, EgressProxy: "http://127.0.0.1:3128"}
	plan, err := planEgress(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer plan.close()
	if plan.mode != "direct" {
		t.Fatalf("udp-only auto must stay direct, got %s", plan.mode)
	}
}

func TestEgressBadProxyFailsAtPlan(t *testing.T) {
	for _, proxy := range []string{"socks4://127.0.0.1:1080", "http://127.0.0.1"} {
		cfg := NetworkConfig{Peers: []string{"tcp://127.0.0.1:443"}, EgressMode: "proxy", EgressProxy: proxy}
		if _, err := planEgress(context.Background(), cfg); err == nil {
			t.Fatalf("proxy %q must fail at plan time, not silently at dial", proxy)
		}
	}
}

func TestEgressCloseDropsEstablished(t *testing.T) {
	peer := echoServer(t)
	var target, auth string
	proxy := fakeConnectProxy(t, &target, &auth)
	cfg := NetworkConfig{Peers: []string{"tcp://" + peer}, EgressMode: "proxy", EgressProxy: "http://" + proxy}
	plan, err := planEgress(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	local := strings.TrimPrefix(plan.peers[0], "tcp://")
	c, err := net.DialTimeout("tcp", local, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if _, err := io.WriteString(c, "x"); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 1)
	if _, err := io.ReadFull(c, buf); err != nil {
		t.Fatal(err)
	}
	plan.close()
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Read(buf); err == nil {
		t.Fatal("established connection must drop on plan close")
	}
}
