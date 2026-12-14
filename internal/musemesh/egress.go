package musemesh

// Egress proxy support: some cloud computers can only reach the
// internet through an HTTP CONNECT / SOCKS5 egress proxy; raw TCP to
// the EasyTier initial peer is blocked there (observed on a real
// Muse cloud node, 2026-12-14). Official easytier-core has no
// outbound-proxy client option (--socks5 is a server INTO the virtual
// network, --proxy-networks exports subnets; only a community fork
// adds --http-proxy), so the node tool embeds the forwarding layer:
//
//   - auto mode probes a direct TCP dial to each tcp:// peer; if all
//     fail and a proxy is configured (config or the standard
//     HTTPS_PROXY/ALL_PROXY/HTTP_PROXY environment), it starts a
//     loopback forwarder per tcp peer and hands easytier-core
//     tcp://127.0.0.1:<port> instead. The forwarder CONNECTs through
//     the egress proxy to the real peer.
//   - udp:// peers cannot ride CONNECT and stay direct (documented
//     degradation; onboarding bundles ship a tcp peer).
//   - proxy credentials never reach logs/status: only scheme+host
//     are reported. Prefer the environment over config for secrets.

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// egressPlan is the resolved outbound path for one network start.
type egressPlan struct {
	mode       string   // "direct" | "proxy"
	peers      []string // effective peer URIs handed to easytier-core
	proxyLabel string   // redacted scheme://host, proxy mode only
	forwarders []*peerForwarder
}

func (p *egressPlan) close() {
	for _, f := range p.forwarders {
		f.close()
	}
}

// resolveProxyURL returns the configured proxy or the first standard
// environment proxy, plus where it came from.
func resolveProxyURL(cfg NetworkConfig) (string, string) {
	if v := strings.TrimSpace(cfg.EgressProxy); v != "" {
		return v, "config"
	}
	for _, k := range []string{"HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy", "HTTP_PROXY", "http_proxy"} {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			return v, "env:" + k
		}
	}
	return "", ""
}

// redactProxy renders scheme://host:port only — never credentials.
func redactProxy(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "(unparseable proxy)"
	}
	return u.Scheme + "://" + u.Host
}

// parseTCPPeer extracts host:port from a tcp:// peer URI.
func parseTCPPeer(peer string) (string, bool) {
	if !strings.HasPrefix(peer, "tcp://") {
		return "", false
	}
	hostport := strings.TrimPrefix(peer, "tcp://")
	if i := strings.IndexAny(hostport, "/?"); i >= 0 {
		hostport = hostport[:i]
	}
	if _, _, err := net.SplitHostPort(hostport); err != nil {
		return "", false
	}
	return hostport, true
}

// planEgress decides direct vs proxy and, in proxy mode, starts the
// loopback forwarders. Caller owns plan.close() on stop/failure.
func planEgress(ctx context.Context, cfg NetworkConfig) (*egressPlan, error) {
	mode := strings.ToLower(strings.TrimSpace(cfg.EgressMode))
	if mode == "" {
		mode = "auto"
	}
	proxyRaw, _ := resolveProxyURL(cfg)
	if mode == "direct" {
		return &egressPlan{mode: "direct", peers: cfg.Peers}, nil
	}
	if mode == "auto" {
		hasTCP := false
		for _, peer := range cfg.Peers {
			if _, ok := parseTCPPeer(peer); ok {
				hasTCP = true
			}
		}
		if !hasTCP || anyDirectReachable(ctx, cfg.Peers) || proxyRaw == "" {
			// Direct works, or no proxy to fall back to: hand the
			// peers over unchanged and let easytier-core report
			// its own honest failure.
			return &egressPlan{mode: "direct", peers: cfg.Peers}, nil
		}
	}
	// proxy mode (forced, or auto with direct blocked)
	if proxyRaw == "" {
		return nil, fmt.Errorf("egress_mode=proxy but no proxy configured (set network.egress_proxy or HTTPS_PROXY)")
	}
	proxyURL, err := url.Parse(proxyRaw)
	if err != nil || proxyURL.Host == "" {
		return nil, fmt.Errorf("unparseable egress proxy %s", redactProxy(proxyRaw))
	}
	switch strings.ToLower(proxyURL.Scheme) {
	case "http", "https", "socks5", "socks5h":
	default:
		return nil, fmt.Errorf("unsupported egress proxy scheme %q (want http/https/socks5)", proxyURL.Scheme)
	}
	if _, _, err := net.SplitHostPort(proxyURL.Host); err != nil {
		return nil, fmt.Errorf("egress proxy %s has no port (write host:port explicitly)", redactProxy(proxyRaw))
	}
	plan := &egressPlan{mode: "proxy", proxyLabel: redactProxy(proxyRaw)}
	for _, peer := range cfg.Peers {
		hostport, isTCP := parseTCPPeer(peer)
		if !isTCP {
			plan.peers = append(plan.peers, peer) // udp etc.: direct, documented
			continue
		}
		f, err := startPeerForwarder(proxyURL, hostport)
		if err != nil {
			plan.close()
			return nil, err
		}
		plan.forwarders = append(plan.forwarders, f)
		plan.peers = append(plan.peers, "tcp://"+f.addr())
	}
	if len(plan.forwarders) == 0 {
		return nil, fmt.Errorf("egress proxy requested but no tcp:// peer to forward (udp peers cannot ride CONNECT)")
	}
	return plan, nil
}

// anyDirectReachable probes tcp peers with a short dial. Accepting
// TCP is NOT enough: a cloud egress interceptor also accepts the
// dial, then answers with its own banner/refusal, and easytier-core
// dies on the handshake ("body too long") while auto mode believes
// direct works (observed on the main account's cloud node,
// 2026-12-14: node ET forward dead, daemon only reachable through
// a legacy forward). A real EasyTier peer says nothing until the
// client handshakes, so: dial, then listen briefly. Unsolicited
// bytes (or an immediate close) mean an interceptor, not a peer;
// silence means direct is plausibly real.
func anyDirectReachable(ctx context.Context, peers []string) bool {
	d := net.Dialer{Timeout: 1500 * time.Millisecond}
	for _, peer := range peers {
		hostport, ok := parseTCPPeer(peer)
		if !ok {
			continue
		}
		conn, err := d.DialContext(ctx, "tcp", hostport)
		if err != nil {
			continue
		}
		silent := peerStaysSilent(conn)
		_ = conn.Close()
		if silent {
			return true
		}
	}
	return false
}

// peerStaysSilent reports whether the far end sends nothing within
// the probe window. Any byte, EOF or reset is an interceptor (or a
// non-EasyTier service); only a read timeout counts as silent.
func peerStaysSilent(conn net.Conn) bool {
	_ = conn.SetReadDeadline(time.Now().Add(600 * time.Millisecond))
	buf := make([]byte, 1)
	_, err := conn.Read(buf)
	if err == nil {
		return false // unsolicited banner: interceptor
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// peerForwarder is one loopback listener forwarding to one real peer
// through the egress proxy. Idempotent close.
type peerForwarder struct {
	ln     net.Listener
	proxy  *url.URL
	target string

	mu      sync.Mutex
	conns   map[net.Conn]struct{}
	lastLog time.Time
}

func startPeerForwarder(proxy *url.URL, target string) (*peerForwarder, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("egress forwarder listen: %w", err)
	}
	f := &peerForwarder{ln: ln, proxy: proxy, target: target, conns: map[net.Conn]struct{}{}}
	go f.serve()
	return f, nil
}

func (f *peerForwarder) addr() string { return f.ln.Addr().String() }

// close stops listening AND drops established forwarded connections:
// a stopped/restarted network must not leave a live tunnel behind.
func (f *peerForwarder) close() {
	_ = f.ln.Close()
	f.mu.Lock()
	defer f.mu.Unlock()
	for c := range f.conns {
		_ = c.Close()
	}
	f.conns = map[net.Conn]struct{}{}
}

func (f *peerForwarder) track(c net.Conn) {
	f.mu.Lock()
	f.conns[c] = struct{}{}
	f.mu.Unlock()
}

func (f *peerForwarder) untrack(c net.Conn) {
	f.mu.Lock()
	delete(f.conns, c)
	f.mu.Unlock()
}

// logDialFailure surfaces proxy failures (rate-limited, redacted)
// instead of silent EOF: status alone cannot explain a dead tunnel.
func (f *peerForwarder) logDialFailure(err error) {
	f.mu.Lock()
	if time.Since(f.lastLog) < time.Minute {
		f.mu.Unlock()
		return
	}
	f.lastLog = time.Now()
	f.mu.Unlock()
	log.Printf("musemesh: egress forward to %s via %s failed: %v", f.target, redactProxy(f.proxy.String()), err)
}

func (f *peerForwarder) serve() {
	for {
		local, err := f.ln.Accept()
		if err != nil {
			return // closed
		}
		go f.handle(local)
	}
}

func (f *peerForwarder) handle(local net.Conn) {
	f.track(local)
	defer f.untrack(local)
	defer func() { _ = local.Close() }()
	remote, err := dialViaProxy(f.proxy, f.target, 15*time.Second)
	if err != nil {
		f.logDialFailure(err)
		return
	}
	f.track(remote)
	defer f.untrack(remote)
	defer func() { _ = remote.Close() }()
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(remote, local); done <- struct{}{} }()
	go func() { _, _ = io.Copy(local, remote); done <- struct{}{} }()
	<-done
}

// dialViaProxy opens a TCP stream to target through an http/https
// CONNECT proxy or a socks5/socks5h proxy.
func dialViaProxy(proxy *url.URL, target string, timeout time.Duration) (net.Conn, error) {
	switch strings.ToLower(proxy.Scheme) {
	case "http", "https":
		return dialHTTPConnect(proxy, target, timeout)
	case "socks5", "socks5h":
		return dialSOCKS5(proxy, target, timeout)
	default:
		return nil, fmt.Errorf("unsupported egress proxy scheme %q (want http/https/socks5)", proxy.Scheme)
	}
}

func dialHTTPConnect(proxy *url.URL, target string, timeout time.Duration) (net.Conn, error) {
	d := net.Dialer{Timeout: timeout}
	var conn net.Conn
	var err error
	if strings.EqualFold(proxy.Scheme, "https") {
		host, _, _ := net.SplitHostPort(proxy.Host)
		conn, err = tls.DialWithDialer(&d, "tcp", proxy.Host, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})
	} else {
		conn, err = d.Dial("tcp", proxy.Host)
	}
	if err != nil {
		return nil, fmt.Errorf("dial egress proxy %s: %w", redactProxy(proxy.String()), err)
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))
	var b strings.Builder
	fmt.Fprintf(&b, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Connection: keep-alive\r\n", target, target)
	if proxy.User != nil {
		pw, _ := proxy.User.Password()
		cred := base64.StdEncoding.EncodeToString([]byte(proxy.User.Username() + ":" + pw))
		fmt.Fprintf(&b, "Proxy-Authorization: Basic %s\r\n", cred)
	}
	b.WriteString("\r\n")
	if _, err := io.WriteString(conn, b.String()); err != nil {
		_ = conn.Close()
		return nil, err
	}
	br := bufio.NewReader(conn)
	status, err := br.ReadString('\n')
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("egress proxy CONNECT: %w", err)
	}
	// Drain headers up to the blank line.
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("egress proxy CONNECT headers: %w", err)
		}
		if line == "\r\n" || line == "\n" {
			break
		}
	}
	if !strings.Contains(status, " 200") {
		_ = conn.Close()
		return nil, fmt.Errorf("egress proxy CONNECT refused: %s", strings.TrimSpace(status))
	}
	_ = conn.SetDeadline(time.Time{})
	if br.Buffered() > 0 {
		return &bufferedConn{Conn: conn, r: br}, nil
	}
	return conn, nil
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.r.Read(p) }

func dialSOCKS5(proxy *url.URL, target string, timeout time.Duration) (net.Conn, error) {
	d := net.Dialer{Timeout: timeout}
	conn, err := d.Dial("tcp", proxy.Host)
	if err != nil {
		return nil, fmt.Errorf("dial egress proxy %s: %w", redactProxy(proxy.String()), err)
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))
	fail := func(err error) (net.Conn, error) { _ = conn.Close(); return nil, err }
	// Greeting: no-auth, plus username/password when present.
	methods := []byte{0x00}
	if proxy.User != nil {
		methods = append(methods, 0x02)
	}
	if _, err := conn.Write(append([]byte{0x05, byte(len(methods))}, methods...)); err != nil {
		return fail(err)
	}
	buf := make([]byte, 2)
	if _, err := io.ReadFull(conn, buf); err != nil {
		return fail(err)
	}
	if buf[0] != 0x05 || buf[1] == 0xFF {
		return fail(fmt.Errorf("egress socks5: no acceptable auth method"))
	}
	if buf[1] == 0x02 {
		if proxy.User == nil {
			return fail(fmt.Errorf("egress socks5: server demands auth, none configured"))
		}
		pw, _ := proxy.User.Password()
		user := proxy.User.Username()
		if len(user) > 255 || len(pw) > 255 {
			return fail(fmt.Errorf("egress socks5: credentials too long"))
		}
		req := []byte{0x01, byte(len(user))}
		req = append(req, user...)
		req = append(req, byte(len(pw)))
		req = append(req, pw...)
		if _, err := conn.Write(req); err != nil {
			return fail(err)
		}
		if _, err := io.ReadFull(conn, buf); err != nil {
			return fail(err)
		}
		if buf[1] != 0x00 {
			return fail(fmt.Errorf("egress socks5: auth refused"))
		}
	}
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return fail(err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return fail(err)
	}
	req := []byte{0x05, 0x01, 0x00}
	if ip := net.ParseIP(host); ip != nil && ip.To4() != nil {
		req = append(req, 0x01)
		req = append(req, ip.To4()...)
	} else {
		if len(host) > 255 {
			return fail(fmt.Errorf("egress socks5: host too long"))
		}
		req = append(req, 0x03, byte(len(host)))
		req = append(req, host...)
	}
	req = append(req, byte(port>>8), byte(port))
	if _, err := conn.Write(req); err != nil {
		return fail(err)
	}
	head := make([]byte, 4)
	if _, err := io.ReadFull(conn, head); err != nil {
		return fail(err)
	}
	if head[1] != 0x00 {
		return fail(fmt.Errorf("egress socks5: connect refused (code %d)", head[1]))
	}
	// Skip bound address.
	var skip int
	switch head[3] {
	case 0x01:
		skip = 4 + 2
	case 0x03:
		lb := make([]byte, 1)
		if _, err := io.ReadFull(conn, lb); err != nil {
			return fail(err)
		}
		skip = int(lb[0]) + 2
	case 0x04:
		skip = 16 + 2
	default:
		return fail(fmt.Errorf("egress socks5: bad address type %d", head[3]))
	}
	if _, err := io.CopyN(io.Discard, conn, int64(skip)); err != nil {
		return fail(err)
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}
