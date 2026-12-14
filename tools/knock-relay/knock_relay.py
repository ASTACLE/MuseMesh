#!/usr/bin/env python3
"""MuseMesh knock relay: a minimal, secret-free forwarding endpoint.

Why this exists
---------------
A brand-new Muse (cloud VM) is not yet on the EasyTier "Link" network, so it
cannot reach MuseBridge (MB) on the PC (10.0.0.1:18080) to knock for pairing.
This relay sits on a public HTTPS host that *is* on Link (via a no-tun
EasyTier member exposing a local SOCKS5 proxy) and forwards exactly one
request shape to MB:

    POST /musemesh-knock/api/v2/pairing/exchange
      -> POST http://10.0.0.1:18080/api/v2/pairing/exchange (via SOCKS5)

Security posture
----------------
- Only that one method+path is accepted; everything else is a bare 404.
- The upstream target and SOCKS5 address are hard-coded constants below.
  They are deliberately NOT configurable at runtime (no env/CLI override),
  so this process can never be turned into an open proxy / SSRF gadget.
- The relay holds no secrets. Invite codes and pairing ciphertext pass
  through opaquely; request/response bodies are never logged. Logs contain
  only timestamp, status code and duration.
- Request body size cap, per-IP and global rate limits (token buckets),
  per-IP and global in-flight caps (knock requests block while MB waits
  for the owner's approval, so concurrency must be bounded), and an
  upstream timeout comfortably above MB's own blocking timeout
  (MB answers 408 and the client retries; that status is passed through).
- Binds loopback only; a reverse proxy (Caddy) terminates HTTPS in front.

Stdlib only, single file. See README.md for deployment and rollback.
"""

import http.client
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# --- Hard-coded forwarding target (do not make configurable) ----------------
UPSTREAM_HOST = "10.0.0.1"          # MuseBridge on the PC, Link address
UPSTREAM_PORT = 18080
UPSTREAM_PATH = "/api/v2/pairing/exchange"
SOCKS5_HOST = "127.0.0.1"           # local no-tun EasyTier member
SOCKS5_PORT = 11081

PUBLIC_PATH = "/musemesh-knock/api/v2/pairing/exchange"

BIND_HOST = "127.0.0.1"
BIND_PORT = 18082

MAX_BODY_BYTES = 64 * 1024          # pairing payloads are small
MAX_RESPONSE_BYTES = 256 * 1024
UPSTREAM_TIMEOUT_S = 120.0          # > MB blocking window (MB 408s first)
CLIENT_READ_TIMEOUT_S = 30.0

# Rate limits (token buckets). A legitimate knock blocks until MB times out
# (408) and the client retries, so sustained allowance must cover a retry
# loop; burst is small to blunt invite-code guessing.
PER_IP_BURST = 8
PER_IP_REFILL_PER_S = 1.0 / 10.0    # 6/min sustained per IP
GLOBAL_BURST = 30
GLOBAL_REFILL_PER_S = 1.0 / 2.0     # 30/min sustained globally
PER_IP_MAX_INFLIGHT = 2
GLOBAL_MAX_INFLIGHT = 16


class TokenBucket:
    def __init__(self, capacity, refill_per_s):
        self.capacity = float(capacity)
        self.refill = float(refill_per_s)
        self.tokens = float(capacity)
        self.updated = time.monotonic()
        self.lock = threading.Lock()

    def take(self):
        now = time.monotonic()
        with self.lock:
            self.tokens = min(
                self.capacity, self.tokens + (now - self.updated) * self.refill
            )
            self.updated = now
            if self.tokens >= 1.0:
                self.tokens -= 1.0
                return True
            return False


class Limiter:
    """Per-IP + global token buckets and in-flight caps."""

    def __init__(self):
        self.global_bucket = TokenBucket(GLOBAL_BURST, GLOBAL_REFILL_PER_S)
        self.ip_buckets = {}
        self.ip_inflight = {}
        self.global_inflight = 0
        self.lock = threading.Lock()

    def acquire(self, ip):
        """Return True if the request may proceed (caller must release)."""
        with self.lock:
            bucket = self.ip_buckets.get(ip)
            if bucket is None:
                # Bound memory: forget idle buckets when the table grows.
                if len(self.ip_buckets) > 4096:
                    self.ip_buckets.clear()
                bucket = TokenBucket(PER_IP_BURST, PER_IP_REFILL_PER_S)
                self.ip_buckets[ip] = bucket
            if self.global_inflight >= GLOBAL_MAX_INFLIGHT:
                return False
            if self.ip_inflight.get(ip, 0) >= PER_IP_MAX_INFLIGHT:
                return False
        if not bucket.take():
            return False
        if not self.global_bucket.take():
            return False
        with self.lock:
            if self.global_inflight >= GLOBAL_MAX_INFLIGHT:
                return False
            if self.ip_inflight.get(ip, 0) >= PER_IP_MAX_INFLIGHT:
                return False
            self.global_inflight += 1
            self.ip_inflight[ip] = self.ip_inflight.get(ip, 0) + 1
        return True

    def release(self, ip):
        with self.lock:
            self.global_inflight = max(0, self.global_inflight - 1)
            n = self.ip_inflight.get(ip, 0) - 1
            if n <= 0:
                self.ip_inflight.pop(ip, None)
            else:
                self.ip_inflight[ip] = n


LIMITER = Limiter()


def socks5_connect(host, port, timeout):
    """Minimal SOCKS5 (no-auth, IPv4 CONNECT) dialer. Returns a socket."""
    sock = socket.create_connection((SOCKS5_HOST, SOCKS5_PORT), timeout=timeout)
    try:
        sock.settimeout(timeout)
        sock.sendall(b"\x05\x01\x00")  # VER, NMETHODS=1, NO-AUTH
        resp = _recv_exact(sock, 2)
        if resp != b"\x05\x00":
            raise OSError("socks5: method not accepted")
        ip = socket.inet_aton(host)
        sock.sendall(b"\x05\x01\x00\x01" + ip + port.to_bytes(2, "big"))
        head = _recv_exact(sock, 4)
        if head[0] != 0x05 or head[1] != 0x00:
            raise OSError("socks5: connect refused rep=%d" % head[1])
        atyp = head[3]
        if atyp == 0x01:
            _recv_exact(sock, 4 + 2)
        elif atyp == 0x03:
            ln = _recv_exact(sock, 1)[0]
            _recv_exact(sock, ln + 2)
        elif atyp == 0x04:
            _recv_exact(sock, 16 + 2)
        else:
            raise OSError("socks5: bad atyp")
        return sock
    except Exception:
        sock.close()
        raise


def _recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise OSError("socks5: eof")
        buf += chunk
    return buf


class SocksHTTPConnection(http.client.HTTPConnection):
    def connect(self):
        self.sock = socks5_connect(self.host, self.port, self.timeout)


def log_line(status, duration_ms):
    # Only timestamp / status / duration. Never bodies, codes, or IPs.
    ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    print(f"{ts} status={status} duration_ms={duration_ms}", flush=True)


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "knock-relay"
    sys_version = ""

    # Silence default logging (it would print paths / client IPs).
    def log_message(self, fmt, *args):
        pass

    def _client_ip(self):
        # We only listen on loopback behind Caddy; the last X-Forwarded-For
        # entry is the one Caddy itself appended (the real client).
        xff = self.headers.get("X-Forwarded-For", "")
        parts = [p.strip() for p in xff.split(",") if p.strip()]
        if parts:
            return parts[-1]
        return self.client_address[0]

    def _reply_empty(self, status, started, extra_headers=None):
        try:
            self.send_response(status)
            self.send_header("Content-Length", "0")
            self.send_header("Cache-Control", "no-store")
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
        except (BrokenPipeError, ConnectionResetError):
            pass
        log_line(status, int((time.monotonic() - started) * 1000))

    def _handle(self):
        started = time.monotonic()
        # Exact path match (query string not allowed to change routing).
        path = self.path.split("?", 1)[0]
        if self.command != "POST" or path != PUBLIC_PATH:
            self._drain_body_quietly()
            self._reply_empty(404, started)
            return

        client_ip = self._client_ip()
        if not LIMITER.acquire(client_ip):
            self._drain_body_quietly()
            self._reply_empty(429, started, {"Retry-After": "10"})
            return
        try:
            self._forward(started, client_ip)
        finally:
            LIMITER.release(client_ip)

    def _drain_body_quietly(self):
        # Drain modest bodies before replying so the reverse proxy does not
        # see a reset mid-upload (which it would surface as 502 instead of
        # our 404/429/413). Truly huge bodies are cut off, not drained.
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        if 0 < length <= 1024 * 1024:
            try:
                self.connection.settimeout(5)
                remaining = length
                while remaining > 0:
                    chunk = self.rfile.read(min(8192, remaining))
                    if not chunk:
                        break
                    remaining -= len(chunk)
            except OSError:
                pass
        self.close_connection = True

    def _forward(self, started, client_ip):
        # Body size cap before reading.
        try:
            length = int(self.headers.get("Content-Length") or -1)
        except ValueError:
            length = -1
        if length < 0:
            self._reply_empty(400, started)
            return
        if length > MAX_BODY_BYTES:
            self._drain_body_quietly()
            self.close_connection = True
            self._reply_empty(413, started)
            return
        try:
            self.connection.settimeout(CLIENT_READ_TIMEOUT_S)
            body = self.rfile.read(length) if length else b""
        except OSError:
            self._reply_empty(400, started)
            return
        if len(body) != length:
            self._reply_empty(400, started)
            return

        headers = {
            "Content-Type": self.headers.get(
                "Content-Type", "application/json"
            ),
            # Real client for MB's per-source knock rate bucket.
            # MB trusts this only because the direct source is this
            # relay's Link member address; the marker header names
            # the relay hop explicitly for audit/debugging.
            "X-Forwarded-For": client_ip,
            "X-MuseMesh-Knock-Relay": "osaka",
            "Connection": "close",
        }
        conn = SocksHTTPConnection(
            UPSTREAM_HOST, UPSTREAM_PORT, timeout=UPSTREAM_TIMEOUT_S
        )
        try:
            conn.request("POST", UPSTREAM_PATH, body=body, headers=headers)
            resp = conn.getresponse()
            data = resp.read(MAX_RESPONSE_BYTES + 1)
            status = resp.status
            ctype = resp.getheader("Content-Type")
        except (TimeoutError, socket.timeout):
            self._reply_empty(504, started)
            return
        except OSError:
            # Upstream unreachable (PC off / Link down). No detail leaked.
            self._reply_empty(502, started)
            return
        finally:
            conn.close()

        if len(data) > MAX_RESPONSE_BYTES:
            self._reply_empty(502, started)
            return
        try:
            self.send_response(status)
            if ctype:
                self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            if data:
                self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError):
            pass
        log_line(status, int((time.monotonic() - started) * 1000))

    do_GET = _handle
    do_POST = _handle
    do_PUT = _handle
    do_DELETE = _handle
    do_PATCH = _handle
    do_HEAD = _handle
    do_OPTIONS = _handle


def main():
    port = BIND_PORT
    if len(sys.argv) > 1:  # loopback bind port only; target stays hard-coded
        port = int(sys.argv[1])
    server = ThreadingHTTPServer((BIND_HOST, port), Handler)
    server.daemon_threads = True
    print(
        f"{time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())} "
        f"knock-relay listening on {BIND_HOST}:{port}",
        flush=True,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
