#!/usr/bin/env python3
"""Local tests for knock_relay: fake SOCKS5 + fake MB upstream.

Run: python3 test_knock_relay.py   (stdlib only, no network beyond loopback)
The relay's hard-coded target is monkeypatched in-process for the test only;
the shipped file has no runtime override.
"""
import http.client
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import knock_relay as kr

# --- fake MB upstream -------------------------------------------------------
seen = {}


class FakeMB(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        seen["path"] = self.path
        seen["body"] = body
        seen["xff"] = self.headers.get("X-Forwarded-For")
        seen["relay"] = self.headers.get("X-MuseMesh-Knock-Relay")
        if body == b"slow":
            time.sleep(2)
        payload = b'{"ok":true}'
        self.send_response(408 if body == b"wait" else 200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


mb = ThreadingHTTPServer(("127.0.0.1", 0), FakeMB)
threading.Thread(target=mb.serve_forever, daemon=True).start()
MB_PORT = mb.server_address[1]

# --- fake SOCKS5 that dials the fake MB regardless of requested target -----
def socks_server(listener):
    while True:
        try:
            c, _ = listener.accept()
        except OSError:
            return
        threading.Thread(target=socks_conn, args=(c,), daemon=True).start()


def socks_conn(c):
    try:
        head = c.recv(3)
        assert head == b"\x05\x01\x00", head
        c.sendall(b"\x05\x00")
        req = c.recv(10)
        assert req[:4] == b"\x05\x01\x00\x01", req
        seen["socks_target"] = (
            socket.inet_ntoa(req[4:8]),
            int.from_bytes(req[8:10], "big"),
        )
        upstream = socket.create_connection(("127.0.0.1", MB_PORT))
        c.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")

        def pump(a, b):
            try:
                while True:
                    data = a.recv(65536)
                    if not data:
                        break
                    b.sendall(data)
            except OSError:
                pass
            finally:
                try:
                    b.shutdown(socket.SHUT_WR)
                except OSError:
                    pass

        threading.Thread(target=pump, args=(c, upstream), daemon=True).start()
        pump(upstream, c)
    except (OSError, AssertionError):
        pass
    finally:
        c.close()


listener = socket.socket()
listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
listener.bind(("127.0.0.1", 0))
listener.listen(50)
SOCKS_PORT = listener.getsockname()[1]
threading.Thread(target=socks_server, args=(listener,), daemon=True).start()

# --- relay under test (monkeypatch constants in-process only) ---------------
kr.SOCKS5_PORT = SOCKS_PORT
relay = ThreadingHTTPServer(("127.0.0.1", 0), kr.Handler)
relay.daemon_threads = True
threading.Thread(target=relay.serve_forever, daemon=True).start()
RELAY_PORT = relay.server_address[1]
PATH = "/musemesh-knock/api/v2/pairing/exchange"


def call(method, path, body=None, headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", RELAY_PORT, timeout=10)
    conn.request(method, path, body=body, headers=headers or {})
    resp = conn.getresponse()
    data = resp.read()
    conn.close()
    return resp.status, data


def main():
    # Wrong path / wrong method -> 404, nothing forwarded.
    assert call("GET", "/")[0] == 404
    assert call("GET", PATH)[0] == 404
    assert call("POST", "/musemesh-knock/api/v2/pairing/other", b"{}")[0] == 404
    assert call("POST", "/api/v2/pairing/exchange", b"{}")[0] == 404

    # Correct knock forwards verbatim to hard-coded target via SOCKS5.
    status, data = call(
        "POST", PATH, b'{"code":"x"}',
        {"Content-Type": "application/json", "X-Forwarded-For": "1.2.3.4, 203.0.113.9"},
    )
    assert status == 200 and data == b'{"ok":true}', (status, data)
    assert seen["path"] == "/api/v2/pairing/exchange"
    assert seen["body"] == b'{"code":"x"}'
    assert seen["socks_target"] == ("10.0.0.1", 18080), seen["socks_target"]
    assert seen["xff"] == "203.0.113.9"  # last XFF entry (Caddy-appended)
    assert seen["relay"] == "osaka"  # source identifier for MB rate bucketing

    # MB 408 (still waiting for approval) passes through for client retry.
    assert call("POST", PATH, b"wait")[0] == 408

    # Oversize body -> 413.
    assert call("POST", PATH, b"x" * (kr.MAX_BODY_BYTES + 1))[0] == 413

    # Rate limit: fresh IP bucket burst is 8; hammering yields 429s.
    codes = [
        call("POST", PATH, b"{}", {"X-Forwarded-For": "198.51.100.7"})[0]
        for _ in range(20)
    ]
    assert 429 in codes and codes.count(200) <= kr.PER_IP_BURST, codes

    print("all knock-relay tests passed")


if __name__ == "__main__":
    main()
