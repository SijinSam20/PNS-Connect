"""PNS Connect relay server (v1.0).

Clients register over TLS, get a 9-digit ID. A viewer asks to connect to a
host ID; attended requests are accepted/rejected on the host PC, unattended
requests run a nonce/proof challenge-response against the host's stored
password verifier (the relay never sees the password). Once paired, the
relay forwards frames/control/file chunks between the pair, prioritising
control over video. Per-IP rate limiting + failure backoff guards ID
lookups and auth attempts. Heartbeats tear down dead sessions.

Usage:  python relay.py --cert relay.crt --key relay.key [--port 8765]
        python relay.py 8765            # legacy positional port
        python relay.py --no-tls        # dev only, plaintext (not secure)
"""
import argparse
import secrets
import socket
import ssl
import threading
import time
from collections import defaultdict, deque

from common import (HEARTBEAT_INTERVAL, HEARTBEAT_TIMEOUT, PROTOCOL_VERSION,
                    Connection, parse, server_context)
from config import load_config


class RateLimiter:
    """Per-IP sliding-window limiter with exponential failure backoff."""

    def __init__(self, max_attempts=10, window=60.0):
        self.max_attempts = max_attempts
        self.window = window
        self.attempts = defaultdict(deque)
        self.failures = defaultdict(int)
        self.backoff_until = {}
        self.lock = threading.Lock()

    def allow(self, ip) -> bool:
        now = time.monotonic()
        with self.lock:
            if now < self.backoff_until.get(ip, 0):
                return False
            dq = self.attempts[ip]
            while dq and now - dq[0] > self.window:
                dq.popleft()
            if len(dq) >= self.max_attempts:
                return False
            dq.append(now)
            return True

    def record_failure(self, ip):
        with self.lock:
            self.failures[ip] += 1
            n = self.failures[ip]
            if n >= 3:
                self.backoff_until[ip] = time.monotonic() + min(2 ** n, 300)

    def record_success(self, ip):
        with self.lock:
            self.failures[ip] = 0
            self.backoff_until.pop(ip, None)


class Client:
    def __init__(self, conn: Connection, addr):
        self.conn = conn
        self.addr = addr
        self.ip = addr[0]
        self.role = None
        self.id = None
        self.partner = None
        self.pending = None
        self.pending_mode = None

    def send(self, obj, priority=0):
        self.conn.send_json(obj, priority=priority)


class Relay:
    def __init__(self, port, tls_context=None):
        self.port = port
        self.tls_context = tls_context
        self.hosts = {}
        self.lock = threading.Lock()
        self.limiter = RateLimiter()

    def new_id(self):
        while True:
            cid = f"{secrets.randbelow(900_000_000) + 100_000_000}"
            with self.lock:
                if cid not in self.hosts:
                    return cid

    # ------------------------------------------------------------------
    def serve(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("0.0.0.0", self.port))
        srv.listen(50)
        kind = "TLS" if self.tls_context else "PLAINTEXT (--no-tls!)"
        print(f"PNS Connect relay v{PROTOCOL_VERSION} listening on port "
              f"{self.port} ({kind})", flush=True)
        while True:
            raw, addr = srv.accept()
            if self.tls_context:
                try:
                    raw.settimeout(10)
                    raw = self.tls_context.wrap_socket(raw, server_side=True)
                    raw.settimeout(None)
                except (ssl.SSLError, OSError) as e:
                    print(f"TLS handshake failed from {addr}: {e}", flush=True)
                    raw.close()
                    continue
            client = Client(Connection(raw), addr)
            threading.Thread(target=self.handle, args=(client,), daemon=True).start()
            threading.Thread(target=self.heartbeat_loop, args=(client,), daemon=True).start()
            print(f"connection from {addr}", flush=True)

    def heartbeat_loop(self, c: Client):
        while not c.conn.closed.is_set():
            time.sleep(HEARTBEAT_INTERVAL)
            if c.partner is None:  # paired pings go end-to-end instead
                c.send({"type": "ping", "ts": time.time()})
            if c.conn.idle_for() > HEARTBEAT_TIMEOUT:
                print(f"heartbeat timeout for {c.role} id={c.id}, closing", flush=True)
                c.conn.close()
                break

    def handle(self, c: Client):
        try:
            kind, msg = c.conn.recv_parsed()
            if kind != "json" or msg.get("type") != "register":
                c.send({"type": "error", "message": "expected register"})
                return
            if msg.get("protocol", PROTOCOL_VERSION) != PROTOCOL_VERSION:
                c.send({"type": "error",
                        "message": f"protocol mismatch (server v{PROTOCOL_VERSION})"})
                return
            c.role = msg.get("role", "viewer")
            c.id = self.new_id()
            if c.role == "host":
                with self.lock:
                    self.hosts[c.id] = c
            c.send({"type": "your_id", "id": c.id, "protocol": PROTOCOL_VERSION})
            print(f"registered {c.role} id={c.id} from {c.ip}", flush=True)
            self.loop(c)
        except (ConnectionError, OSError, ValueError, ssl.SSLError) as e:
            print(f"handler ended for {c.role} id={c.id}: {type(e).__name__}: {e}",
                  flush=True)
        finally:
            self.cleanup(c)
            c.conn.close()

    def loop(self, c: Client):
        while not c.conn.closed.is_set():
            payload = c.conn.recv()
            if c.partner is not None:  # paired: forward, control first
                # all file_* messages share priority 1 so file_done can
                # never overtake file_chunk messages still in the queue;
                # e2e-encrypted payloads carry a clear class byte for this
                if payload[:1] == b"F":
                    prio = 2
                elif payload[:1] == b"A" or b"file_" in payload[:200]:
                    prio = 1
                elif payload[:1] == b"E":
                    prio = {1: 1, 2: 2}.get(payload[1:2][0] if len(payload) > 1 else 0, 0)
                else:
                    prio = 0
                c.partner.conn.send_payload(payload, priority=prio)
                continue
            kind, msg = parse(payload)
            if kind != "json":
                continue
            mtype = msg.get("type")
            if mtype == "ping":
                c.send({"type": "pong", "ts": msg.get("ts")})
            elif mtype == "pong":
                pass
            elif mtype == "connect" and c.role == "viewer":
                self.on_connect(c, msg)
            elif mtype == "auth_response" and c.role == "viewer" and c.pending:
                c.pending.send({"type": "auth_response",
                                "proof": msg.get("proof", "")})
            elif mtype == "auth_challenge" and c.role == "host" and c.pending:
                c.pending.send({"type": "auth_challenge",
                                "salt": msg.get("salt", ""),
                                "challenge": msg.get("challenge", "")})
            elif mtype == "incoming_response" and c.role == "host":
                self.on_response(c, msg)
            elif mtype == "disconnect":
                return

    def on_connect(self, viewer: Client, msg):
        if not self.limiter.allow(viewer.ip):
            viewer.send({"type": "error",
                         "message": "Too many attempts — slow down and retry later"})
            return
        target = str(msg.get("target", "")).strip()
        mode = msg.get("mode", "attended")
        with self.lock:
            host = self.hosts.get(target)
        if host is None:
            self.limiter.record_failure(viewer.ip)
            viewer.send({"type": "error", "message": f"No PC online with ID {target}"})
            return
        if host.partner is not None or host.pending is not None:
            viewer.send({"type": "error", "message": "That PC is busy"})
            return
        viewer.pending = host
        viewer.pending_mode = mode
        host.pending = viewer
        host.pending_mode = mode
        host.send({"type": "incoming", "from": viewer.id, "ip": viewer.ip,
                   "mode": mode, "pub": msg.get("pub", ""),
                   "kh": msg.get("kh", "")})

    def on_response(self, host: Client, msg):
        viewer = host.pending
        if viewer is None:
            return
        mode = host.pending_mode
        host.pending = None
        host.pending_mode = None
        viewer.pending = None
        viewer.pending_mode = None
        if msg.get("accept"):
            self.limiter.record_success(viewer.ip)
            host.partner = viewer
            viewer.partner = host
            session = {"session_id": secrets.token_hex(8),
                       "nonce": secrets.token_hex(16)}
            host.send({"type": "paired", **session})
            # the host's e2e public key rides along so the viewer can
            # derive the same session key (the relay never sees the key)
            viewer.send({"type": "paired", **session,
                         "host_pub": msg.get("pub", "")})
            print(f"paired viewer={viewer.id} -> host={host.id} "
                  f"session={session['session_id']}", flush=True)
        else:
            if mode == "unattended":
                self.limiter.record_failure(viewer.ip)
                viewer.send({"type": "auth_failed",
                             "message": msg.get("error")
                             or "Unattended password check failed"})
            else:
                viewer.send({"type": "rejected",
                             "message": msg.get("error", "")})

    def unpair(self, c: Client):
        partner = c.partner or c.pending
        for x in (c, partner):
            if x:
                x.partner = None
                x.pending = None
                x.pending_mode = None
        if partner is not None:
            partner.send({"type": "disconnected"})

    def cleanup(self, c: Client):
        self.unpair(c)
        if c.role == "host" and c.id:
            with self.lock:
                self.hosts.pop(c.id, None)
        print(f"disconnected {c.role} id={c.id}", flush=True)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("port_pos", nargs="?", type=int, help="legacy positional port")
    ap.add_argument("--port", type=int)
    ap.add_argument("--cert")
    ap.add_argument("--key")
    ap.add_argument("--config", default="config.json")
    ap.add_argument("--no-tls", action="store_true", help="dev only: plaintext")
    args = ap.parse_args()
    cfg = load_config(args.config)
    port = args.port or args.port_pos or cfg["relay_port"]
    cert = args.cert or cfg.get("tls_cert") or ""
    key = args.key or cfg.get("tls_key") or ""
    ctx = None
    if not args.no_tls:
        if not cert or not key:
            ap.error("TLS cert/key required: pass --cert/--key, set them in "
                     "config.json, generate one with gen_cert.py, or use --no-tls (dev only)")
        ctx = server_context(cert, key)
    Relay(port, ctx).serve()


if __name__ == "__main__":
    main()
