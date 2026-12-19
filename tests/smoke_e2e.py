"""Automated end-to-end smoke test for PNS Connect v1.0.

Generates a self-signed cert, starts a real TLS relay subprocess, then
exercises: register -> unattended auth (wrong password, then correct) ->
paired (shared nonce) -> real screen frame -> input forwarded+applied ->
clipboard -> file transfer (SHA-256 verified) -> monitor switch ->
disconnect + audit log. Also unit-checks the rate limiter and scrypt auth.

Run:  python tests/smoke_e2e.py       (exit 0 = pass)
"""
import os
import socket
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from audit import AuditLog                                  # noqa: E402
from auth import (make_password_record, new_nonce, proof_for,  # noqa: E402
                  verify_password, verify_proof)
from common import Connection, connect_tls                  # noqa: E402
from relay import RateLimiter                               # noqa: E402
import transfer as filetx                                   # noqa: E402

PORT = 18765
PASSWORD = "correct horse battery staple"
TMP = tempfile.mkdtemp(prefix="pns_smoke_")


def check(name, cond):
    print(("PASS " if cond else "FAIL ") + name, flush=True)
    if not cond:
        raise AssertionError(name)


def make_conn(crt):
    """Connection owns the socket from one IO thread (see common.py);
    never settimeout() a live Connection socket yourself."""
    sock = connect_tls("127.0.0.1", PORT, ca_cert=crt)
    version = sock.version()  # BEFORE Connection's IO thread owns the socket
    conn = Connection(sock)
    conn.tls_version = version
    return conn


def recv_json(conn):
    while True:
        kind, msg = conn.recv_parsed()
        assert kind == "json", (kind, msg)
        if msg["type"] == "ping":      # heartbeat may interleave anywhere
            conn.send_json({"type": "pong", "ts": msg.get("ts")})
            continue
        if msg["type"] == "pong":
            continue
        return msg


def unattended_attempt(viewer, host, host_id, record, password):
    """One full unattended connect attempt; returns viewer-side result msg."""
    viewer.send_json({"type": "connect", "target": host_id, "mode": "unattended"})
    inc = recv_json(host)
    assert inc["type"] == "incoming" and inc["mode"] == "unattended", inc
    challenge = new_nonce()
    host.send_json({"type": "auth_challenge", "salt": record["salt"],
                    "challenge": challenge})
    ch = recv_json(viewer)
    assert ch["type"] == "auth_challenge", ch
    proof = proof_for(password, ch["salt"], ch["challenge"])
    viewer.send_json({"type": "auth_response", "proof": proof})
    ar = recv_json(host)
    assert ar["type"] == "auth_response", ar
    ok = verify_proof(record, challenge, ar["proof"])
    host.send_json({"type": "incoming_response", "accept": ok})
    return ok


def main():
    import threading
    wd = threading.Timer(90, lambda: (print("WATCHDOG: smoke test timed out", flush=True),
                                      os._exit(3)))
    wd.daemon = True
    wd.start()
    # --- unit checks: auth + rate limiter -------------------------------
    record = make_password_record(PASSWORD)
    check("scrypt verify correct password", verify_password(PASSWORD, record))
    check("scrypt rejects wrong password", not verify_password("nope", record))
    rl = RateLimiter(max_attempts=3, window=60)
    check("rate limiter allows first attempts",
          all(rl.allow("1.2.3.4") for _ in range(3)))
    check("rate limiter blocks burst", not rl.allow("1.2.3.4"))
    for _ in range(3):
        rl.record_failure("5.6.7.8")
    check("rate limiter backs off after failures", not rl.allow("5.6.7.8"))

    # --- cert + relay ----------------------------------------------------
    subprocess.run([sys.executable, os.path.join(ROOT, "gen_cert.py"),
                    "--host", "127.0.0.1", "--out-dir", TMP], check=True,
                   capture_output=True)
    crt = os.path.join(TMP, "relay.crt")
    relay = subprocess.Popen(
        [sys.executable, os.path.join(ROOT, "relay.py"), "--port", str(PORT),
         "--cert", crt, "--key", os.path.join(TMP, "relay.key")],
        cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
    audit_path = os.path.join(TMP, "pns_connect.log")
    audit = AuditLog(audit_path)
    host = viewer = None
    try:
        time.sleep(1.5)
        host = make_conn(crt)
        viewer = make_conn(crt)
        check(f"TLS sockets established (host={host.tls_version!r} "
              f"viewer={viewer.tls_version!r})",
              bool(host.tls_version) and bool(viewer.tls_version))

        host.send_json({"type": "register", "role": "host", "protocol": 2,
                        "unattended": True})
        msg = recv_json(host)
        check(f"host registered with protocol v2 (got {msg})",
              msg["type"] == "your_id" and msg["protocol"] == 2)
        host_id = msg["id"]
        viewer.send_json({"type": "register", "role": "viewer", "protocol": 2})
        vmsg = recv_json(viewer)
        check(f"viewer registered (got {vmsg})", vmsg["type"] == "your_id")

        # wrong password first (must fail), then correct (must pair)
        check("wrong unattended password rejected",
              not unattended_attempt(viewer, host, host_id, record, "wrong"))
        r = recv_json(viewer)
        check("relay reports auth_failed", r["type"] == "auth_failed")

        viewer.send_json({"type": "connect", "target": host_id, "mode": "unattended"})
        inc = recv_json(host)
        challenge = new_nonce()
        host.send_json({"type": "auth_challenge", "salt": record["salt"],
                        "challenge": challenge})
        ch = recv_json(viewer)
        proof = proof_for(PASSWORD, ch["salt"], ch["challenge"])
        viewer.send_json({"type": "auth_response", "proof": proof})
        ar = recv_json(host)
        ok = verify_proof(record, challenge, ar["proof"])
        host.send_json({"type": "incoming_response", "accept": ok})
        audit.log("unattended auth accepted" if ok else "unattended auth FAILED")
        paired_v, paired_h = recv_json(viewer), recv_json(host)
        check("paired with shared session nonce",
              paired_v["type"] == paired_h["type"] == "paired"
              and paired_v["nonce"] == paired_h["nonce"]
              and paired_v["session_id"] == paired_h["session_id"])

        # real screen frame via the agent's capture path
        import agent
        cap = agent.ScreenCapture()
        jpeg = cap.capture_jpeg(quality=60, force=True)
        check("agent captured a real JPEG frame (mode=%s)"
              % cap.monitor["label"], jpeg[:2] == b"\xff\xd8")
        host.send_frame(jpeg)
        kind, body = viewer.recv_parsed()
        check("frame forwarded to viewer", kind == "frame" and body[:2] == b"\xff\xd8")

        # monitors + input
        host.send_json({"type": "monitors", "list": cap.monitors}, priority=1)
        check("monitor list forwarded", recv_json(viewer)["type"] == "monitors")
        viewer.send_json({"type": "mouse", "action": "move", "x": 0.0, "y": 0.0})
        ctrl = recv_json(host)
        agent.apply_control(ctrl, cap.monitor)  # harmless: moves own cursor to corner
        check("input forwarded and applied", ctrl["type"] == "mouse")
        viewer.send_json({"type": "select_monitor", "index": 0}, priority=1)
        check("monitor switch forwarded",
              recv_json(host)["type"] == "select_monitor")

        # clipboard host -> viewer
        host.send_json({"type": "clipboard", "text": "smoke-test text"}, priority=1)
        check("clipboard forwarded",
              recv_json(viewer).get("text") == "smoke-test text")

        # file transfer viewer -> host with hash verification
        payload = (b"PNS Connect smoke file " * 4000) + bytes(range(256))
        offer = filetx.make_offer("smoke.bin", payload)
        offer["transfer_id"] = "smoke1"
        viewer.send_json(offer, priority=1)
        got_offer = recv_json(host)
        receiver = filetx.Receiver(got_offer)
        host.send_json({"type": "file_accept", "accept": True,
                        "transfer_id": "smoke1"}, priority=1)
        check("file accept forwarded", recv_json(viewer)["type"] == "file_accept")
        for m in filetx.chunk_messages(payload, "smoke1"):
            viewer.send_json(m, priority=1)
        viewer.send_json({"type": "file_done", "transfer_id": "smoke1"}, priority=1)
        while not receiver.complete:
            m = recv_json(host)
            if m["type"] == "file_chunk":
                receiver.feed(m)
            elif m["type"] == "file_done":
                break
        data, verified = receiver.result()
        check("file reassembled + SHA-256 verified", verified and data == payload)
        saved = os.path.join(TMP, "smoke.bin")
        with open(saved, "wb") as f:
            f.write(data)
        check("file written to save path", open(saved, "rb").read() == payload)
        audit.log("file received (SHA-256 verified)", "smoke.bin")

        # disconnect + audit
        viewer.send_json({"type": "disconnect"})
        viewer.close()
        disc = recv_json(host)
        while disc["type"] not in ("disconnected", "disconnect"):
            disc = recv_json(host)
        if disc["type"] == "disconnect":  # forwarded verbatim first, then the notice
            disc = recv_json(host)
            while disc["type"] == "disconnect":
                disc = recv_json(host)
        check(f"disconnect tears down session (got {disc['type']})",
              disc["type"] == "disconnected")
        audit.log("session ended")
        with open(audit_path, encoding="utf-8") as f:
            log = f.read()
        check("audit log has auth + file + session events",
              "unattended auth accepted" in log
              and "SHA-256 verified" in log and "session ended" in log)
        print("\nSMOKE TEST PASSED", flush=True)
    finally:
        for c in (viewer, host):
            if c:
                c.close()
        relay.terminate()


if __name__ == "__main__":
    main()
