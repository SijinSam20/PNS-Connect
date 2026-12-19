"""PNS Connect agent (v1.0) — run on the PC you want others to control.

Shows your 9-digit ID, asks before attended connections, supports
optional unattended password access, streams the selected monitor with
change detection + adaptive quality, applies remote input with correct
per-monitor DPI coordinates, syncs clipboard, and can receive files.

Usage:  python agent.py [relay-host] [relay-port] [options]
        python agent.py --set-unattended-password   # store verifier in config.json
"""
import argparse
import ctypes
import hashlib
import hmac
import io
import json
import os
import queue
import secrets
import socket
import threading
import time
import tkinter as tk
from tkinter import filedialog

from PIL import Image, ImageGrab

from audio import AudioCall
import theme
from audit import AuditLog
from auth import make_password_record, new_nonce, verify_proof
from common import (PROTOCOL_VERSION, Connection, add_logo_label,
                    apply_window_icon, connect_tls, make_invite_message, parse)
from config import load_config
from e2e import EndToEnd
import transfer as filetx

user32 = ctypes.windll.user32


def set_dpi_awareness():
    """Per-Monitor DPI awareness so capture/input pixels match the real
    display on scaled systems (125%/150%...). Falls back gracefully."""
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(2)  # PER_MONITOR_AWARE
    except Exception:
        try:
            user32.SetProcessDPIAware()
        except Exception:
            pass


VK = {
    "Return": 0x0D, "BackSpace": 0x08, "Tab": 0x09, "Escape": 0x1B,
    "Delete": 0x2E, "Prior": 0x21, "Next": 0x22, "Home": 0x24, "End": 0x23,
    "Left": 0x25, "Up": 0x26, "Right": 0x27, "Down": 0x28, "space": 0x20,
    **{f"F{i}": 0x6F + i for i in range(1, 13)},
}
KEYEVENTF_KEYUP = 0x0002
MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP = 0x0002, 0x0004
MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP = 0x0008, 0x0010
MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_MIDDLEUP = 0x0020, 0x0040
MOUSEEVENTF_WHEEL = 0x0800


def press_vk(vk, down=True):
    user32.keybd_event(vk, 0, 0 if down else KEYEVENTF_KEYUP, 0)


def type_char(ch):
    vk = user32.VkKeyScanW(ord(ch)) & 0xFF
    if vk:
        press_vk(vk)
        press_vk(vk, False)


def list_monitors():
    """[(left, top, width, height, label)] — mss if available, else primary."""
    try:
        import mss
        with mss.mss() as sct:
            mons = []
            for i, m in enumerate(sct.monitors[1:], start=1):
                mons.append({"left": m["left"], "top": m["top"],
                             "width": m["width"], "height": m["height"],
                             "label": f"Monitor {i} ({m['width']}x{m['height']})"})
            if mons:
                return mons
    except Exception:
        pass
    w, h = user32.GetSystemMetrics(0), user32.GetSystemMetrics(1)
    return [{"left": 0, "top": 0, "width": w, "height": h,
             "label": f"Display ({w}x{h})"}]


def apply_control(msg, monitor):
    """Apply viewer input to the selected monitor's absolute pixels."""
    if isinstance(monitor, tuple):  # legacy: (w, h) primary display
        monitor = {"left": 0, "top": 0, "width": monitor[0], "height": monitor[1]}
    mtype = msg.get("type")
    if mtype == "mouse":
        x = monitor["left"] + min(max(float(msg.get("x", 0)), 0), 1) * (monitor["width"] - 1)
        y = monitor["top"] + min(max(float(msg.get("y", 0)), 0), 1) * (monitor["height"] - 1)
        user32.SetCursorPos(int(x), int(y))
        action = msg.get("action", "")
        down, up = {
            "left": (MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP),
            "right": (MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP),
            "middle": (MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_MIDDLEUP),
        }.get(msg.get("button", "left"), (MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP))
        if action == "down":
            user32.mouse_event(down, 0, 0, 0, 0)
        elif action == "up":
            user32.mouse_event(up, 0, 0, 0, 0)
        elif action == "click":
            user32.mouse_event(down, 0, 0, 0, 0)
            user32.mouse_event(up, 0, 0, 0, 0)
        elif action == "wheel":
            user32.mouse_event(MOUSEEVENTF_WHEEL, 0, 0, int(msg.get("delta", 0)) * 120, 0)
    elif mtype == "key":
        if msg.get("char"):
            type_char(msg["char"])
        elif msg.get("keysym") in VK:
            vk = VK[msg["keysym"]]
            press_vk(vk)
            press_vk(vk, False)


class ScreenCapture:
    """mss capture with Pillow fallback, thumbnail change detection."""

    def __init__(self):
        self.monitors = list_monitors()
        self.index = 0
        self._last_hash = None
        self._last_sent = 0.0
        self._sct = None
        try:
            import mss
            self._sct = mss.mss()
        except Exception:
            self._sct = None

    @property
    def monitor(self):
        return self.monitors[self.index]

    def select(self, index):
        if 0 <= index < len(self.monitors):
            self.index = index
            self._last_hash = None

    def grab_image(self):
        m = self.monitor
        if self._sct is not None:
            shot = self._sct.grab({"left": m["left"], "top": m["top"],
                                    "width": m["width"], "height": m["height"]})
            return Image.frombytes("RGBX", shot.size, shot.bgra).convert("RGB")
        return ImageGrab.grab(bbox=(m["left"], m["top"],
                                     m["left"] + m["width"], m["top"] + m["height"])).convert("RGB")

    def capture_jpeg(self, max_width=1280, quality=60, force=False):
        """Returns jpeg bytes or None if unchanged (but at least every 2s)."""
        img = self.grab_image()
        thumb = img.resize((32, 18)).convert("L").tobytes()
        digest = hashlib.md5(thumb).digest()
        now = time.monotonic()
        if not force and digest == self._last_hash and now - self._last_sent < 2.0:
            return None
        self._last_hash = digest
        if img.width > max_width:
            img = img.resize((max_width, int(img.height * max_width / img.width)))
        buf = io.BytesIO()
        img.save(buf, "JPEG", quality=quality)
        self._last_sent = now
        return buf.getvalue()


class AgentApp:
    def __init__(self, root, cfg, no_tls=False):
        self.root = root
        self.cfg = cfg
        self.no_tls = no_tls
        self.conn = None
        self.ui_queue = queue.Queue()
        self.streaming = threading.Event()
        self.capture = ScreenCapture()
        self.audit = AuditLog(cfg["log_file"])
        self.pending_viewer = None
        self.pending_ip = ""
        self.pending_mode = "attended"
        self.challenge = None
        self.clipboard_enabled = bool(cfg["clipboard_sync"])
        self._last_clip = None
        self._last_remote_clip = None
        self.recv_transfer = None
        self.recv_path = None
        self.send_accepted = threading.Event()
        self.send_transfer_id = None
        self._tick = 0
        self.call = AudioCall(lambda pcm: self.conn.send_audio(pcm)
                              if self.conn else False)
        self.invite_secret = None   # generated once per run on first invite copy
        self.pending_pub = ""
        self.pending_kh = ""
        self._e2e = None
        self._pw_key = ""
        self._auth_challenge = ""
        self.session_code = ""

        if isinstance(root, tk.Tk):  # standalone window; embedded panels skip
            root.title("PNS Connect — This PC (Agent)")
            apply_window_icon(root)
            root.geometry("400x440")
            root.configure(bg=theme.BG)
        else:
            root.configure(bg=theme.BG)

        logo = add_logo_label(root, height=54, mode="mark", with_wordmark=True,
                              wordmark_fg=theme.TEXT, bd=0, highlightthickness=0)
        if logo is not None:
            logo.pack(pady=(14, 6))
        id_head = tk.Label(root, text="YOUR ID", bg=theme.BG, fg=theme.MUTED)
        theme.style_label(id_head, fg=theme.MUTED, size=10, bold=True)
        id_head.pack(pady=(6, 4))
        id_card = tk.Frame(root, bg=theme.CARD, highlightbackground=theme.BORDER,
                           highlightthickness=1, bd=0)
        id_card.pack(fill="x", padx=28, pady=(0, 2))
        self.id_label = tk.Label(id_card, text="—", bg=theme.CARD, fg=theme.PRIMARY)
        theme.style_label(self.id_label, fg=theme.PRIMARY_LIGHT, size=30, bold=True, bg=theme.CARD)
        self.id_label.pack(pady=(10, 2))
        invite_btn = tk.Button(id_card, text="Copy invite message", command=self.copy_invite)
        theme.style_button(invite_btn, "neutral")
        invite_btn.pack(pady=(0, 10))
        self.status = tk.Label(root, text="Connecting to relay…", bg=theme.BG,
                               fg=theme.MUTED, wraplength=360)
        theme.style_label(self.status, fg=theme.MUTED, size=10, bg=theme.BG)
        self.status.pack(pady=(6, 0))
        self.connect_btn = tk.Button(root, text="Connect to relay", command=self.start, width=24)
        theme.style_button(self.connect_btn, "primary")
        self.connect_btn.pack(pady=(16, 6), fill="x", padx=28)
        stop_btn = tk.Button(root, text="Stop sharing / Disconnect", command=self.stop, width=24)
        theme.style_button(stop_btn, "danger")
        stop_btn.pack(fill="x", padx=28)
        file_btn = tk.Button(root, text="Send file to viewer…", command=self.pick_send_file, width=24)
        theme.style_button(file_btn, "neutral")
        file_btn.pack(pady=(8, 0), fill="x", padx=28)
        self.call_btn = tk.Button(root, text="Call viewer", command=self.toggle_call, width=24)
        theme.style_button(self.call_btn, "call")
        self.call_btn.pack(pady=(6, 0), fill="x", padx=28)
        mode = "Unattended password ON" if self.cfg.get("unattended_enabled") else "Attended (ask me) mode"
        mode_lbl = tk.Label(root, text=mode, bg=theme.BG)
        theme.style_label(mode_lbl, fg=theme.MUTED, size=9, bg=theme.BG)
        mode_lbl.pack(pady=8)
        foot_lbl = tk.Label(root, text="Keep this window open. A banner stays visible\nwhile anyone is connected.",
                            bg=theme.BG)
        theme.style_label(foot_lbl, fg=theme.MUTED, size=9, bg=theme.BG)
        foot_lbl.pack(side="bottom", pady=10)

        self.banner = None
        self.banner_text = None
        root.after(100, self.drain_ui)
        self.start()

    # ---------- invite link ----------
    def copy_invite(self):
        cid = self.id_label.cget("text").strip()
        if not (len(cid) == 9 and cid.isdigit()):
            self.status.config(text="Your ID isn't ready yet — invite link unavailable")
            return
        if self.invite_secret is None:
            self.invite_secret = secrets.token_urlsafe(16)
        text = make_invite_message(self.cfg["relay_host"], self.cfg["relay_port"], cid,
                                   download_url=self.cfg.get("download_url") or "",
                                   secret=self.invite_secret)
        try:
            self.root.clipboard_clear()
            self.root.clipboard_append(text)
            self._last_clip = text  # don't echo our own invite through clipboard sync
            self.status.config(text="Invite message copied — paste it into an e-mail")
        except tk.TclError:
            self.status.config(text=text.replace("\n", " "))
        self.audit.log("invite message copied", f"id={cid}")

    # ---------- connection ----------
    def open_connection(self):
        if self.no_tls:
            raw = socket.create_connection((self.cfg["relay_host"], int(self.cfg["relay_port"])), timeout=10)
            raw.settimeout(None)
            return Connection(raw)
        return Connection(connect_tls(self.cfg["relay_host"], int(self.cfg["relay_port"]),
                                      ca_cert=self.cfg.get("tls_ca_cert") or None,
                                      insecure=bool(self.cfg.get("tls_insecure"))))

    def start(self):
        if self.conn:
            return
        threading.Thread(target=self.connect_loop, daemon=True).start()
        self.connect_btn.config(state="disabled")

    def stop(self):
        self.call.stop()
        self.streaming.clear()
        self.hide_banner()
        if self.conn:
            self.conn.send_json({"type": "disconnect"})
            self.conn.close()
            self.conn = None
        self.id_label.config(text="—")
        self.status.config(text="Stopped. Press Connect to relay to restart.")
        self.connect_btn.config(state="normal")
        self.audit.log("agent stopped")

    def heartbeat_thread(self, conn):
        while conn is self.conn and not conn.closed.is_set():
            time.sleep(10)
            conn.send_json({"type": "ping", "ts": time.time()})

    def connect_loop(self):
        try:
            self.conn = self.open_connection()
            threading.Thread(target=self.heartbeat_thread, args=(self.conn,), daemon=True).start()
            self.conn.send_json({"type": "register", "role": "host",
                                 "protocol": PROTOCOL_VERSION,
                                 "unattended": bool(self.cfg.get("unattended_enabled"))})
            while not self.conn.closed.is_set():
                kind, msg = self.conn.recv_parsed()
                if kind == "audio":
                    self.call.handle_audio(msg)
                    continue
                if kind != "json":
                    continue
                self.handle_msg(msg)
        except (OSError, ConnectionError, ValueError) as e:
            self.call.stop()
            self.ui_queue.put(("call_state", False))
            self.streaming.clear()
            self.conn = None
            self.ui_queue.put(("status", f"Relay connection lost ({e}). Press Connect to retry."))
            self.ui_queue.put(("enable_connect", None))
            self.audit.log("connection lost", str(e))

    def handle_msg(self, msg):
        mtype = msg.get("type")
        if mtype == "ping":
            self.conn.send_json({"type": "pong", "ts": msg.get("ts")})
        elif mtype == "your_id":
            self.ui_queue.put(("id", msg["id"]))
            self.audit.log("registered", f"id={msg['id']}")
        elif mtype == "incoming":
            self.on_incoming(msg)
        elif mtype == "auth_response":
            self.on_auth_response(msg)
        elif mtype == "paired":
            psk = self.invite_secret if self.pending_kh else ""
            unattended = self.pending_mode == "unattended"
            self.session_code = self._e2e.derive(
                self.pending_pub, session_nonce_hex=msg.get("nonce", ""),
                psk=psk,
                password_key_hex=self._pw_key if unattended else "",
                challenge_hex=self._auth_challenge if unattended else "")
            self.conn.cipher = self._e2e  # everything from now on is sealed
            self.streaming.set()
            self.ui_queue.put(("paired", msg))
            self.conn.send_json({"type": "monitors",
                                 "list": self.capture.monitors}, priority=1)
            threading.Thread(target=self.stream_loop, daemon=True).start()
            self.audit.log("session started",
                           f"viewer={self.pending_viewer} ip={self.pending_ip} "
                           f"session={msg.get('session_id','')}")
        elif mtype == "disconnected":
            if self.streaming.is_set():
                self.audit.log("session ended", f"viewer={self.pending_viewer}")
            self.streaming.clear()
            self.call.stop()
            self.ui_queue.put(("call_state", False))
            if self.conn:
                self.conn.cipher = None  # never reuse a session key
            self._e2e = None
            self.pending_viewer = None
            self.ui_queue.put(("disconnected", None))
        elif mtype == "call_start":
            self.start_call(from_peer=True)
        elif mtype == "call_end":
            self.end_call(notify=False)
        elif not self.streaming.is_set():
            return
        elif mtype in ("mouse", "key"):
            try:
                apply_control(msg, self.capture.monitor)
            except Exception:
                pass
        elif mtype == "select_monitor":
            self.capture.select(int(msg.get("index", 0)))
            self.ui_queue.put(("status", f"Viewer switched to {self.capture.monitor['label']}"))
        elif mtype == "clipboard":
            text = msg.get("text", "")
            if self.clipboard_enabled and len(text.encode()) <= int(self.cfg["clipboard_max_bytes"]):
                self._last_remote_clip = text
                self._last_clip = text
                self.ui_queue.put(("set_clipboard", text))
        elif mtype == "file_offer":
            self.ui_queue.put(("file_offer", msg))
        elif mtype == "file_accept":
            if msg.get("accept") and msg.get("transfer_id") == self.send_transfer_id:
                self.send_accepted.set()
        elif mtype == "file_chunk":
            if self.recv_transfer:
                self.recv_transfer.feed(msg)
        elif mtype == "file_done":
            self.finish_receive()

    def on_incoming(self, msg):
        self.pending_viewer = msg.get("from")
        self.pending_ip = msg.get("ip", "")
        self.pending_mode = msg.get("mode", "attended")
        self.pending_pub = msg.get("pub", "")
        self.pending_kh = msg.get("kh", "")
        self._e2e = EndToEnd()
        self._pw_key = ""
        self._auth_challenge = ""
        if not self.pending_pub:
            self.conn.send_json({"type": "incoming_response", "accept": False,
                                 "error": "Peer does not support encryption"})
            return
        if self.pending_kh:
            expected = hmac.new(self.invite_secret.encode(), b"pns-invite-v1",
                                hashlib.sha256).hexdigest() if self.invite_secret else ""
            if not expected or not hmac.compare_digest(self.pending_kh, expected):
                self.conn.send_json({"type": "incoming_response", "accept": False,
                                     "error": "Invite link expired or invalid — ask for a new link"})
                self.audit.log("invite rejected (secret mismatch)",
                               f"from={self.pending_viewer}")
                return
        if self.pending_mode == "unattended":
            record = self.cfg.get("unattended_password")
            if not self.cfg.get("unattended_enabled") or not record:
                self.conn.send_json({"type": "incoming_response", "accept": False})
                self.audit.log("unattended rejected (not enabled)", f"from={self.pending_viewer}")
                return
            self.challenge = new_nonce()
            self._auth_challenge = self.challenge
            self.conn.send_json({"type": "auth_challenge",
                                 "salt": record["salt"], "challenge": self.challenge})
            self.audit.log("unattended challenge sent", f"from={self.pending_viewer}")
        else:
            self.ui_queue.put(("incoming", msg))

    def on_auth_response(self, msg):
        record = self.cfg.get("unattended_password")
        ok = bool(self.challenge) and verify_proof(record, self.challenge,
                                                   msg.get("proof", ""))
        self.challenge = None
        if ok:
            self._pw_key = record["verifier"]  # viewer derived the same key
        self.conn.send_json({"type": "incoming_response", "accept": ok,
                             "pub": self._e2e.public if ok else ""})
        self.audit.log("unattended auth " + ("accepted" if ok else "FAILED"),
                       f"from={self.pending_viewer} ip={self.pending_ip}")

    # ---------- streaming ----------
    def stream_loop(self):
        quality = int(self.cfg["jpeg_quality"])
        interval = 1.0 / max(1, int(self.cfg["max_fps"]))
        while self.streaming.is_set() and self.conn and not self.conn.closed.is_set():
            t0 = time.monotonic()
            try:
                jpeg = self.capture.capture_jpeg(quality=quality)
                if jpeg:
                    self.conn.send_frame(jpeg)
            except (OSError, ConnectionError):
                break
            elapsed = time.monotonic() - t0
            if elapsed > interval * 1.5 and quality > 35:
                quality -= 5
            elif elapsed < interval * 0.7 and quality < int(self.cfg["jpeg_quality"]):
                quality += 2
            self.streaming.wait(max(0.005, interval - elapsed))

    # ---------- voice call ----------
    def toggle_call(self):
        if self.call.active:
            self.end_call()
        elif not self.streaming.is_set():
            self.status.config(text="Connect to a viewer first, then start a call")
        else:
            self.start_call()

    def start_call(self, from_peer=False):
        if self.call.active:
            return
        try:
            self.call.start()
        except RuntimeError as e:
            self.ui_queue.put(("status", f"Call unavailable: {e}"))
            self.audit.log("call failed", str(e))
            return
        if not from_peer and self.conn:
            self.conn.send_json({"type": "call_start"})
        self.ui_queue.put(("status", "Call in progress…"))
        self.ui_queue.put(("call_state", True))
        self.audit.log("call started", f"with viewer={self.pending_viewer}")

    def end_call(self, notify=True):
        was_active = self.call.active
        self.call.stop()
        if notify and self.conn:
            self.conn.send_json({"type": "call_end"})
        self.ui_queue.put(("call_state", False))
        if was_active:
            self.ui_queue.put(("status", "Connected — session in progress"))
            self.audit.log("call ended")

    # ---------- banner / audit UI ----------
    def show_banner(self, text):
        if self.banner is None:
            b = tk.Toplevel(self.root)
            b.title("PNS Connect — session active")
            apply_window_icon(b)
            b.overrideredirect(True)
            b.attributes("-topmost", True)
            logo = add_logo_label(b, height=34, mode="mark", bg="#b71c1c",
                                  bd=0, highlightthickness=0)
            if logo is not None:
                logo.pack(side="left", padx=(6, 2))
            b.configure(bg="#b71c1c")
            self.banner_text = tk.Label(b, text=text, bg="#b71c1c", fg="white",
                                        font=theme.font(10, True), padx=10, pady=6)
            self.banner_text.pack(side="left")
            disc_btn = tk.Button(b, text="Disconnect", command=self.banner_disconnect)
            theme.style_button(disc_btn, "neutral")
            disc_btn.configure(bg="#b71c1c", fg="white", activebackground="#8f1414",
                               activeforeground="white")
            disc_btn.pack(side="left", padx=4, pady=3)
            b.geometry("+40+40")
            self.banner = b
        else:
            self.banner_text.config(text=text)

    def hide_banner(self):
        if self.banner:
            self.banner.destroy()
            self.banner = None

    def banner_disconnect(self):
        self.hide_banner()
        self.audit.log("session ended by local user (banner)")
        self.streaming.clear()
        if self.conn:
            self.conn.send_json({"type": "disconnect"})
        self.ui_queue.put(("status", "Disconnected by banner — waiting for connection"))

    # ---------- file transfer UI ----------
    def pick_send_file(self):
        if not self.streaming.is_set():
            self.status.config(text="Connect to a viewer first, then send a file")
            return
        path = filedialog.askopenfilename(title="Send file to viewer")
        if path:
            threading.Thread(target=self.send_file, args=(path,), daemon=True).start()

    def send_file(self, path):
        try:
            data = open(path, "rb").read()
        except OSError as e:
            self.ui_queue.put(("status", f"Could not read file: {e}"))
            return
        if len(data) > filetx.MAX_FILE_BYTES:
            self.ui_queue.put(("status", "File too large for prototype transfer (100 MB cap)"))
            return
        self.send_transfer_id = secrets.token_hex(4)
        self.send_accepted.clear()
        offer = filetx.make_offer(os.path.basename(path), data)
        offer["transfer_id"] = self.send_transfer_id
        self.conn.send_json(offer, priority=1)
        if not self.send_accepted.wait(120):
            self.ui_queue.put(("status", "Viewer did not accept the file transfer"))
            return
        for m in filetx.chunk_messages(data, self.send_transfer_id):
            self.conn.send_json(m, priority=1)
        self.conn.send_json({"type": "file_done", "transfer_id": self.send_transfer_id}, priority=1)
        self.audit.log("file sent", f"{os.path.basename(path)} {len(data)} bytes")
        self.ui_queue.put(("status", f"Sent {os.path.basename(path)}"))

    def finish_receive(self):
        if not self.recv_transfer or not self.recv_path:
            return
        data, ok = self.recv_transfer.result()
        name = self.recv_transfer.name
        if ok:
            with open(self.recv_path, "wb") as f:
                f.write(data)
            self.audit.log("file received (SHA-256 verified)", f"{name} -> {self.recv_path}")
            self.ui_queue.put(("status", f"Received {name} (verified)"))
        else:
            self.audit.log("file FAILED verification", name)
            self.ui_queue.put(("status", f"File {name} failed SHA-256 check — not saved"))
        self.recv_transfer = None
        self.recv_path = None

    # ---------- UI ----------
    def drain_ui(self):
        try:
            while True:
                kind, value = self.ui_queue.get_nowait()
                if kind == "id":
                    self.id_label.config(text=value)
                    self.status.config(text="Waiting for connection — share this ID")
                elif kind == "status":
                    self.status.config(text=value)
                elif kind == "enable_connect":
                    self.connect_btn.config(state="normal")
                elif kind == "call_state":
                    self.call_btn.config(text="End call" if value else "Call viewer")
                elif kind == "paired":
                    self.status.config(text="Connected — session in progress (encrypted)")
                    self.show_banner(f"Connected to viewer {self.pending_viewer} "
                                     f"({self.pending_ip}) · E2E code {self.session_code}")
                elif kind == "disconnected":
                    self.hide_banner()
                    self.status.config(text="Viewer disconnected — waiting for connection")
                elif kind == "incoming":
                    self.ask(value)
                elif kind == "set_clipboard":
                    try:
                        self.root.clipboard_clear()
                        self.root.clipboard_append(value)
                    except tk.TclError:
                        pass
                elif kind == "file_offer":
                    self.ask_save_file(value)
        except queue.Empty:
            pass
        self._tick += 1
        if self._tick % 10 == 0:  # ~1s clipboard poll
            self.poll_clipboard()
        self.root.after(100, self.drain_ui)

    def poll_clipboard(self):
        if not self.streaming.is_set() or not self.clipboard_enabled or not self.conn:
            return
        try:
            text = self.root.clipboard_get()
        except tk.TclError:
            return
        if text and text != self._last_clip and len(text.encode()) <= int(self.cfg["clipboard_max_bytes"]):
            self._last_clip = text
            self.conn.send_json({"type": "clipboard", "text": text}, priority=1)

    def ask_save_file(self, offer):
        path = filedialog.asksaveasfilename(
            title=f"Save incoming file '{offer.get('name')}' ({offer.get('size')} bytes)",
            initialfile=offer.get("name", "file"))
        accept = bool(path)
        if accept:
            self.recv_transfer = filetx.Receiver(offer)
            self.recv_path = path
        self.conn.send_json({"type": "file_accept", "accept": accept,
                             "transfer_id": offer.get("transfer_id", "t1")}, priority=1)
        if not accept:
            self.audit.log("file transfer rejected by user", offer.get("name", ""))

    def ask(self, msg):
        from_id, ip = msg.get("from", "?"), msg.get("ip", "")

        def answer(accept):
            if self.conn:
                try:
                    self.conn.send_json({"type": "incoming_response",
                                         "accept": bool(accept),
                                         "pub": self._e2e.public if accept else ""})
                except Exception:
                    pass
            self.audit.log("connection " + ("accepted" if accept else "rejected"),
                           f"from={from_id} ip={ip}")
            dlg.destroy()

        dlg = tk.Toplevel(self.root)
        dlg.title("Connection request")
        apply_window_icon(dlg)
        dlg.geometry("350x230")
        dlg.configure(bg=theme.BG)
        logo = add_logo_label(dlg, height=52, mode="mark", with_wordmark=True,
                              wordmark_fg=theme.TEXT, bd=0, highlightthickness=0)
        if logo is not None:
            logo.pack(pady=(12, 4))
        ask_lbl = tk.Label(dlg, text=f"PC {from_id} ({ip}) wants to connect\nand control this screen.",
                           bg=theme.BG)
        theme.style_label(ask_lbl, fg=theme.TEXT, size=11, bg=theme.BG)
        ask_lbl.pack(pady=10)
        row = tk.Frame(dlg, bg=theme.BG)
        row.pack()
        acc_btn = tk.Button(row, text="Accept", width=12, command=lambda: answer(True))
        theme.style_button(acc_btn, "call")
        acc_btn.pack(side="left", padx=6)
        rej_btn = tk.Button(row, text="Reject", width=12, command=lambda: answer(False))
        theme.style_button(rej_btn, "neutral")
        rej_btn.pack(side="left", padx=6)
        dlg.protocol("WM_DELETE_WINDOW", lambda: answer(False))
        dlg.lift()
        dlg.focus_force()


def main():
    ap = argparse.ArgumentParser(description="PNS Connect agent")
    ap.add_argument("relay_host_pos", nargs="?")
    ap.add_argument("relay_port_pos", nargs="?", type=int)
    ap.add_argument("--relay-host")
    ap.add_argument("--relay-port", type=int)
    ap.add_argument("--ca-cert")
    ap.add_argument("--insecure", action="store_true")
    ap.add_argument("--no-tls", action="store_true", help="dev only")
    ap.add_argument("--config", default="config.json")
    ap.add_argument("--set-unattended-password", action="store_true",
                    help="prompt, store scrypt verifier in config.json, exit")
    ap.add_argument("--unattended-password", help="set verifier non-interactively")
    args = ap.parse_args()
    cfg = load_config(args.config)
    pw = args.unattended_password
    if args.set_unattended_password and not pw:
        import getpass
        pw = getpass.getpass("Unattended access password: ")
    if pw:
        rec = make_password_record(pw)
        cfg["unattended_password"] = rec
        cfg["unattended_enabled"] = True
        with open(args.config, "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2)
        print("Unattended password verifier saved to config.json (password itself not stored)")
        if not args.set_unattended_password and not args.relay_host_pos and not args.relay_host:
            return
    overrides = {"relay_host": args.relay_host or args.relay_host_pos,
                 "relay_port": args.relay_port or args.relay_port_pos,
                 "tls_ca_cert": args.ca_cert,
                 "tls_insecure": True if args.insecure else None}
    cfg = load_config(args.config, overrides)
    set_dpi_awareness()
    root = tk.Tk()
    AgentApp(root, cfg, no_tls=args.no_tls)
    root.mainloop()


if __name__ == "__main__":
    main()
