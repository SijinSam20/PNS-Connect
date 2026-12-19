"""PNS Connect viewer (v1.0) — connect to another PC by its 9-digit ID.

Attended: the other PC must Accept. Unattended: tick the box and enter
its password — your answer is a nonce proof, the password never crosses
the wire. Includes monitor switching, clipboard sync and file sending.

Usage:  python viewer.py [relay-host] [relay-port] [options]
"""
import argparse
import hashlib
import hmac
import io
import os
import queue
import secrets
import socket
import threading
import time
import tkinter as tk
from tkinter import filedialog, ttk

from PIL import Image, ImageTk

from audio import AudioCall
import theme
from audit import AuditLog
from auth import derive_key, proof_for
from common import (PROTOCOL_VERSION, Connection, add_logo_label,
                    apply_window_icon, connect_tls, parse_invite)
from config import load_config
from e2e import EndToEnd
import transfer as filetx

LAST_MOVE = [None]


class ViewerApp:
    def __init__(self, root, cfg, no_tls=False):
        self.root = root
        self.cfg = cfg
        self.no_tls = no_tls
        self.conn = None
        self.ui_queue = queue.Queue()
        self.connected = False
        self.display_rect = (0, 0, 1, 1)
        self.audit = AuditLog(cfg["log_file"])
        self.clipboard_enabled = bool(cfg["clipboard_sync"])
        self._last_clip = None
        self._last_remote_clip = None
        self.recv_transfer = None
        self.recv_path = None
        self.send_accepted = threading.Event()
        self.send_transfer_id = None
        self.monitors = []
        self._tick = 0
        self._invite_relay = None  # (host, port) from a pasted invite link
        self._invite_secret = ""   # '#k' fragment: keys the e2e session
        self._e2e = None
        self._pw_key = ""
        self._challenge = ""
        self.call = AudioCall(lambda pcm: self.conn.send_audio(pcm)
                              if self.conn else False)

        if isinstance(root, tk.Tk):  # standalone window; embedded panels skip
            root.title("PNS Connect")
            apply_window_icon(root)
            root.geometry("1100x750")
            root.configure(bg=theme.BG)
        else:
            root.configure(bg=theme.BG)

        bar = tk.Frame(root, bg=theme.CARD, highlightbackground=theme.BORDER,
                       highlightthickness=1, bd=0)
        bar.pack(fill="x", padx=8, pady=(8, 6))
        row1 = tk.Frame(bar, bg=theme.CARD)
        row1.pack(fill="x")
        row2 = tk.Frame(bar, bg=theme.CARD)
        row2.pack(fill="x")
        logo = add_logo_label(row1, height=38, mode="mark", with_wordmark=True,
                              wordmark_fg=theme.TEXT, bd=0, highlightthickness=0)
        if logo is not None:
            logo.pack(side="left", padx=(10, 12), pady=6)
        pid_lbl = tk.Label(row1, text="Partner ID:", bg=theme.CARD)
        theme.style_label(pid_lbl, fg=theme.TEXT, size=10, bg=theme.CARD)
        pid_lbl.pack(side="left")
        self.id_entry = tk.Entry(row1, width=13)
        theme.style_entry(self.id_entry, size=12)
        self.id_entry.configure(font=theme.font(12, True))
        self.id_entry.pack(side="left", padx=6, pady=6)
        self.id_entry.bind("<KeyRelease>", self.on_id_entry_changed)
        self.id_entry.bind("<<Paste>>", lambda e: self.root.after(20, self.on_id_entry_changed))
        self.unattended_var = tk.BooleanVar(value=False)
        chk = tk.Checkbutton(row1, text="Unattended", variable=self.unattended_var,
                             bg=theme.CARD, fg=theme.TEXT, activebackground=theme.CARD,
                             selectcolor=theme.CARD)
        theme.style_label(chk, fg=theme.TEXT, size=10, bg=theme.CARD)
        chk.pack(side="left")
        pw_lbl = tk.Label(row1, text="Password:", bg=theme.CARD)
        theme.style_label(pw_lbl, fg=theme.TEXT, size=10, bg=theme.CARD)
        pw_lbl.pack(side="left", padx=(4, 0))
        self.pw_entry = tk.Entry(row1, width=13, show="*")
        theme.style_entry(self.pw_entry, size=11)
        self.pw_entry.pack(side="left", padx=4, pady=6)
        self.connect_btn = tk.Button(row1, text="Connect", command=self.connect)
        theme.style_button(self.connect_btn, "primary")
        self.connect_btn.pack(side="left", padx=4)
        self.disconnect_btn = tk.Button(row1, text="Disconnect",
                                        command=self.disconnect, state="disabled")
        theme.style_button(self.disconnect_btn, "danger")
        self.disconnect_btn.pack(side="left", padx=4)
        file_btn = tk.Button(row1, text="Send file…", command=self.pick_file)
        theme.style_button(file_btn, "neutral")
        file_btn.pack(side="left", padx=4)
        self.call_btn = tk.Button(row1, text="Call", command=self.toggle_call)
        theme.style_button(self.call_btn, "call")
        self.call_btn.pack(side="left", padx=4)
        self.fs_btn = tk.Button(row1, text="Fullscreen", command=self.toggle_fullscreen)
        theme.style_button(self.fs_btn, "neutral")
        self.fs_btn.pack(side="left", padx=4)
        self.monitor_var = tk.StringVar(value="(all-in-one)")
        self.monitor_combo = ttk.Combobox(row1, textvariable=self.monitor_var,
                                          values=[], state="readonly", width=17)
        theme.style_combobox(self.monitor_combo)
        self.monitor_combo.pack(side="left", padx=4)
        self.monitor_combo.bind("<<ComboboxSelected>>", self.on_monitor_selected)
        self.status = tk.Label(row2, text="Not connected", bg=theme.CARD)
        theme.style_label(self.status, fg=theme.MUTED, size=10, bg=theme.CARD)
        self.status.pack(side="left", padx=10, pady=(0, 6))

        self.canvas = tk.Canvas(root, bg="black", cursor="crosshair",
                                highlightbackground=theme.BORDER, highlightthickness=1)
        self.canvas.pack(fill="both", expand=True, padx=8, pady=(0, 8))
        self.canvas.bind("<Motion>", self.on_move)
        self.canvas.bind("<ButtonPress-1>", lambda e: self.on_click(e, "left"))
        self.canvas.bind("<ButtonPress-3>", lambda e: self.on_click(e, "right"))
        self.canvas.bind("<ButtonPress-2>", lambda e: self.on_click(e, "middle"))
        self.canvas.bind("<Double-Button-1>", lambda e: self.on_click(e, "left", double=True))
        self.canvas.bind("<MouseWheel>", self.on_wheel)
        self.canvas.bind("<KeyPress>", self.on_key)
        self.canvas.bind("<F11>", lambda e: self.toggle_fullscreen())
        self.canvas.focus_set()
        self.canvas.bind("<Configure>", lambda e: self.redraw())

        self.photo = None
        self.canvas_image = None
        self._fs_win = None
        self.fs_canvas = None
        self._rects = {}           # canvas -> (x, y, w, h) letterbox rect
        self._canvas_images = {}   # canvas -> canvas image item id
        root.after(80, self.drain_ui)

    # ---------- connection ----------
    def relay_address(self):
        if self._invite_relay:
            return self._invite_relay[0], int(self._invite_relay[1])
        return self.cfg["relay_host"], int(self.cfg["relay_port"])

    def open_connection(self):
        host, port = self.relay_address()
        if self.no_tls:
            raw = socket.create_connection((host, port), timeout=10)
            raw.settimeout(None)
            return Connection(raw)
        return Connection(connect_tls(host, port,
                                      ca_cert=self.cfg.get("tls_ca_cert") or None,
                                      insecure=bool(self.cfg.get("tls_insecure"))))

    def on_id_entry_changed(self, _event=None):
        """A pasted invite link fills the ID and points at its relay."""
        parsed = parse_invite(self.id_entry.get())
        if not parsed:
            return
        connect_id, host, port, secret = parsed
        self._invite_secret = secret
        self.id_entry.delete(0, "end")
        self.id_entry.insert(0, connect_id)
        if self.conn is None:
            self._invite_relay = (host, port)
            self.status.config(text=f"Invite link: will use relay {host}:{port}")
        else:
            self.status.config(text="Invite link parsed (relay unchanged while connected)")

    def connect(self):
        target = self.id_entry.get().strip()
        if len(target) != 9 or not target.isdigit():
            self.status.config(text="Enter the 9-digit ID shown on the other PC")
            return
        # Capture Tk widget values HERE (UI thread): worker threads must
        # never touch widgets (Tkinter is not thread-safe).
        self._connect_password = self.pw_entry.get()
        self._connect_mode = "unattended" if self.unattended_var.get() else "attended"
        if not self.conn:
            threading.Thread(target=self.session, args=(target,), daemon=True).start()
            self.status.config(text="Contacting relay…")
        else:
            self.request_connect(target)

    def request_connect(self, target):
        self._e2e = EndToEnd()
        self._pw_key = ""
        self._challenge = ""
        # prove we hold the invite secret without sending it (the relay
        # must never learn it, or it could derive the e2e key)
        kh = ""
        if self._invite_secret:
            kh = hmac.new(self._invite_secret.encode(), b"pns-invite-v1",
                          hashlib.sha256).hexdigest()
        self.conn.send_json({"type": "connect", "target": target,
                             "mode": getattr(self, "_connect_mode", "attended"),
                             "pub": self._e2e.public, "kh": kh})
        self.ui_queue.put(("status", f"Request sent to {target} — waiting for them to accept…"))

    def heartbeat_thread(self, conn):
        while conn is self.conn and not conn.closed.is_set():
            time.sleep(10)
            conn.send_json({"type": "ping", "ts": time.time()})

    def session(self, target):
        try:
            self.conn = self.open_connection()
            threading.Thread(target=self.heartbeat_thread, args=(self.conn,), daemon=True).start()
            self.conn.send_json({"type": "register", "role": "viewer",
                                 "protocol": PROTOCOL_VERSION})
            while True:  # skip relay heartbeats that may arrive first
                kind, msg = self.conn.recv_parsed()
                if msg.get("type") == "ping":
                    self.conn.send_json({"type": "pong", "ts": msg.get("ts")})
                    continue
                break
            if msg.get("type") != "your_id":
                raise ConnectionError(msg.get("message", "relay refused registration"))
            self.request_connect(target)
            while not self.conn.closed.is_set():
                kind, msg = self.conn.recv_parsed()
                if kind == "audio":
                    self.call.handle_audio(msg)
                    continue
                if kind == "frame":
                    self.ui_queue.put(("frame", msg))
                    continue
                mtype = msg.get("type")
                if mtype == "ping":
                    self.conn.send_json({"type": "pong", "ts": msg.get("ts")})
                elif mtype == "paired":
                    host_pub = msg.get("host_pub", "")
                    if self._e2e is None or not host_pub:
                        raise ConnectionError("Peer did not complete the encryption handshake")
                    unattended = getattr(self, "_connect_mode", "attended") == "unattended"
                    sas = self._e2e.derive(
                        host_pub, session_nonce_hex=msg.get("nonce", ""),
                        psk=self._invite_secret,
                        password_key_hex=self._pw_key if unattended else "",
                        challenge_hex=self._challenge if unattended else "")
                    self.conn.cipher = self._e2e  # sealed from here on
                    self.connected = True
                    self.ui_queue.put(("status", f"Connected (encrypted) — E2E code {sas}"))
                    self.ui_queue.put(("buttons", None))
                    self.audit.log("session started (e2e)",
                                   f"host={target} session={msg.get('session_id','')} code={sas}")
                elif mtype == "auth_challenge":
                    pw = getattr(self, "_connect_password", "")
                    self._challenge = msg.get("challenge", "")
                    if pw:
                        self._pw_key = derive_key(pw, msg["salt"])
                    proof = proof_for(pw, msg["salt"], msg["challenge"]) if pw else ""
                    self.conn.send_json({"type": "auth_response", "proof": proof})
                elif mtype == "auth_failed":
                    self.ui_queue.put(("status", msg.get("message", "Authentication failed")))
                elif mtype == "rejected":
                    self.ui_queue.put(("status", msg.get("message")
                                       or "They rejected the connection"))
                elif mtype == "error":
                    self.ui_queue.put(("status", msg.get("message", "Error")))
                elif mtype == "call_start":
                    self.start_call(from_peer=True)
                elif mtype == "call_end":
                    self.end_call(notify=False)
                elif mtype == "disconnected":
                    self.connected = False
                    if self.conn:
                        self.conn.cipher = None  # never reuse a session key
                    self._e2e = None
                    self.call.stop()
                    self.ui_queue.put(("call_state", False))
                    self.ui_queue.put(("exit_fullscreen", None))
                    self.ui_queue.put(("status", "Other PC disconnected"))
                    self.ui_queue.put(("buttons", None))
                    self.audit.log("session ended (remote)")
                elif mtype == "monitors":
                    self.monitors = msg.get("list", [])
                    self.ui_queue.put(("monitors", self.monitors))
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
        except (OSError, ConnectionError, ValueError, Exception) as e:
            self.call.stop()
            self.ui_queue.put(("call_state", False))
            self.ui_queue.put(("status", f"Connection lost ({e})"))
            self.connected = False
            self.conn = None
            self.ui_queue.put(("buttons", None))

    # ---------- voice call ----------
    def toggle_call(self):
        if self.call.active:
            self.end_call()
        elif not self.connected:
            self.status.config(text="Connect first, then start a call")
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
        self.audit.log("call started")

    def end_call(self, notify=True):
        was_active = self.call.active
        self.call.stop()
        if notify and self.conn:
            self.conn.send_json({"type": "call_end"})
        self.ui_queue.put(("call_state", False))
        if was_active:
            self.ui_queue.put(("status", "Connected — you are controlling the other PC"))
            self.audit.log("call ended")

    # ---------- fullscreen ----------
    def toggle_fullscreen(self):
        if self._fs_win:
            self.exit_fullscreen()
        elif not self.connected:
            self.status.config(text="Connect first, then go fullscreen")
        else:
            self.enter_fullscreen()

    def enter_fullscreen(self):
        win = tk.Toplevel(self.root)
        win.attributes("-fullscreen", True)
        win.attributes("-topmost", True)
        win.configure(bg="black")
        win.lift()
        hint = tk.Label(win, text="Fullscreen — press Esc or F11 to exit",
                        bg="black")
        theme.style_label(hint, fg=theme.MUTED, size=9, bg="black")
        hint.pack(side="bottom", fill="x", pady=2)
        c = tk.Canvas(win, bg="black", cursor="crosshair", highlightthickness=0)
        c.pack(fill="both", expand=True)
        c.bind("<Motion>", self.on_move)
        c.bind("<ButtonPress-1>", lambda e: self.on_click(e, "left"))
        c.bind("<ButtonPress-3>", lambda e: self.on_click(e, "right"))
        c.bind("<ButtonPress-2>", lambda e: self.on_click(e, "middle"))
        c.bind("<Double-Button-1>", lambda e: self.on_click(e, "left", double=True))
        c.bind("<MouseWheel>", self.on_wheel)
        c.bind("<KeyPress>", self.on_key)
        c.bind("<Escape>", lambda e: self.exit_fullscreen())
        c.bind("<F11>", lambda e: self.toggle_fullscreen())
        c.bind("<Configure>", lambda e: self.redraw())
        win.bind("<Escape>", lambda e: self.exit_fullscreen())
        win.bind("<F11>", lambda e: self.toggle_fullscreen())
        win.protocol("WM_DELETE_WINDOW", self.exit_fullscreen)
        self._fs_win = win
        self.fs_canvas = c
        try:
            c.focus_set()
            win.focus_force()
        except Exception:
            pass
        self.fs_btn.config(text="Exit full screen")
        self.audit.log("fullscreen entered")
        self.redraw()

    def exit_fullscreen(self):
        if not self._fs_win:
            return
        win, c = self._fs_win, self.fs_canvas
        self._fs_win = None
        self.fs_canvas = None
        self._rects.pop(c, None)
        self._canvas_images.pop(c, None)
        try:
            win.destroy()
        except Exception:
            pass
        self.fs_btn.config(text="Fullscreen")
        self.audit.log("fullscreen exited")
        try:
            self.canvas.focus_set()
        except Exception:
            pass
        self.redraw()

    def disconnect(self):
        self.exit_fullscreen()
        self.call.stop()
        self.connected = False
        if self.conn:
            self.conn.send_json({"type": "disconnect"})
            self.conn.close()
            self.conn = None
        self.status.config(text="Not connected")
        self.connect_btn.config(state="normal")
        self.disconnect_btn.config(state="disabled")
        self.audit.log("session ended by viewer")

    def send_quiet(self, obj, priority=0):
        try:
            if self.conn:
                self.conn.send_json(obj, priority=priority)
        except Exception:
            pass

    # ---------- input ----------
    def to_normalized(self, e):
        x, y, w, h = self._rects.get(getattr(e, "widget", None), self.display_rect)
        nx = (e.x - x) / w if w else 0
        ny = (e.y - y) / h if h else 0
        return min(max(nx, 0), 1), min(max(ny, 0), 1)

    def on_move(self, e):
        if not self.connected:
            return
        nx, ny = self.to_normalized(e)
        if LAST_MOVE[0] == (nx, ny):
            return
        LAST_MOVE[0] = (nx, ny)
        self.send_quiet({"type": "mouse", "action": "move", "x": nx, "y": ny})

    def on_click(self, e, button, double=False):
        if not self.connected:
            return
        try:
            getattr(e, "widget", self.canvas).focus_set()
        except Exception:
            pass
        nx, ny = self.to_normalized(e)
        self.send_quiet({"type": "mouse", "action": "move", "x": nx, "y": ny})
        self.send_quiet({"type": "mouse", "action": "click", "button": button, "x": nx, "y": ny})
        if double:
            self.send_quiet({"type": "mouse", "action": "click", "button": button, "x": nx, "y": ny})

    def on_wheel(self, e):
        if self.connected:
            nx, ny = self.to_normalized(e)
            self.send_quiet({"type": "mouse", "action": "wheel",
                             "delta": 1 if e.delta > 0 else -1, "x": nx, "y": ny})

    def on_key(self, e):
        if not self.connected:
            return
        if e.char and e.char.isprintable():
            self.send_quiet({"type": "key", "char": e.char})
        elif e.keysym:
            self.send_quiet({"type": "key", "keysym": e.keysym})

    def on_monitor_selected(self, _event=None):
        label = self.monitor_var.get()
        for i, m in enumerate(self.monitors):
            if m.get("label") == label:
                self.send_quiet({"type": "select_monitor", "index": i}, priority=1)
                self.status.config(text=f"Switched to {label}")
                break

    # ---------- file transfer ----------
    def pick_file(self):
        if not self.connected:
            self.status.config(text="Connect first, then send a file")
            return
        path = filedialog.askopenfilename(title="Send file to partner PC")
        if path:
            threading.Thread(target=self.send_file, args=(path,), daemon=True).start()

    def send_file(self, path):
        try:
            data = open(path, "rb").read()
        except OSError as e:
            self.ui_queue.put(("status", f"Could not read file: {e}"))
            return
        if len(data) > filetx.MAX_FILE_BYTES:
            self.ui_queue.put(("status", "File too large (100 MB cap)"))
            return
        self.send_transfer_id = secrets.token_hex(4)
        self.send_accepted.clear()
        offer = filetx.make_offer(os.path.basename(path), data)
        offer["transfer_id"] = self.send_transfer_id
        self.conn.send_json(offer, priority=1)
        if not self.send_accepted.wait(120):
            self.ui_queue.put(("status", "Partner did not accept the file"))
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
        if ok:
            with open(self.recv_path, "wb") as f:
                f.write(data)
            self.audit.log("file received (verified)", self.recv_transfer.name)
            self.ui_queue.put(("status", f"Received {self.recv_transfer.name} (verified)"))
        else:
            self.ui_queue.put(("status", "Incoming file failed SHA-256 check — not saved"))
        self.recv_transfer = None
        self.recv_path = None

    # ---------- rendering / UI ----------
    def redraw(self):
        if not self.photo:
            return
        target = self.fs_canvas if self._fs_win else self.canvas
        cw, ch = target.winfo_width(), target.winfo_height()
        if cw < 10 or ch < 10:
            return
        scale = min(cw / self.photo.width, ch / self.photo.height)
        w, h = max(1, int(self.photo.width * scale)), max(1, int(self.photo.height * scale))
        x, y = (cw - w) // 2, (ch - h) // 2
        self._rects[target] = (x, y, w, h)
        if target is self.canvas:
            self.display_rect = (x, y, w, h)
        tk_img = ImageTk.PhotoImage(self.photo.resize((w, h)))
        item = self._canvas_images.get(target)
        if item is None:
            item = target.create_image(x, y, anchor="nw", image=tk_img)
            self._canvas_images[target] = item
            if target is self.canvas:
                self.canvas_image = item
        else:
            target.coords(item, x, y)
            target.itemconfig(item, image=tk_img)
        target.image = tk_img

    def drain_ui(self):
        latest_frame = None
        try:
            while True:
                kind, value = self.ui_queue.get_nowait()
                if kind == "frame":
                    latest_frame = value  # draw only newest, drop the rest
                elif kind == "status":
                    self.status.config(text=value)
                elif kind == "buttons":
                    self.disconnect_btn.config(state="normal" if self.connected else "disabled")
                elif kind == "call_state":
                    self.call_btn.config(text="End call" if value else "Call")
                elif kind == "exit_fullscreen":
                    self.exit_fullscreen()
                elif kind == "monitors":
                    labels = [m.get("label", f"Monitor {i+1}") for i, m in enumerate(value)]
                    self.monitor_combo.config(values=labels)
                    if labels:
                        self.monitor_var.set(labels[0])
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
        if latest_frame is not None:
            try:
                self.photo = Image.open(io.BytesIO(latest_frame))
                self.photo.load()
                self.redraw()
            except Exception:
                pass
        self._tick += 1
        if self._tick % 12 == 0:
            self.poll_clipboard()
        self.root.after(50, self.drain_ui)

    def poll_clipboard(self):
        if not self.connected or not self.clipboard_enabled or not self.conn:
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


def main():
    ap = argparse.ArgumentParser(description="PNS Connect viewer")
    ap.add_argument("relay_host_pos", nargs="?")
    ap.add_argument("relay_port_pos", nargs="?", type=int)
    ap.add_argument("--relay-host")
    ap.add_argument("--relay-port", type=int)
    ap.add_argument("--ca-cert")
    ap.add_argument("--insecure", action="store_true")
    ap.add_argument("--no-tls", action="store_true", help="dev only")
    ap.add_argument("--config", default="config.json")
    ap.add_argument("--partner-id")
    args = ap.parse_args()
    overrides = {"relay_host": args.relay_host or args.relay_host_pos,
                 "relay_port": args.relay_port or args.relay_port_pos,
                 "tls_ca_cert": args.ca_cert,
                 "tls_insecure": True if args.insecure else None}
    cfg = load_config(args.config, overrides)
    try:
        import agent as _agent_mod
        _agent_mod.set_dpi_awareness()
    except Exception:
        pass
    root = tk.Tk()
    app = ViewerApp(root, cfg, no_tls=args.no_tls)
    if args.partner_id:
        app.id_entry.insert(0, args.partner_id)
    root.mainloop()


if __name__ == "__main__":
    main()
