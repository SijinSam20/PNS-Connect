"""Shared protocol, TLS and prioritised transport for PNS Connect v1.0.

Wire format: 4-byte big-endian length + payload.
Payload kinds: b'J' + utf8 JSON (control/signalling), b'F' + jpeg (video).
Protocol v2 adds: explicit versioning in the register handshake,
per-session nonces, heartbeats (ping/pong JSON), and a bounded priority
send queue so control packets never wait behind video frames.

Priorities (lower = sooner): 0 control/keyboard/ping, 1 file-transfer,
2 video frames. When the queue is full, frames are dropped first.
"""
import json
import os
import queue
import re
import socket
import ssl
import struct
import sys
import threading
import time

PROTOCOL_VERSION = 2
HEARTBEAT_INTERVAL = 10.0   # seconds between pings
HEARTBEAT_TIMEOUT = 45.0    # seconds of silence before teardown
MAX_PAYLOAD = 64 * 1024 * 1024
HEADER = struct.Struct(">I")


# ---------------------------------------------------------------- framing
def send_msg(sock, lock, payload: bytes):
    """Legacy direct send (kept for simple scripts/tests)."""
    with lock:
        sock.sendall(HEADER.pack(len(payload)) + payload)


def send_json(sock, lock, obj):
    send_msg(sock, lock, b"J" + json.dumps(obj).encode("utf-8"))


def recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("connection closed")
        buf += chunk
    return buf


def recv_msg(sock):
    (length,) = HEADER.unpack(recv_exact(sock, 4))
    if length <= 0 or length > MAX_PAYLOAD:
        raise ConnectionError(f"bad frame length {length}")
    return recv_exact(sock, length)


def parse(payload: bytes):
    kind, body = payload[:1], payload[1:]
    if kind == b"J":
        return "json", json.loads(body.decode("utf-8"))
    if kind == b"A":
        return "audio", body
    return "frame", body


def new_lock():
    return threading.Lock()


# ---------------------------------------------------------------- invites
INVITE_SCHEME = "pns-connect://"


def make_invite(relay_host, relay_port, connect_id, secret=""):
    """Shareable invite link: pns-connect://<9-digit-id>@<relay-host>:<port>
    with an optional '#k=<secret>' fragment that keys the end-to-end
    encryption (the secret is never sent to the relay)."""
    link = f"{INVITE_SCHEME}{connect_id}@{relay_host}:{relay_port}"
    return f"{link}#k={secret}" if secret else link


def make_invite_message(relay_host, relay_port, connect_id, download_url="", secret=""):
    """Ready-to-send invite text for e-mail/chat. Includes the app
    download link when one is configured; the link carries the
    end-to-end encryption secret when one is given."""
    parts = [
        "Hello,", "",
        "Please click the link below to join the remote support session:", "",
        make_invite(relay_host, relay_port, connect_id, secret), "",
    ]
    if download_url:
        parts += [f"If you don't have PNS Connect yet, download it here: {download_url}", ""]
    parts += ["If the link doesn't open automatically, paste it into the "
              "Partner ID box in PNS Connect.", ""]
    return "\n".join(parts)


_INVITE_RE = re.compile(r"pns-connect://[^\s<>\"']+", re.IGNORECASE)


def parse_invite(text):
    """Find and parse an invite link inside text (a bare link or a whole
    e-mail message). Returns (connect_id, relay_host, relay_port,
    secret) or None; secret is '' when the link has no '#k=' fragment."""
    match = _INVITE_RE.search(text or "")
    if not match:
        return None
    link = match.group(0).rstrip(".,;:!?)]}")
    rest = link[len(INVITE_SCHEME):]
    secret = ""
    if "#" in rest:
        rest, fragment = rest.split("#", 1)
        if fragment.startswith("k="):
            secret = fragment[2:]
    try:
        id_part, addr = rest.split("@", 1)
        host, port = addr.rsplit(":", 1)
        connect_id = "".join(ch for ch in id_part if ch.isdigit())
        port = int(port)
        if len(connect_id) != 9 or not host or not (0 < port < 65536):
            return None
        return connect_id, host, port, secret
    except ValueError:
        return None


# ---------------------------------------------------------------- assets
LOGO_PNG = "PNSConnect.png"
LOGO_ICO = "pns_connect.ico"


def app_base_dir():
    """Directory bundled assets live in: PyInstaller's _MEIPASS when
    frozen, otherwise the folder containing this file (source layout).
    Falls back to the executable folder for onefile builds extracted
    elsewhere."""
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        return meipass
    if getattr(sys, "frozen", False):
        return os.path.dirname(os.path.abspath(sys.executable))
    return os.path.dirname(os.path.abspath(__file__))


def asset_path(filename):
    """Resolve assets/<filename> in source or PyInstaller bundle layouts.
    Returns the first existing path, or None if the asset is missing."""
    candidates = [
        os.path.join(app_base_dir(), "assets", filename),
        os.path.join(os.path.dirname(os.path.abspath(sys.executable if getattr(sys, "frozen", False) else __file__)), "assets", filename),
        os.path.join(os.getcwd(), "assets", filename),
    ]
    for path in candidates:
        if os.path.exists(path):
            return path
    return None


def logo_png_path():
    return asset_path(LOGO_PNG)


def icon_path():
    return asset_path(LOGO_ICO)


def apply_window_icon(window):
    """Set a Tk window/dialog icon from assets/pns_connect.ico.
    Safe no-op if the icon is missing or the platform rejects it."""
    path = icon_path()
    if not path:
        return False
    try:
        window.iconbitmap(path)
        return True
    except Exception:
        return False


def _crop_to_artwork(im):
    """Center-crop a logo image to its artwork (the source PNG has a
    large plain background). Returns a square RGB image padded with the
    corner/background colour, so icons/badges stay legible when small."""
    from PIL import Image, ImageChops
    im = im.convert("RGB")
    bg = Image.new("RGB", im.size, im.getpixel((5, 5)))
    bbox = (ImageChops.difference(im, bg).convert("L")
            .point(lambda p: 255 if p > 25 else 0).getbbox())
    if not bbox:
        return im
    pad = 40
    box = (max(0, bbox[0] - pad), max(0, bbox[1] - pad),
           min(im.width, bbox[2] + pad), min(im.height, bbox[3] + pad))
    crop = im.crop(box)
    side = max(crop.size)
    square = Image.new("RGB", (side, side), im.getpixel((5, 5)))
    square.paste(crop, ((side - crop.width) // 2, (side - crop.height) // 2))
    return square


def _luminance(rgb):
    return 0.299 * rgb[0] + 0.587 * rgb[1] + 0.114 * rgb[2]


def prepare_logo_image(im=None, mode="full"):
    """Load the logo, key out its outer light backdrop (edge-connected
    flood fill to transparency), and trim to the artwork bounding box.

    mode="full": whole artwork (emblem + wordmark + subtext).
    mode="mark": dual-monitor emblem only (top artwork band, cut at the
                 first large empty row gap) — legible at badge sizes
                 where the subtext would shrink to noise. Pair it with
                 a native Tk wordmark instead of tiny baked-in text.
    Brightness guard: if the backdrop (corner colour) is dark, keying
    is skipped entirely so dark/navy logo variants are never eaten.
    Returns an RGBA PIL Image, or None if unavailable."""
    from PIL import Image, ImageChops, ImageDraw, ImageFilter
    if im is None:
        path = logo_png_path()
        if not path:
            return None
        im = Image.open(path)
    rgb = im.convert("RGB")
    w, h = rgb.size
    corners = [rgb.getpixel((5, 5)), rgb.getpixel((w - 6, 5)),
               rgb.getpixel((5, h - 6)), rgb.getpixel((w - 6, h - 6))]
    bg = tuple(sum(c[i] for c in corners) // 4 for i in range(3))
    if _luminance(bg) >= 160:  # light backdrop only: flood-fill key it out
        diff = ImageChops.difference(
            rgb, Image.new("RGB", rgb.size, bg)).convert("L")
        cand = diff.point(lambda p: 255 if p < 28 else 0)
        flooded = cand.copy()
        for corner in ((0, 0), (w - 1, 0), (0, h - 1), (w - 1, h - 1)):
            ImageDraw.floodfill(flooded, corner, 128, thresh=0)
        alpha = (flooded.point(lambda p: 0 if p == 128 else 255)
                 .filter(ImageFilter.GaussianBlur(1)))  # feather the edge
        out = rgb.convert("RGBA")
        out.putalpha(alpha)
    else:  # dark backdrop: keep opaque (guard against over-keying)
        out = im.convert("RGBA")
    bbox = _content_bbox(out.getchannel("A"))
    if not bbox:
        return out
    pad = 24
    box = (max(0, bbox[0] - pad), max(0, bbox[1] - pad),
           min(out.width, bbox[2] + pad), min(out.height, bbox[3] + pad))
    out = out.crop(box)
    if mode == "mark":
        alpha = out.getchannel("A")
        col = alpha.resize((1, out.height))  # per-row mean alpha
        rows = [col.getpixel((0, y)) for y in range(out.height)]
        gap_needed = max(12, out.height // 50)
        bottom, run, started = out.height, 0, False
        for y, v in enumerate(rows):
            if v > 2:
                started, run = True, 0
            elif started:
                run += 1
                if run >= gap_needed:
                    bottom = y - run + 1
                    break
        out = out.crop((0, 0, out.width, bottom))
        bbox = _content_bbox(out.getchannel("A"))
        if bbox:
            out = out.crop((max(0, bbox[0] - pad), 0,
                            min(out.width, bbox[2] + pad), out.height))
    return out


def _content_bbox(alpha):
    """Bounding box of real content, robust to stray specks: downscale
    the alpha channel (averaging dilutes isolated noise pixels), keep
    cells with meaningful coverage, and scale the box back up."""
    from PIL import Image
    w, h = alpha.size
    sw, sh = max(1, w // 32), max(1, h // 32)
    small = alpha.resize((sw, sh), Image.BOX).point(lambda p: 255 if p > 24 else 0)
    bbox = small.getbbox()
    if not bbox:
        return None
    sx, sy = w / sw, h / sh
    return (int(bbox[0] * sx), int(bbox[1] * sy),
            int(bbox[2] * sx), int(bbox[3] * sy))


def make_logo_photo(height=48, master=None, mode="full"):
    """Tk PhotoImage of the prepared logo at the given pixel height,
    or None if the asset/Pillow is unavailable. Caller must keep the
    returned object referenced for as long as the widget is alive.
    `master` binds the image to that widget's Tk interpreter (a
    PhotoImage from one interpreter cannot be shown in another)."""
    try:
        from PIL import Image, ImageTk
        im = prepare_logo_image(mode=mode)
        if im is None:
            return None
        width = max(1, round(im.width * height / im.height))
        im = im.resize((width, height), Image.LANCZOS)
        try:
            return ImageTk.PhotoImage(im, master=master)
        except TypeError:
            return ImageTk.PhotoImage(im)
    except Exception:
        return None


def add_logo_label(parent, height=48, mode="mark", with_wordmark=False,
                   wordmark_fg="#16283c", **label_kw):
    """Logo badge widget: prepared (keyed/trimmed) logo image in a
    borderless Label whose background matches the parent (or `bg=`
    override), so the transparent backdrop blends seamlessly.
    with_wordmark=True adds a native Tk 'PNS Connect' label next to
    the mark (crisp at any DPI, instead of shrinking baked-in text).
    Returns the widget (Label, or a Frame if with_wordmark) or None;
    keep surfaces alive via the widget references stored on it."""
    photo = make_logo_photo(height, master=parent, mode=mode)
    if photo is None:
        return None
    import tkinter as tk
    label_kw.setdefault("bd", 0)
    label_kw.setdefault("highlightthickness", 0)
    if "bg" not in label_kw:
        try:
            label_kw["bg"] = parent.cget("bg")
        except Exception:
            pass
    try:
        if with_wordmark:
            frame = tk.Frame(parent, bg=label_kw.get("bg"),
                             bd=0, highlightthickness=0)
            img_lbl = tk.Label(frame, image=photo, **label_kw)
            img_lbl.pack(side="left")
            word = tk.Label(frame, text="PNS Connect", bg=label_kw.get("bg"),
                            fg=wordmark_fg, font=("", 13, "bold"),
                            bd=0, highlightthickness=0)
            word.pack(side="left", padx=(7, 0))
            frame._photo = photo
            frame._img_label = img_lbl
            frame._wordmark = word
            return frame
        lbl = tk.Label(parent, image=photo, **label_kw)
        lbl._photo = photo
        return lbl
    except Exception:
        return None


# ---------------------------------------------------------------- TLS
def server_context(certfile, keyfile):
    """TLS server context. certfile/keyfile required for real deployments;
    callers may pass a generated self-signed pair for LAN testing."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(certfile=certfile, keyfile=keyfile)
    return ctx


def client_context(ca_cert=None, insecure=False):
    """TLS client context.

    ca_cert: path to CA/self-signed cert to pin (recommended for LAN/VPS
    with a private CA). insecure: skip verification (NOT recommended;
    exists only so a first local run can proceed before pinning).
    With neither, the system trust store is used.
    """
    if insecure:
        ctx = ssl._create_unverified_context()
    elif ca_cert:
        ctx = ssl.create_default_context(cafile=ca_cert)
    else:
        ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


def wrap_client(raw_sock, host, ca_cert=None, insecure=False, server_hostname=None):
    ctx = client_context(ca_cert=ca_cert, insecure=insecure)
    return ctx.wrap_socket(raw_sock, server_hostname=server_hostname or host)


def connect_tls(host, port, ca_cert=None, insecure=False, timeout=10):
    raw = socket.create_connection((host, port), timeout=timeout)
    raw.settimeout(timeout)
    sock = wrap_client(raw, host, ca_cert=ca_cert, insecure=insecure)
    sock.settimeout(None)
    return sock


# ---------------------------------------------------------------- connection
class Connection:
    """One socket owned by a single IO thread + prioritised queues.

    Why single-threaded IO: CPython/OpenSSL SSLSocket must not be used
    concurrently for send and recv from two threads (records corrupt:
    SSL BAD_RECORD_MAC). So one IO thread performs ALL socket operations
    (with a short poll timeout set here, once), while application threads
    only enqueue sends (control first, frames last) and dequeue received
    payloads. Callers must not touch self.sock directly.
    """

    def __init__(self, sock, max_queue=256, poll_timeout=0.25):
        self.sock = sock
        try:
            self.sock.settimeout(poll_timeout)
        except OSError:
            pass
        self.queue = queue.PriorityQueue(maxsize=max_queue)
        self.inbox = queue.Queue(maxsize=1024)
        self._seq = 0
        self._seq_lock = threading.Lock()
        self.closed = threading.Event()
        self.last_seen = time.monotonic()
        self.cipher = None  # e2e.EndToEnd once the session key is derived
        self._io = threading.Thread(target=self._io_loop, daemon=True)
        self._io.start()

    # sending (any thread, enqueue only) ------------------------------
    def send_payload(self, payload: bytes, priority=2) -> bool:
        if self.closed.is_set():
            return False
        if self.cipher is not None and self.cipher.ready:
            cls = 2 if payload[:1] == b"F" else (1 if payload[:1] == b"A" else 0)
            payload = self.cipher.encrypt(payload, cls)
        with self._seq_lock:
            self._seq += 1
            seq = self._seq
        try:
            self.queue.put_nowait((priority, seq, payload))
            return True
        except queue.Full:
            if priority >= 2:      # drop video first
                return False
            try:                   # control: briefly wait for room
                self.queue.put((priority, seq, payload), timeout=2)
                return True
            except queue.Full:
                return False

    def send_json(self, obj, priority=0) -> bool:
        return self.send_payload(b"J" + json.dumps(obj).encode("utf-8"), priority)

    def send_frame(self, jpeg: bytes) -> bool:
        return self.send_payload(b"F" + jpeg, priority=2)

    def send_audio(self, pcm: bytes) -> bool:
        return self.send_payload(b"A" + pcm, priority=1)

    # receiving (any one thread at a time) ------------------------------
    def recv(self):
        while True:
            item = self.inbox.get()
            if item is None:
                raise ConnectionError("connection closed")
            kind, payload = item
            if kind == "data":
                self.last_seen = time.monotonic()
                return payload
            # "closed" sentinel: loop back to raise once queue drains
            raise ConnectionError("connection closed")

    def recv_parsed(self):
        kind, body = parse(self.recv())
        return kind, body

    def idle_for(self):
        return time.monotonic() - self.last_seen

    # the one thread that touches the socket --------------------------
    def _io_loop(self):
        out = bytearray()   # pending framed bytes (partial sends kept)
        inbuf = bytearray()
        try:
            while not self.closed.is_set():
                # drain outbound queue into the buffer (priority order)
                try:
                    while True:
                        _, _, payload = self.queue.get_nowait()
                        out += HEADER.pack(len(payload)) + payload
                except queue.Empty:
                    pass
                if out:
                    try:
                        sent = self.sock.send(bytes(out))
                        del out[:sent]
                    except (socket.timeout, TimeoutError, BlockingIOError):
                        pass
                    except (OSError, ssl.SSLError):
                        break
                    if out:
                        continue
                # receive (poll): accumulate until a full frame is present
                try:
                    chunk = self.sock.recv(65536)
                except (socket.timeout, TimeoutError, BlockingIOError):
                    continue
                except (OSError, ssl.SSLError):
                    break
                if not chunk:
                    break
                inbuf += chunk
                while len(inbuf) >= 4:
                    (length,) = HEADER.unpack(bytes(inbuf[:4]))
                    if length <= 0 or length > MAX_PAYLOAD:
                        raise ConnectionError(f"bad frame length {length}")
                    if len(inbuf) < 4 + length:
                        break
                    payload = bytes(inbuf[4:4 + length])
                    del inbuf[:4 + length]
                    self.last_seen = time.monotonic()
                    if (self.cipher is not None and self.cipher.ready
                            and self.cipher.is_encrypted(payload)):
                        try:
                            payload = self.cipher.decrypt(payload)
                        except Exception:
                            continue  # corrupted/tampered frame: drop
                    try:
                        self.inbox.put_nowait(("data", payload))
                    except queue.Full:
                        self.inbox.get()  # drop oldest, keep control flowing
                        self.inbox.put_nowait(("data", payload))
        except Exception:
            pass
        finally:
            self.closed.set()
            self.inbox.put(("closed", None))

    def close(self):
        if self.closed.is_set():
            return
        self.closed.set()
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            self.sock.close()
        except OSError:
            pass
