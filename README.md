# PNS Connect v1.0

A Windows remote-support app (Quick Assist / AnyDesk style): one PC shows a
9-digit ID, another connects through a relay server, the first PC accepts
(or an unattended password is checked), then the second can see the screen
and control mouse + keyboard. TLS-encrypted, with multi-monitor switching,
clipboard sync, file transfer, and a local audit log.

```
Viewer PC ──TLS──► relay server ──TLS──► Agent (host) PC
   view/control      forwards screen / input / files / clipboard
```

## Files

| File | Purpose |
|---|---|
| `relay.py` | Server both PCs connect to. Assigns IDs, forwards sessions, rate-limits auth/ID lookups |
| `app.py` | **Unified single app**: share-this-PC panel (left) + connect-to-a-PC panel (right) in one window — builds to `PNS Connect.exe` |
| `agent.py` | Run on the PC to be controlled. ID display, Accept prompt, persistent "connected" banner, audit log |
| `viewer.py` | Run on the connecting PC. Connect by ID, monitor picker, unattended password, file send |
| `common.py` | Protocol v2 framing, TLS helpers, prioritised bounded send queue (control > files > video) |
| `audio.py` | Voice call (16 kHz mic/speaker via `sounddevice`, streamed over the relay at priority between control and video) |
| `auth.py` | Salted scrypt password verifier + nonce challenge-response proofs |
| `e2e.py` | End-to-end encryption: X25519 + HKDF key agreement, AES-256-GCM sealing, 6-digit SAS |
| `config.py` / `config.json` | Settings (relay host/port, TLS paths, unattended, clipboard…) — copy `config.example.json` |
| `transfer.py` | Chunked, SHA-256-verified file transfer |
| `audit.py` | Writes `pns_connect.log` (connect/disconnect/auth/file events, timestamped) |
| `gen_cert.py` | Self-signed cert for LAN testing |
| `assets/PNSConnect.png`, `assets/pns_connect.ico` | App logo and multi-resolution Windows icon (taskbar, title bars, exe icon) |
| `DEPLOY.md` | VPS/LAN deployment & hardening runbook (TLS SANs, firewall, log rotation, release checklist) |
| `package_release.bat` | Stages `release\PNS-Connect-v1.0\`, `SHA256SUMS.txt` and the zip (secrets excluded) |
| `tests/smoke_e2e.py` | Automated end-to-end smoke test |

## Logo & icon

Window icons, header badges and the session banner/dialogs use
`assets\PNSConnect.png`; `common.asset_path()` resolves it in both source
layout and PyInstaller bundles (`sys._MEIPASS`), and every use falls back
gracefully if the asset is missing. Regenerate the multi-resolution icon
(16/24/32/48/64/128/256) from the PNG with this one-liner, run from the
project folder:

```powershell
python -c "from PIL import Image; from common import _crop_to_artwork; _crop_to_artwork(Image.open('assets/PNSConnect.png')).resize((256,256)).save('assets/pns_connect.ico', format='ICO', sizes=[(16,16),(24,24),(32,32),(48,48),(64,64),(128,128),(256,256)])"
```

`build_exe.bat` passes `--icon assets\pns_connect.ico` and bundles the
assets (`--add-data "assets;assets"`) into all three executables.

## Quick start — local / LAN test (self-signed TLS)

```powershell
pip install -r requirements.txt

# 1) one-time: generate a test cert (covers 127.0.0.1; add --host/--extra-host for LAN IPs)
python gen_cert.py --host 127.0.0.1 --extra-host localhost

# 2) relay (machine both PCs can reach)
python relay.py --cert relay.crt --key relay.key

# 3) agent on the PC to control — pin the cert so TLS is verified
python agent.py --ca-cert relay.crt          # note the 9-digit ID

# 4) viewer on the connecting PC
python viewer.py --ca-cert relay.crt         # enter the ID, Connect, Accept on the agent
```

Same-machine testing works exactly like this (3 windows). For two PCs on a
LAN, run `gen_cert.py` with the relay machine's LAN IP as `--host`, start
the relay there, and point both apps at it: `--relay-host 192.168.1.50 --ca-cert relay.crt`.

## Quick start — public VPS with real TLS

1. Put a real certificate on the VPS (e.g. Let's Encrypt for your domain).
2. Run: `python relay.py --cert fullchain.pem --key privkey.pem --port 8765`
3. On each PC, use `--relay-host your.domain` and **no** `--ca-cert` (the
   system trust store verifies the real cert), or keep `relay_host` etc. in
   `config.json` next to the app/exe — CLI flags override the file.

## Unattended access (optional)

```powershell
python agent.py --set-unattended-password   # stores a scrypt verifier in config.json, never the password
```

Then the viewer ticks **Unattended**, types the password, and proves it with
a nonce HMAC — the password itself never crosses the wire or touches the relay.
Wrong attempts are rate-limited with exponential backoff per IP on the relay.

## Features / notes

- **Smoothness:** `mss` capture (Pillow fallback), unchanged-frame skipping,
  adaptive FPS/JPEG quality, and a priority send queue so input never waits
  behind video. Per-Monitor DPI awareness keeps mouse coordinates exact on
  125%/150% scaled displays.
- **Multi-monitor:** the agent lists displays; the viewer picks one.
- **Invite links:** the share panel's Copy invite message copies a
  ready-to-send e-mail containing `pns-connect://<id>@<relay-host>:<port>#k=<secret>`
  (plus your app download link if `download_url` is set in config.json);
  paste the link (or the whole message) into the connect panel's Partner ID
  box and the ID is filled and the relay address applied.
- **End-to-end encryption:** on top of TLS, agent and viewer do an
  ephemeral X25519 key exchange through the relay and seal every payload
  (screen, input, files, clipboard, audio) with AES-256-GCM. The relay only
  forwards ciphertext and public keys. The invite link's `#k=` secret is
  proven to the host via HMAC (never sent to the relay) and mixed into the
  key; unattended sessions also mix the scrypt password key. Both UIs show
  the same 6-digit E2E code (SAS) — compare it out-of-band to rule out a
  man-in-the-middle relay in attended sessions.
- **Voice call:** during a session, **Call** (viewer) / **Call viewer** (agent) opens a two-way voice call over the relay; either side can hang up. Needs a microphone/speaker and the `sounddevice` package.
- **Clipboard:** text sync both ways, toggleable in config, 256 KB cap.
- **Files:** Send-file buttons prompt a Save dialog on the receiving PC;
  chunks are SHA-256 verified before anything is written.
- **Banner + audit:** while connected the agent shows a persistent red
  banner with viewer ID/IP and a Disconnect button; events go to
  `pns_connect.log`.

## Firewall & security hardening (port 8765)

- [ ] Only open `8765/tcp` inbound on the relay/VPS; restrict source IPs if possible
- [ ] Use a real certificate for anything internet-facing (`relay.py` refuses to start without `--cert/--key` unless `--no-tls` dev mode is explicit)
- [ ] Pin `--ca-cert` on clients when using a private/self-signed CA; never ship `--insecure` to end users
- [ ] Keep `config.json` (contains the unattended password verifier) private to the agent PC
- [ ] Strong unique unattended password; disable unattended mode when not needed
- [ ] Run the relay on a hardened host; keep Python/OS patched
- [ ] Review `pns_connect.log` regularly for failed-auth spikes (relay also backs off abusive IPs)
- [ ] `--no-tls` exists only for local debugging — it sends everything in plaintext

## Known Windows limitation — UAC secure desktop

A user-mode agent like this one **cannot inject input into UAC consent
prompts or the secure desktop**, and input to elevated (as Administrator)
windows may be blocked. This is a Windows security boundary, not a bug.
A future version would split the agent into a **Session 0 Windows Service**
(runs in the isolated service session, holds the connection/relay link) plus
a **per-user-session UI agent** in each interactive session — the service can
then broker input to the secure desktop via the UAC's trusted UI path checks
and switch sessions/desktops properly. Until then: run `agent.py` elevated
if you must control elevated windows, and expect UAC prompts to need a
person physically at the host PC.

## Build executables

```powershell
pip install pyinstaller
build_exe.bat      # -> dist\PNS Connect.exe (unified app) + dist\relay.exe
```

The standalone `agent.py` / `viewer.py` windows are still runnable from
source (`python agent.py`, `python viewer.py`) but are no longer built as
separate exes — the unified app covers both roles.

Ship `config.json` next to the exes (create it from `config.example.json`
on the target PC — it is deliberately not part of the release zip).

## Package a release

```powershell
package_release.bat
```

Stages `release\PNS-Connect-v1.0\` (exes, docs, `config.example.json`,
assets), writes SHA-256 checksums for the exes to
`release\SHA256SUMS.txt`, and creates `release\PNS-Connect-v1.0.zip`.
Private keys (`relay.key`, `*.pem`), `relay.crt`, `config.json` and
`pns_connect.log` are explicitly excluded and the script aborts if any
appear in staging. Verify a download with
`certutil -hashfile agent.exe SHA256` against `SHA256SUMS.txt`.
Deployment, TLS SAN and firewall details: see `DEPLOY.md`.

## Test

```powershell
python tests\smoke_e2e.py
```

Generates a throwaway cert, starts a real TLS relay, and exercises
register → unattended auth (wrong then correct password) → paired → frame →
input → clipboard → file transfer (hash-verified) → monitor switch →
disconnect, plus rate-limiter and audit-log checks.
