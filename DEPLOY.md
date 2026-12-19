# PNS Connect v1.0 — Deployment & Hardening Runbook

How to deploy the relay (LAN or public VPS), secure it, and verify a
release before giving it to users. For end-user basics see `README.md`.

Release contents (`release\PNS-Connect-v1.0\`, built by `package_release.bat`):

```
PNS Connect.exe  relay.exe  config.example.json
README.md  DEPLOY.md
assets\PNSConnect.png  assets\pns_connect.ico  assets\release_banner.png
```

`PNS Connect.exe` is the unified app (share + connect in one window);
`relay.exe` runs only on the relay machine.

Never ship private keys or local state in a release: `relay.key`,
`relay.crt`/CA keys, `*.pem`, `config.json` (contains the unattended
password verifier), and `pns_connect.log` are excluded by the packaging
script, which fails loudly if any of them appear in the staging folder.

## 0. Encryption layers

Two independent layers protect a session:

1. **TLS** between each PC and the relay (certificates/SANs below).
2. **End-to-end encryption** between agent and viewer (X25519 key
   exchange + AES-256-GCM, see README). The relay only forwards
   ciphertext; it cannot read the screen, input, files, clipboard or
   voice audio. Invite links carry a `#k=` secret that is proven (HMAC)
   but never sent to the relay; unattended sessions additionally bind
   the key to the password. Both UIs display the same 6-digit E2E code
   (SAS) for out-of-band comparison.

## 1. TLS certificates and SAN requirements

The relay speaks TLS only (plaintext requires the explicit dev-only
`--no-tls`). Python verifies the certificate's **Subject Alternative
Name (SAN)** list against the hostname/IP the client used:

- Clients connect by **IP** (`--relay-host 192.168.1.50`) → the cert must
  contain an **IP SAN** for exactly that IP.
- Clients connect by **FQDN** (`--relay-host relay.example.com`) → the
  cert must contain a **DNS SAN** for that name (a public CA cert, e.g.
  Let's Encrypt, works; no pinning needed on clients).
- A hostname only in the CN field, or a cert for `localhost`, will fail
  verification for any other name/IP. Mismatches surface as TLS errors
  on the client and `TLS handshake failed` on the relay console.

LAN/self-signed (testing only):

```powershell
python gen_cert.py --host 192.168.1.50 --extra-host relay.local
python relay.py --cert relay.crt --key relay.key --port 8765
```

Pin the cert on every client so verification actually happens:

```powershell
agent.exe  --relay-host 192.168.1.50 --ca-cert relay.crt
viewer.exe --relay-host 192.168.1.50 --ca-cert relay.crt
```

For a public VPS use a real CA cert for the FQDN:
`relay.exe --cert fullchain.pem --key privkey.pem`, clients use
`--relay-host relay.example.com` with **no** `--ca-cert` (system trust
store). Never deploy `--insecure` to end users; it disables verification.

Store `relay.key`/`privkey.pem` with permissions limited to the relay
service account only, and never copy it into release folders, tickets,
or chat.

## 2. Firewall allowlisting (port 8765)

Only `8765/tcp` needs inbound access, and only to the relay machine.

Windows (relay host), restrict to your LAN/subnet or specific sources:

```powershell
New-NetFirewallRule -DisplayName "PNS Connect Relay" -Direction Inbound `
  -Protocol TCP -LocalPort 8765 -Action Allow `
  -RemoteAddress 192.168.1.0/24
```

- Router/NAT: port-forward external 8765 → relay host 8765 only if
  internet reachability is required; prefer VPN or source-IP allowlists.
- VPS/cloud: open 8765/tcp in the provider security group/`ufw allow
  8765/tcp`, again scoped to known client IPs where practical.
- No other ports are opened by PNS Connect; agent/viewer make outbound
  connections only.
- Keep the host patched, run the relay as a least-privilege account,
  and do not expose `relay.exe --no-tls` beyond a lab network.

## 3. Unattended access password

Attended mode (default) asks the user at the host PC. Unattended mode
lets a viewer connect with a password without a local prompt:

```powershell
# stores a salted scrypt verifier (never the password) in config.json
python agent.py --set-unattended-password
# or non-interactively:  --unattended-password "<strong-unique-password>"
```

Notes for the packaged exes: `agent.exe` is a windowed build with no
console, so there is no interactive prompt. Set the password either by
running `agent.exe --unattended-password "..."` once from a terminal
(the verifier is written immediately; there is no on-screen feedback),
or by generating `config.json` on a trusted machine (copy
`config.example.json`, set `unattended_enabled: true` and the
`unattended_password` record from `auth.make_password_record`) and
delivering that file to the agent PC over a secure channel.

- Use a long, unique password per host; it is brute-force resistant
  (scrypt) but still a credential.
- The viewer proves knowledge with an HMAC over a fresh host nonce —
  the password itself never crosses the wire or reaches the relay.
- Protect `config.json` like a credential file (see §5); anyone with
  the verifier can attempt offline cracking and can impersonate the
  verifier side.
- Disable unattended mode (`unattended_enabled: false`) when not needed.

## 4. Rate limiting and backoff behaviour

Built into `relay.py` (per source IP):

- Connect/ID-lookup attempts: max **10 per 60 s** sliding window;
  further attempts are refused with “Too many attempts — slow down…”.
- Failures (unknown ID, rejected unattended password) increment a
  counter; after **3 failures** the IP enters exponential backoff of
  `2^n` seconds capped at **300 s** (8 s, 16 s, 32 s, …).
- A successful pairing resets the failure counter for that IP.
- Behind NAT/many users on one public IP, limits aggregate per IP —
  expect legitimate users sharing an egress IP to share the budget.
- The relay logs registrations, pairing, handshakes and disconnects to
  its console; capture that output (service log / Task Scheduler) if
  you need relay-side audit.

## 5. Audit log (`pns_connect.log`) permissions and rotation

The agent appends timestamped events (register, auth success/failure,
session start/end with viewer ID/IP, file transfers with verification
result) to `pns_connect.log` next to `agent.exe` (configurable via
`log_file` in `config.json`). The file contains peer IPs and session
times — treat it as sensitive.

- Restrict it to the agent user and administrators only, e.g.:
  `icacls pns_connect.log /inheritance:r /grant:r "%USERNAME%:F" /grant:r "SYSTEM:F"`
  Apply the same ACL to the folder containing `config.json`.
- There is **no built-in rotation**: the file grows append-only. Rotate
  externally: stop the agent (or copy-and-truncate while it runs is not
  safe on Windows — stop first), rename to `pns_connect-YYYYMMDD.log`,
  compress/archive off-host, and start a fresh log. A weekly Task
  Scheduler job that stops the agent briefly during off-hours works.
- Review periodically for repeated `unattended auth FAILED` lines
  (credential probing); the relay backoff (§4) throttles it, but alert
  on sustained failures.
- Set `log_file` in `config.json` to an absolute path on a monitored
  volume if the exe lives in a read-only location.

## 6. Manual verification checklist (per release)

Run through these on a clean machine/VM before shipping:

- [ ] **DPI accuracy:** attended session at 100%, 125%, and 150% display
      scaling — mouse cursor lands exactly on the hovered target;
      text legible at each scale.
- [ ] **Consent UI:** Accept dialog shows correct partner ID/IP and the
      logo badge; Reject ends the attempt; session banner appears with
      “Connected to viewer …” and its Disconnect button ends the session
      immediately (and is logged).
- [ ] **Multi-monitor:** with 2+ displays, viewer monitor dropdown lists
      all displays, switching shows the right screen, input maps to the
      selected display only.
- [ ] **Clipboard:** text copied on viewer appears on agent and vice
      versa (within the 256 KB cap); toggling `clipboard_sync` stops it.
- [ ] **File transfer:** both directions prompt a Save dialog on the
      receiving side; saved file hash matches (spot-check SHA-256).
- [ ] **Unattended:** wrong password is rejected and rate-limited;
      correct password connects with no prompt on the host.
- [ ] **Defender/SmartScreen:** on a clean Windows VM with network
      isolation off, download/run the zipped release; record any
      SmartScreen reputation prompts (unsigned PyInstaller exes commonly
      trigger “Windows protected your PC” until reputation/code-signing
      exists — see §7) and any Defender detections (should be none;
      PNS Connect does not inject into other processes or persist).
- [ ] **Firewall:** relay reachable only on 8765/tcp from intended
      sources; blocked from a non-allowlisted source (verify timeout).
- [ ] **Log hygiene:** `pns_connect.log` written next to `agent.exe`,
      ACL'd as in §5, and rotation procedure tested once.

## 7. Signing and reputation (known gap)

Release exes are **unsigned**. Until an Authenticode code-signing
certificate is applied (`signtool sign /fd SHA256 /a dist\*.exe` before
packaging, then recompute checksums), expect SmartScreen warnings on
first run and slower reputation build-up. Hashes in
`release\SHA256SUMS.txt` let users verify download integrity regardless:
`certutil -hashfile agent.exe SHA256` must match the listed value.
Recompute `SHA256SUMS.txt` after any signing step — never ship hashes
taken before signing.
