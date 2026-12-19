"""End-to-end encryption between agent and viewer.

The relay only ever sees public keys and ciphertext. Each session:
1. both sides generate ephemeral X25519 keypairs and exchange public keys
   through the relay (in connect / incoming / paired messages),
2. both derive the same 64-byte key via HKDF over the ECDH shared secret,
   salted with the relay session nonce and mixed with
   - the invite secret (link '#k' fragment) when both sides have it,
   - the unattended password key (scrypt output) for unattended sessions,
   - the auth challenge nonce,
3. all payloads after pairing are AES-256-GCM sealed, each with a fresh
   12-byte nonce.

The first 4 bytes of the key's second half form a 6-digit Short
Authentication String (SAS) shown on BOTH UIs; comparing it out-of-band
defeats a man-in-the-middle relay in attended sessions (unattended
sessions are bound by the password key instead).

Encrypted payload layout:
  b'E' + class byte ('\\x00' control, '\\x01' audio/transfer, '\\x02' video)
      + 12-byte nonce + AES-GCM ciphertext
The class byte stays outside the ciphertext only so the relay's priority
queue can keep video behind control; it reveals nothing else.
"""
import base64
import hashlib
import hmac
import os

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import (X25519PrivateKey,
                                                             X25519PublicKey)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

MAGIC = b"E"
NONCE_LEN = 12
INFO = b"pns-connect-e2e-v1"


def b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def b64d(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


class EndToEnd:
    def __init__(self):
        self._priv = X25519PrivateKey.generate()
        raw = self._priv.public_key().public_bytes(serialization.Encoding.Raw,
                                                  serialization.PublicFormat.Raw)
        self.public = b64e(raw)
        self._aead = None
        self.sas = ""

    @property
    def ready(self) -> bool:
        return self._aead is not None

    def derive(self, peer_public_b64, session_nonce_hex="", psk="",
               password_key_hex="", challenge_hex=""):
        """Compute the shared key from the peer's public key and the
        optional secrets. Returns the 6-digit SAS string."""
        peer = X25519PublicKey.from_public_bytes(b64d(peer_public_b64))
        shared = self._priv.exchange(peer)
        info = [INFO, session_nonce_hex.encode(), challenge_hex.encode()]
        if psk:
            info.append(b"psk:" + hmac.new(b"pns-invite", psk.encode(),
                                          hashlib.sha256).digest())
        if password_key_hex:
            info.append(b"pw:" + bytes.fromhex(password_key_hex))
        salt = bytes.fromhex(session_nonce_hex) if session_nonce_hex else None
        key = HKDF(algorithm=hashes.SHA256(), length=64, salt=salt,
                   info=b"|".join(info)).derive(shared)
        self._aead = AESGCM(key[:32])
        code = int.from_bytes(key[32:36], "big") % 1_000_000
        self.sas = f"{code // 1000:03d} {code % 1000:03d}"
        return self.sas

    def encrypt(self, payload: bytes, cls: int = 0) -> bytes:
        nonce = os.urandom(NONCE_LEN)
        return (MAGIC + bytes([cls]) + nonce
                + self._aead.encrypt(nonce, payload, None))

    def decrypt(self, data: bytes) -> bytes:
        return self._aead.decrypt(data[2:2 + NONCE_LEN], data[2 + NONCE_LEN:], None)

    @staticmethod
    def is_encrypted(payload: bytes) -> bool:
        return payload[:1] == MAGIC and len(payload) > 2 + NONCE_LEN

    @staticmethod
    def priority_class(payload: bytes) -> int:
        """Relay priority hint from the clear class byte (0/1/2)."""
        if payload[:1] != MAGIC or len(payload) < 2:
            return 0
        return {1: 1, 2: 2}.get(payload[1], 0)
