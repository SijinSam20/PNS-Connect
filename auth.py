"""Authentication helpers: salted scrypt password hashing, per-session
nonces, and challenge-response proofs. Passwords are never stored or
sent in plaintext — only a scrypt-derived verifier is kept locally,
and a viewer proves knowledge with an HMAC over the host's challenge.
"""
import hashlib
import hmac
import secrets

SCRYPT_N = 2 ** 14
SCRYPT_R = 8
SCRYPT_P = 1
DKLEN = 32


def new_nonce(nbytes=24) -> str:
    return secrets.token_hex(nbytes)


def derive_key(password: str, salt_hex: str) -> str:
    """scrypt-derive a hex verifier key from password + salt."""
    return hashlib.scrypt(
        password.encode("utf-8"),
        salt=bytes.fromhex(salt_hex),
        n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P, dklen=DKLEN,
    ).hex()


def make_password_record(password: str) -> dict:
    """Create the locally stored record: {salt, verifier}. Never plaintext."""
    salt = secrets.token_hex(16)
    return {"salt": salt, "verifier": derive_key(password, salt)}


def verify_password(password: str, record: dict) -> bool:
    if not record or not record.get("salt") or not record.get("verifier"):
        return False
    candidate = derive_key(password, record["salt"])
    return hmac.compare_digest(candidate, record["verifier"])


def proof_for(password: str, salt_hex: str, challenge_hex: str) -> str:
    """Viewer side: derive key from typed password, HMAC the challenge."""
    key = bytes.fromhex(derive_key(password, salt_hex))
    return hmac.new(key, bytes.fromhex(challenge_hex), hashlib.sha256).hexdigest()


def verify_proof(record: dict, challenge_hex: str, proof_hex: str) -> bool:
    """Host side: constant-time check of the viewer's proof."""
    if not record:
        return False
    key = bytes.fromhex(record["verifier"])
    expected = hmac.new(key, bytes.fromhex(challenge_hex), hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, proof_hex or "")
