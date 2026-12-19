"""Chunked file transfer over the relay (JSON messages, base64 chunks).

Sender: offer() -> wait for accept -> stream chunks -> done, with a
SHA-256 of the whole file announced up front and verified by the
receiver. Receiver reassembles in memory (files are capped to a
sensible 'small/medium' size) and only writes after the user picks a
save path and the hash matches.
"""
import base64
import hashlib

DEFAULT_CHUNK = 65536
MAX_FILE_BYTES = 100 * 1024 * 1024


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def make_offer(name, data: bytes):
    return {"type": "file_offer", "name": name, "size": len(data),
            "sha256": sha256_hex(data),
            "chunks": (len(data) + DEFAULT_CHUNK - 1) // DEFAULT_CHUNK}


def chunk_messages(data: bytes, transfer_id="t1"):
    for i in range(0, len(data), DEFAULT_CHUNK):
        part = data[i:i + DEFAULT_CHUNK]
        yield {"type": "file_chunk", "transfer_id": transfer_id,
               "index": i // DEFAULT_CHUNK,
               "data": base64.b64encode(part).decode("ascii")}


class Receiver:
    """Reassembles chunks for one transfer and verifies the hash."""

    def __init__(self, offer):
        self.name = offer.get("name", "file")
        self.size = int(offer.get("size", 0))
        self.sha256 = offer.get("sha256", "")
        self.expected_chunks = int(offer.get("chunks", 0))
        self.parts = {}
        self.transfer_id = offer.get("transfer_id", "t1")

    def feed(self, msg):
        idx = int(msg.get("index", -1))
        self.parts[idx] = base64.b64decode(msg.get("data", ""))

    @property
    def complete(self):
        return len(self.parts) >= self.expected_chunks

    def result(self):
        data = b"".join(self.parts[i] for i in sorted(self.parts))
        ok = len(data) == self.size and sha256_hex(data) == self.sha256
        return data, ok
