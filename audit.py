"""Timestamped local audit log (pns_connect.log by default)."""
import datetime
import threading


class AuditLog:
    def __init__(self, path="pns_connect.log"):
        self.path = path
        self.lock = threading.Lock()

    def log(self, event, details=""):
        ts = datetime.datetime.now().isoformat(timespec="seconds")
        line = f"{ts}  {event}" + (f"  {details}" if details else "")
        with self.lock:
            try:
                with open(self.path, "a", encoding="utf-8") as f:
                    f.write(line + "\n")
            except OSError:
                pass
        print(line, flush=True)
