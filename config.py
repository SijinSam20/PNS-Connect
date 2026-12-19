"""config.json support. CLI flags override file values, which override
built-in defaults. Unknown keys are ignored; a missing file is fine.
"""
import json
import os

DEFAULTS = {
    "relay_host": "127.0.0.1",
    "relay_port": 8765,
    "tls_ca_cert": "",          # pin a CA/self-signed cert on clients
    "tls_insecure": False,      # skip verification (local first-run only)
    "tls_cert": "",             # relay only
    "tls_key": "",              # relay only
    "unattended_enabled": False,
    "unattended_password": None,  # record from auth.make_password_record
    "clipboard_sync": True,
    "clipboard_max_bytes": 262144,
    "download_url": "",       # optional: app download link in invite messages
    "log_file": "pns_connect.log",
    "max_fps": 24,
    "jpeg_quality": 60,
}


def load_config(path="config.json", overrides=None):
    cfg = dict(DEFAULTS)
    if os.path.exists(path):
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        for k, v in data.items():
            if k in cfg:
                cfg[k] = v
    if overrides:
        for k, v in overrides.items():
            if v is not None and k in cfg:
                cfg[k] = v
    return cfg
