"""PNS Connect — unified single app (share AND connect in one window).

Left panel: share this PC (your ID, Accept prompt, session banner).
Right panel: connect to another PC (enter their ID, view/control).
Both reuse the tested AgentApp/ViewerApp panels embedded in frames;
each role keeps its own relay connection, threads, and audit log.

Usage:  python app.py [relay-host] [relay-port] [options]
        (same flags as agent.py/viewer.py, plus --partner-id)
"""
import argparse
import json
import tkinter as tk

from agent import AgentApp, set_dpi_awareness
from auth import make_password_record
from common import add_logo_label, apply_window_icon
from config import load_config
import theme
from viewer import ViewerApp


class UnifiedApp:
    def __init__(self, root, cfg, no_tls=False, partner_id=""):
        self.root = root
        root.title("PNS Connect")
        apply_window_icon(root)
        root.geometry("1500x820")
        root.minsize(1250, 600)

        root.configure(bg=theme.BG)

        # Left: share this PC
        left = tk.Frame(root, width=405, bg=theme.BG)
        left.pack(side="left", fill="y", padx=(8, 0), pady=8)
        left.pack_propagate(False)
        head_l = tk.Label(left, text="Share this PC", bg=theme.BG)
        theme.style_label(head_l, fg=theme.PRIMARY_LIGHT, size=12, bold=True, bg=theme.BG)
        head_l.pack(pady=(2, 0))
        self.agent = AgentApp(left, cfg, no_tls=no_tls)

        tk.Frame(root, width=2, bg=theme.BORDER).pack(side="left", fill="y", padx=8)

        # Right: connect to another PC
        right = tk.Frame(root, bg=theme.BG)
        right.pack(side="left", fill="both", expand=True, pady=8)
        head_r = tk.Label(right, text="Connect to a PC", bg=theme.BG)
        theme.style_label(head_r, fg=theme.PRIMARY_LIGHT, size=12, bold=True, bg=theme.BG)
        head_r.pack(anchor="w", padx=8)
        self.viewer = ViewerApp(right, cfg, no_tls=no_tls)
        if partner_id:
            self.viewer.id_entry.insert(0, partner_id)


def main():
    ap = argparse.ArgumentParser(description="PNS Connect (connect + share)")
    ap.add_argument("relay_host_pos", nargs="?")
    ap.add_argument("relay_port_pos", nargs="?", type=int)
    ap.add_argument("--relay-host")
    ap.add_argument("--relay-port", type=int)
    ap.add_argument("--ca-cert")
    ap.add_argument("--insecure", action="store_true")
    ap.add_argument("--no-tls", action="store_true", help="dev only")
    ap.add_argument("--config", default="config.json")
    ap.add_argument("--partner-id")
    ap.add_argument("--set-unattended-password", action="store_true",
                    help="prompt, store scrypt verifier in config.json, exit")
    ap.add_argument("--unattended-password", help="set verifier non-interactively")
    args = ap.parse_args()

    pw = args.unattended_password
    if args.set_unattended_password and not pw:
        import getpass
        pw = getpass.getpass("Unattended access password: ")
    if pw:
        cfg0 = load_config(args.config)
        cfg0["unattended_password"] = make_password_record(pw)
        cfg0["unattended_enabled"] = True
        with open(args.config, "w", encoding="utf-8") as f:
            json.dump(cfg0, f, indent=2)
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
    UnifiedApp(root, cfg, no_tls=args.no_tls, partner_id=args.partner_id or "")
    root.mainloop()


if __name__ == "__main__":
    main()
