"""Visual theme for PNS Connect windows (modern dark, logo-matched).

Dark surfaces in the GitHub/Windows-11 family: near-black windows,
raised dark cards, hairline borders, bright blue primary actions,
tinted danger/call buttons. Tk has no rounded corners, so cards are
flat frames with a 1px border; buttons are flat rectangles.
"""
BG = "#0E1116"          # window / panel background
CARD = "#171B22"        # cards, inputs, bar
TEXT = "#E6EDF3"        # primary text
MUTED = "#8B98A9"       # secondary text
BORDER = "#2A313D"      # card/input borders
PRIMARY = "#1F6FEB"     # accent blue (buttons, ID, headings)
PRIMARY_ACTIVE = "#1A5FD0"
PRIMARY_LIGHT = "#58A6FF"  # accent text on dark (ID/headings)
DANGER_BG = "#3D2429"
DANGER_FG = "#FF8A80"
DANGER_ACTIVE = "#532E35"
CALL_BG = "#123524"
CALL_FG = "#4CC38A"
CALL_ACTIVE = "#1A4630"
NEUTRAL_BG = "#21262D"
NEUTRAL_ACTIVE = "#2E3540"


def font(size=10, bold=False):
    return ("Segoe UI", size, "bold" if bold else "normal")


def style_button(btn, kind="neutral"):
    """Flat, padded, hand-cursor button. kind: primary|danger|call|neutral."""
    styles = {
        "primary": dict(bg=PRIMARY, fg="white", activebackground=PRIMARY_ACTIVE,
                        activeforeground="white", disabledforeground="#7FA8D9"),
        "danger": dict(bg=DANGER_BG, fg=DANGER_FG, activebackground=DANGER_ACTIVE,
                       activeforeground=DANGER_FG, disabledforeground="#8A5A60"),
        "call": dict(bg=CALL_BG, fg=CALL_FG, activebackground=CALL_ACTIVE,
                     activeforeground=CALL_FG, disabledforeground="#5E7D6C"),
        "neutral": dict(bg=NEUTRAL_BG, fg=TEXT, activebackground=NEUTRAL_ACTIVE,
                        activeforeground=TEXT, disabledforeground="#5C6A79"),
    }
    btn.configure(relief="flat", bd=0, highlightthickness=0, cursor="hand2",
                  font=font(10), padx=10, pady=4, **styles[kind])
    return btn


def style_button_text(btn, kind="neutral"):
    return style_button(btn, kind)


def style_entry(entry, size=11):
    entry.configure(bg="#0D1117", fg=TEXT, insertbackground=TEXT,
                    relief="solid", bd=1, highlightthickness=0, font=font(size))
    return entry


def style_label(lbl, fg=TEXT, size=10, bold=False, bg=BG):
    lbl.configure(bg=bg, fg=fg, font=font(size, bold))
    return lbl


def style_combobox(combo):
    """Dark ttk combobox (clam theme) to match the dark cards."""
    try:
        from tkinter import ttk
        style = ttk.Style(combo.master)
        try:
            style.theme_use("clam")
        except Exception:
            pass
        style.configure("Dark.TCombobox", fieldbackground="#0D1117",
                        background=NEUTRAL_BG, foreground=TEXT,
                        bordercolor=BORDER, lightcolor=BORDER, darkcolor=BORDER,
                        selectbackground=PRIMARY, selectforeground="white",
                        arrowcolor=TEXT, font=font(10))
        style.map("Dark.TCombobox",
                  fieldbackground=[("readonly", "#0D1117")],
                  selectbackground=[("readonly", PRIMARY)],
                  selectforeground=[("readonly", "white")])
        combo.configure(style="Dark.TCombobox")
    except Exception:
        pass
    return combo
