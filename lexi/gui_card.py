"""Desktop Home Lexi card (Sprint 1/1.5, spec 4.1/4.6).

Home card opens the shared /lexi/ web panel in the browser first
(Tk cannot play MP4; one panel for desktop + phone). build_lexi_card
never raises: Lexi failure must never break Home.
"""
from __future__ import annotations

import webbrowser

from .session import provider_status, setup_status
from .settings import SettingsStore

MODE_LABELS = {"printed": "Printed text", "voice": "Voice dialog",
               "both": "Text + Voice"}


def lexi_url(intent: str = "") -> str:
    """Tunnel URL when Remote Access is set up, else this PC's server."""
    base = ""
    try:
        import setup_wizard as sw
        domain = sw.tunnel_domain()
        if domain:
            base = f"https://{domain}/lexi/"
    except Exception:
        pass
    if not base:
        base = "http://127.0.0.1:8000/lexi/"
    return base + (f"?intent={intent}" if intent else "")


def phone_url() -> str:
    """The link a PHONE can open: the Remote Access (tunnel) address only.
    '' until Remote Access is set up -- this PC's 127.0.0.1 never works on a phone."""
    try:
        import setup_wizard as sw
        domain = sw.tunnel_domain()
        if domain:
            return f"https://{domain}/lexi/"
    except Exception:
        pass
    return ""


_INSTALL_STEPS_FALLBACK = (
    "iPhone: open it in Safari -> Share -> Add to Home Screen.\n"
    "Android: open it in Chrome and tap Install (or the menu -> Install app).")


def install_email(url: str, mode: str = "personal") -> tuple:
    """(subject, body) for the 📧 Email button: the link, how to sign in, and how to
    add Lexi to the phone's home screen. Never contains a token or password."""
    try:
        import setup_wizard as sw
        steps = getattr(sw, "PHONE_INSTALL_STEPS", "") or _INSTALL_STEPS_FALLBACK
    except Exception:
        steps = _INSTALL_STEPS_FALLBACK
    signin = ("your AI-Prowler name and token (the same ones as the Jobs app)"
              if mode == "server" else
              "your AI-Prowler Bearer Token (the same one as the Jobs app)")
    body = (f"Open this link on your phone to add Lexi, your AI-Prowler assistant:\n\n"
            f"  {url}\n\n"
            f"Sign in with {signin}.\n\n"
            f"Put her on your home screen as an app:\n{steps}\n\n"
            f"Hands-free in the car: in Lexi settings, open \"Ask Lexi from your phone's "
            f"voice assistant\" to set up \"Hey Siri, Ask Lexi\" (or the Android shortcut).")
    return "Lexi - your AI-Prowler assistant on your phone", body


def _install_mode() -> str:
    try:
        import desk_gui_links as dgl
        return dgl.mode_of()
    except Exception:
        return "personal"


def card_status(user_id: str = "owner", store=None) -> dict:
    store = store or SettingsStore()
    settings = store.get(user_id, "desktop")
    setup = setup_status()
    provider = provider_status()
    if not settings["enabled"]:
        status = "Lexi is off. Direct app use and Claude/Grok/Muse still work."
    elif settings["mode"] is None:
        status = "Choose printed text, voice, or both when you open Lexi."
    elif setup.get("available") and not setup.get("complete"):
        status = (f"Setup: {setup['done']} of {setup['total']} steps done. "
                  "Lexi can walk you through what's left.")
    else:
        status = "Ready. " + ("Provider key configured."
                              if provider["ready"] else
                              "No Agent API Key yet — deterministic setup "
                              "help still works.")
    return {"settings": settings, "setup": setup, "provider": provider,
            "status": status, "url": lexi_url()}


LIVE_DOWNLOAD = "⬇ Download Live Lexi"
LIVE_REMOVE = "Remove"
LIVE_BUSY = "Downloading…"
LIVE_ASK = ("Live Lexi makes Lexi's face move while she talks.\n\n"
            "• Download: about 6 GB (it can take 10–30 minutes; you can keep working)\n"
            "• Disk space: about 10 GB\n"
            "• Needs an NVIDIA graphics card with 12 GB of memory\n"
            "• Runs only on this PC: no AI credits, nothing is sent out\n\n"
            "It uses Ditto by Ant Group (Apache-2.0 licence), downloaded from GitHub and "
            "Hugging Face.\n\nDownload it now?")


def live_lexi_view(progress: dict, installed: bool, enabled: bool) -> tuple:
    """(status line, button label, switch on?) for the Live Lexi row. Pure."""
    state = progress.get("state")
    if state == "working":
        extra = f" ({progress['message']})" if progress.get("message") else ""
        return (f"Live Lexi: {progress.get('step') or 'downloading'}{extra} – "
                f"{int(progress.get('percent') or 0)}%", LIVE_BUSY, False)
    if installed:
        return (("Live Lexi is on: her face moves while she talks. It loads about a minute after you "
                 "open Lexi.") if enabled else
                "Live Lexi is installed but off: her still photo is shown while she talks.",
                LIVE_REMOVE, enabled)
    if state == "failed":
        why = str(progress.get("message") or "").strip().rstrip(".")
        return (f"Live Lexi: {progress.get('step') or 'Download stopped'}. {why + '. ' if why else ''}"
                "Press Download to continue where it left off.", LIVE_DOWNLOAD, False)
    return ("Optional: make Lexi's face move while she talks. Until then she uses her still photo; "
            "her greeting and other recorded clips always play.", LIVE_DOWNLOAD, False)


def _live_lexi_row(tk, ttk, frame, app):
    """Live Lexi on the Home tab (David, 2026-12-22): download, switch on/off, remove.
    Never raises, and never blocks the window: slow work runs in a thread."""
    try:
        import threading

        from . import face_pack
        from tkinter import messagebox

        root = getattr(app, "root", None) or frame
        text, label, on = tk.StringVar(value=""), tk.StringVar(value=""), tk.BooleanVar(value=False)
        polling = {"on": False}

        def show():
            p = face_pack.progress()
            t, b, o = live_lexi_view(p, face_pack.installed(), face_pack.enabled())
            text.set(t)
            label.set(b)
            on.set(o)
            return p.get("state") == "working"

        def poll():
            polling["on"] = False
            try:
                if show():
                    watch()
            except Exception:  # noqa: BLE001 - window closing
                pass

        def watch():
            if not polling["on"]:
                polling["on"] = True
                root.after(1000, poll)

        def later(work):
            """Run work() off the window's thread, then refresh; it returns (ok, message)."""
            box = {}

            def job():
                try:
                    box["r"] = work()
                except Exception as e:  # noqa: BLE001
                    box["r"] = (False, str(e))
            th = threading.Thread(target=job, daemon=True)
            th.start()

            def wait():
                if th.is_alive():
                    root.after(150, wait)
                    return
                ok, msg = box["r"]
                if show():
                    watch()
                if not ok and msg:
                    messagebox.showwarning("Live Lexi", msg)
            root.after(150, wait)

        def switch():
            want = on.get()
            if not face_pack.installed():
                on.set(False)
                messagebox.showinfo("Live Lexi", "Download Live Lexi first; then you can switch it on here.")
                return
            later(lambda: (face_pack.PACK.set_enabled(want), (True, ""))[1])

        def press():
            if face_pack.progress().get("state") == "working":
                return
            if face_pack.installed():
                if messagebox.askyesno("Remove Live Lexi", "Delete the Live Lexi download from this PC?\n\n"
                                       "Lexi keeps working with her still photo. You can download it again."):
                    text.set("Removing Live Lexi…")
                    later(face_pack.remove)
                return
            if messagebox.askyesno("Download Live Lexi", LIVE_ASK):
                text.set("Checking this PC…")
                later(face_pack.start_download)

        row = ttk.Frame(frame)
        row.pack(fill="x", pady=(10, 0))
        ttk.Checkbutton(row, text="Live Lexi", variable=on, command=switch).pack(side="left", padx=(0, 8))
        ttk.Button(row, textvariable=label, command=press).pack(side="left", padx=(0, 8))
        ttk.Label(row, textvariable=text, foreground="gray", wraplength=560,
                  justify="left").pack(side="left", fill="x")
        if show():
            watch()
    except Exception as e:  # noqa: BLE001 - this row must never break the Lexi card
        print(f"Live Lexi row not loaded: {e}")


def build_lexi_card(container, app=None, user_id: str = "owner"):
    """Add the Lexi card to a Tk container. Returns frame or None."""
    try:
        import tkinter as tk
        from tkinter import ttk
    except Exception:
        return None
    try:
        store = SettingsStore()
        info = card_status(user_id, store)
        settings = info["settings"]
        frame = ttk.LabelFrame(container, text="Lexi — your AI-Prowler assistant",
                               padding=(16, 10))
        frame.pack(fill="x", pady=(0, 12))

        status_var = tk.StringVar(value=info["status"])
        ttk.Label(frame, textvariable=status_var, wraplength=720,
                  justify="left").pack(anchor="w", pady=(0, 8))

        row = ttk.Frame(frame)
        row.pack(fill="x")
        enabled_var = tk.BooleanVar(value=bool(settings["enabled"]))

        def refresh():
            status_var.set(card_status(user_id, store)["status"])

        def on_toggle():
            store.update(user_id, "desktop", {"enabled": enabled_var.get()})
            refresh()

        ttk.Checkbutton(row, text="Use Lexi", variable=enabled_var,
                        command=on_toggle).pack(side="left", padx=(0, 14))

        ttk.Label(row, text="Mode:").pack(side="left", padx=(0, 4))
        mode_var = tk.StringVar(value=settings["mode"] or "")

        def on_mode():
            if mode_var.get():
                store.update(user_id, "desktop",
                             {"enabled": True, "mode": mode_var.get()})
                enabled_var.set(True)
            refresh()

        for value, label in MODE_LABELS.items():
            ttk.Radiobutton(row, text=label, value=value, variable=mode_var,
                            command=on_mode).pack(side="left", padx=(0, 8))

        buttons = ttk.Frame(frame)
        buttons.pack(fill="x", pady=(10, 0))
        ttk.Button(buttons, text="Open Lexi",
                   command=lambda: webbrowser.open(lexi_url())
                   ).pack(side="left", padx=(0, 8))

        # Put Lexi on a phone (David, 2026-12-21): same 📋 Copy · 📧 Email · 📱 QR
        # as the other apps' rows on the Small Business tab. Phone link only
        # (Remote Access); everything is looked up on click, never at build.
        def _status(msg, ms=3000):
            sv, root = getattr(app, "status_var", None), getattr(app, "root", None)
            if sv is not None:
                sv.set(msg)
                if root is not None:
                    root.after(ms, lambda: sv.set("Ready"))

        def _need_url():
            u = phone_url()
            if not u:
                from tkinter import messagebox
                messagebox.showwarning(
                    "No phone link yet",
                    "This server has no web address yet. The AI-Prowler IT "
                    "team sets it up." if _install_mode() == "server" else
                    "Set up phone access first: on the Settings tab, activate your "
                    "subscription and click ⚡ Configure Mobile Access. This PC's "
                    "own address doesn't work on a phone.")
            return u

        def _copy():
            u = _need_url()
            if not u:
                return
            root = getattr(app, "root", None) or frame
            root.clipboard_clear()
            root.clipboard_append(u)
            root.update()
            _status(f"📋  Copied: {u}")

        def _email():
            u = _need_url()
            if not u:
                return
            from tkinter import messagebox
            subject, body = install_email(u, _install_mode())
            try:
                import desk_gui_links as dgl
                to = dgl.email_link("", subject, body)
            except Exception as e:
                messagebox.showerror("Send Failed", str(e))
                return
            messagebox.showinfo("Email Sent", f"Lexi link sent to {to}")
            _status(f"📧  Lexi link emailed to {to}", 4000)

        def _qr():
            try:
                import setup_wizard as sw
                sw.show_qr_window(getattr(app, "root", None) or frame,
                                  "Lexi - scan with your phone", phone_url(),
                                  "Opens Lexi, your AI-Prowler assistant. Sign in, then "
                                  "add her to your home screen as an app.")
            except Exception as e:
                from tkinter import messagebox
                messagebox.showerror("QR code", f"Couldn't show the QR code:\n{e}")

        ttk.Button(buttons, text="📋 Copy", command=_copy).pack(side="left", padx=(0, 4))
        ttk.Button(buttons, text="📧 Email", command=_email).pack(side="left", padx=(0, 4))
        ttk.Button(buttons, text="📱 QR", command=_qr).pack(side="left", padx=(0, 8))
        if info["setup"].get("available") and not info["setup"].get("complete"):
            ttk.Button(buttons, text="Help me set up",
                       command=lambda: webbrowser.open(lexi_url("setup"))
                       ).pack(side="left", padx=(0, 8))
        ttk.Label(buttons, text="← put Lexi on your phone (Add to Home Screen)",
                  foreground="gray").pack(side="left")
        _live_lexi_row(tk, ttk, frame, app)
        return frame
    except Exception as e:
        print(f"Lexi card not loaded: {e}")
        return None
