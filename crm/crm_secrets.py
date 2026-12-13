"""
crm_secrets.py - AI Prowler CRM: keep passwords and API keys encrypted (2026-12-09).

Bid sites' sign-in passwords and API keys are stored in the CRM database only
in encrypted form, using Windows DPAPI (the same protection Windows uses for
saved Wi-Fi and browser passwords). Machine scope: the AI-Prowler service and
the signed-in user on the same PC can both read them; a copy of the database
on another PC can't - there the owner simply types them in again.

Stored text looks like "dpapi:<base64>". Nothing here ever logs a secret.
"""

from __future__ import annotations

import base64
import ctypes
import sys

PREFIX = "dpapi:"
_LOCAL_MACHINE = 0x4         # CRYPTPROTECT_LOCAL_MACHINE
_UI_FORBIDDEN = 0x1          # CRYPTPROTECT_UI_FORBIDDEN
_ENTROPY = b"AI-Prowler CRM bid site secret"


class SecretError(Exception):
    pass


class _Blob(ctypes.Structure):
    _fields_ = [("cbData", ctypes.c_uint32), ("pbData", ctypes.POINTER(ctypes.c_char))]


def _blob(data: bytes) -> _Blob:
    buf = ctypes.create_string_buffer(data, len(data))
    b = _Blob(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    b._keep = buf  # noqa: SLF001 - keep the buffer alive
    return b


def _call(fn_name: str, data: bytes) -> bytes:
    if sys.platform != "win32":
        raise SecretError("Saving passwords needs Windows (AI-Prowler runs on Windows).")
    crypt32, kernel32 = ctypes.windll.crypt32, ctypes.windll.kernel32
    src, ent, out = _blob(data), _blob(_ENTROPY), _Blob()
    fn = getattr(crypt32, fn_name)
    flags = _UI_FORBIDDEN | (_LOCAL_MACHINE if fn_name == "CryptProtectData" else 0)
    if fn_name == "CryptProtectData":
        ok = fn(ctypes.byref(src), "AI-Prowler", ctypes.byref(ent), None, None, flags, ctypes.byref(out))
    else:
        ok = fn(ctypes.byref(src), None, ctypes.byref(ent), None, None, flags, ctypes.byref(out))
    if not ok:
        raise SecretError("Windows couldn't " + ("lock" if fn_name == "CryptProtectData" else "unlock")
                          + " the saved password - type it in again.")
    try:
        return ctypes.string_at(out.pbData, out.cbData)
    finally:
        kernel32.LocalFree(out.pbData)


def protect(text: str) -> str:
    """Plain text -> 'dpapi:...' ('' stays '')."""
    if not text:
        return ""
    return PREFIX + base64.b64encode(_call("CryptProtectData", text.encode("utf-8"))).decode("ascii")


def unprotect(stored: str) -> str:
    """'dpapi:...' -> plain text ('' stays ''). Raises SecretError if it can't be read on this PC."""
    if not stored:
        return ""
    if not stored.startswith(PREFIX):
        raise SecretError("This saved password isn't in the expected form - type it in again.")
    return _call("CryptUnprotectData", base64.b64decode(stored[len(PREFIX):])).decode("utf-8")


def mask(text: str) -> str:
    """What the app shows instead of the secret: dots, plus the last 4 characters of a long key."""
    if not text:
        return ""
    return "••••" + (text[-4:] if len(text) >= 12 else "")
