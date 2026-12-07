"""
desk_voice_http.py — the /voice-* webhooks, shared by both routers in ai_prowler_mcp.py
(server mode's _ServerRouterASGI and personal mode's Starlette app), 2026-11-27.

handle(path, params, ...) -> (status, content_type, body_bytes). Plain Python, unit tested.

Every request must carry a valid X-Twilio-Signature made with the account's auth token —
unlike the older SMS webhook, a missing signature is refused too (403), and nothing is saved.
"""
from __future__ import annotations

import logging

import desk_voice as dv
import desk_voicemail as vm

log = logging.getLogger("desk_voice_http")

PATHS = ("/voice-webhook", "/voice-gather", "/voice-dial-done", "/voice-status", "/voice-recording",
         "/voice-recording-done", "/voice-connect-action",
         "/twilio-usage-alert")      # 2026-12-03: the Twilio setup wizard's spending alert (desk_twilio_wizard)
XML = b"text/xml"


def signature_ok(auth_token: str, signature: str, url: str, params: dict) -> bool:
    if not (auth_token and signature):
        return False
    try:
        from sms_inbox import validate_twilio_signature
        return bool(validate_twilio_signature(auth_token, signature, url, params))
    except Exception as e:  # noqa: BLE001
        log.warning("voice: signature check failed to run: %s", e)
        return False


def handle(path: str, params: dict, *, signature: str, url: str, auth_token: str, db: str, edition: str,
           base_url: str = "", business: str = "", team_phones=(), app_off: bool = False) -> tuple:
    st, ct, body = _handle(path, params, signature=signature, url=url, auth_token=auth_token, db=db,
                           edition=edition, base_url=base_url, business=business, team_phones=team_phones,
                           app_off=app_off)
    if ct == XML and body:                     # every spoken reply gets the chosen voice
        try:
            import desk_db
            import desk_voice_settings as vs
            body = vs.apply_voice(body.decode("utf-8"), desk_db.get_settings(db)).encode("utf-8")
        except Exception as e:  # noqa: BLE001 — the default voice is better than silence
            log.warning("voice: couldn't apply the chosen voice: %s", e)
    return st, ct, body


def _handle(path: str, params: dict, *, signature: str, url: str, auth_token: str, db: str, edition: str,
            base_url: str = "", business: str = "", team_phones=(), app_off: bool = False) -> tuple:
    if path not in PATHS:
        return 404, b"text/plain", b"Not Found"
    if not signature_ok(auth_token, signature, url, params):
        log.warning("voice: refused %s — missing or bad Twilio signature", path)
        return 403, b"text/plain", b"Forbidden"
    try:
        if path == "/twilio-usage-alert":
            import desk_twilio_wizard as tw
            tw.on_usage_alert(params, notify=lambda subject, text: tw.notify_owner(db, subject, text))
            return 204, b"text/plain", b""
        if app_off and path == "/voice-webhook":
            return 200, XML, dv._doc(dv._say("Sorry, this line isn't taking calls right now."), "<Hangup/>").encode()
        if path == "/voice-webhook":
            body = dv.incoming(db, params, edition=edition, base_url=base_url, business=business,
                               team_phones=team_phones)
        elif path == "/voice-gather":
            body = dv.gathered(db, params, edition=edition, base_url=base_url, business=business)
        elif path == "/voice-dial-done":
            body = dv.dial_done(db, params, edition=edition, base_url=base_url)
        elif path == "/voice-status":
            dv.status(db, params, edition=edition)
            return 204, b"text/plain", b""
        elif path == "/voice-recording":
            vm.on_recording(db, params, edition=edition, base_url=base_url, business=business)
            return 204, b"text/plain", b""
        elif path == "/voice-recording-done":
            body = vm.done_for(db, params)
        else:  # /voice-connect-action
            import desk_voice_relay as relay
            body = relay.connect_action(db, params)
        return 200, XML, body.encode("utf-8")
    except Exception as e:  # noqa: BLE001 — a caller must never hear silence
        log.exception("voice: %s failed: %s", path, e)
        return 200, XML, dv._doc(dv._say("Sorry, something went wrong. Please call back or text us."),
                                 "<Hangup/>").encode()
