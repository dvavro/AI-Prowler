"""
crm_webhooks.py - AI Prowler CRM: lead webhooks (2026-12-09, spec 9.6).

POST /crm-webhook/<provider>/<secret> on AI-Prowler's web server (through the
Cloudflare tunnel, like /sms-webhook). Thumbtack first: new leads, new
messages and new reviews. The secret in the address is made by the CRM
(crm_lead_sources action=webhook) and checked here, so only the site that was
given the address can post. The answer (200) goes back at once; the lead is
brought in right after, through crm_lead_intake.ingest (repeats ignored).

asgi(scope, receive, send) is called by ai_prowler_mcp's routers for any path
starting with /crm-webhook/ - nothing else in the CRM listens on the network.
"""

from __future__ import annotations

import hmac
import json
import logging
import os
import secrets

log = logging.getLogger("crm_webhooks")
PREFIX = "/crm-webhook/"
# provider in the path -> lead source key. 2026-12-10 (spec 9.14.6): Angi (their integrations team posts each lead
# as JSON to this address) and Zapier (one address any Zap can post a lead to; the lead's source key is in the body).
PROVIDERS = {"thumbtack": "thumbtack", "angi": "angi", "zapier": "other"}
MAX_BODY = 256 * 1024


def _db() -> str:
    import crm_schema
    path = os.environ.get("CRM_DB_PATH") or crm_schema.default_db_path()
    crm_schema.apply_crm_schema(path)
    return path


def _meta_key(provider: str) -> str:
    return f"webhook:{provider}:secret"


def secret_for(db: str, provider: str, make: bool = True) -> str:
    """The provider's webhook secret (made the first time)."""
    from crm_db import reading, transaction
    if provider not in PROVIDERS:
        raise ValueError(f"no webhook for '{provider}' (have: {', '.join(PROVIDERS)})")
    with reading(db) as conn:
        r = conn.execute("SELECT value FROM crm_meta WHERE key = ?", (_meta_key(provider),)).fetchone()
    if r or not make:
        return r["value"] if r else ""
    value = secrets.token_urlsafe(24)
    with transaction(db) as conn:
        conn.execute("INSERT INTO crm_meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO NOTHING",
                     (_meta_key(provider), value))
    return secret_for(db, provider, make=False)


def new_secret(db: str, provider: str) -> str:
    """Make a new secret (the old address stops working)."""
    from crm_db import transaction
    with transaction(db) as conn:
        conn.execute("DELETE FROM crm_meta WHERE key = ?", (_meta_key(provider),))
    return secret_for(db, provider)


def path_for(db: str, provider: str) -> str:
    return f"{PREFIX}{provider}/{secret_for(db, provider)}"


# -- reading a provider's event --------------------------------------------------------------

def _pick(d, *paths):
    for p in paths:
        cur = d
        for part in p.split("."):
            cur = cur.get(part) if isinstance(cur, dict) else None
            if cur is None:
                break
        if cur not in (None, "", [], {}):
            return cur
    return None


def thumbtack_event(body: dict) -> tuple[str, str, dict, str | None]:
    """(event_type, external_id, fields, received_at) from a Thumbtack webhook body. Reads the common field names
    (Thumbtack sends JSON with the lead / message / review under 'data'); anything missing is simply left out."""
    kind = str(_pick(body, "eventType", "event_type", "type", "event") or "").lower()
    data = _pick(body, "data", "payload") or body
    event_type = "review" if "review" in kind else "message" if "message" in kind else "lead"
    cust = _pick(data, "customer", "lead.customer", "request.customer") or {}
    first, last = _pick(cust, "firstName", "first_name"), _pick(cust, "lastName", "last_name")
    name = _pick(cust, "name", "displayName") or " ".join(x for x in (first, last) if x) or None
    fields = {
        "name": name,
        "phone": _pick(cust, "phone", "phoneNumber"),
        "email": _pick(cust, "email"),
        "service": _pick(data, "request.category.name", "request.category", "category.name", "category", "request.title",
                         "title", "serviceName"),
        "city": _pick(data, "request.location.city", "location.city", "request.location.zipCode", "location.zipCode",
                      "zipCode"),
        "zip": _pick(data, "request.location.zipCode", "location.zipCode", "zipCode"),
        "message": _pick(data, "request.description", "description", "message.text", "text", "review.text",
                         "message"),
        "rating": _pick(data, "rating", "review.rating"),
        "thread_id": _pick(data, "leadID", "lead_id", "negotiationID", "negotiation_id"),
    }
    ext = _pick(data, "messageID", "message_id", "reviewID", "review_id") if event_type != "lead" else None
    ext = ext or _pick(data, "leadID", "lead_id", "negotiationID", "negotiation_id", "id") or _pick(body, "id")
    when = _pick(data, "createdAt", "created_at", "timestamp") or _pick(body, "createdAt", "timestamp")
    return event_type, str(ext or ""), {k: (str(v) if not isinstance(v, str) else v) for k, v in fields.items()
                                         if v not in (None, "")}, (str(when) if when else None)


def _ci(d) -> dict:
    """The same dict with lower-case keys (no '_' / '-' / spaces), all the way down - Angi and Zapier senders spell
    field names many ways (FirstName, first_name, "First Name")."""
    if isinstance(d, dict):
        return {str(k).lower().replace("_", "").replace("-", "").replace(" ", ""): _ci(v) for k, v in d.items()}
    if isinstance(d, list):
        return [_ci(x) for x in d]
    return d


def _str_fields(fields: dict) -> dict:
    return {k: (str(v) if not isinstance(v, str) else v).strip() for k, v in fields.items()
            if v not in (None, "", [], {}) and not isinstance(v, (dict, list))}


def angi_event(body: dict) -> tuple[str, str, dict, str | None]:
    """(event_type, external_id, fields, received_at) from an Angi / HomeAdvisor lead post (their Lead Integration
    API: one JSON object per new lead). Reads the common field spellings; anything missing is left out."""
    d = _ci(body)
    lead = _pick(d, "lead", "data") or d
    first, last = _pick(lead, "firstname", "customer.firstname"), _pick(lead, "lastname", "customer.lastname")
    name = _pick(lead, "name", "customername", "fullname", "customer.name") or \
        " ".join(str(x) for x in (first, last) if x) or None
    addr = _pick(lead, "address", "postaladdress", "customer.address") or {}
    if not isinstance(addr, dict):
        addr = {"street": addr}
    fields = {
        "name": name,
        "phone": _pick(lead, "primaryphone", "phone", "phonenumber", "customer.phone", "customer.primaryphone"),
        "email": _pick(lead, "email", "emailaddress", "customer.email"),
        "service": _pick(lead, "taskname", "task", "category", "categoryname", "servicename", "service", "project"),
        "message": _pick(lead, "comments", "description", "leaddescription", "interview", "details", "message"),
        "address": _pick(addr, "street", "addressfirstline", "address1", "line1"),
        "city": _pick(addr, "city") or _pick(lead, "city"),
        "zip": _pick(addr, "postalcode", "zip", "zipcode") or _pick(lead, "postalcode", "zip", "zipcode"),
    }
    ext = _pick(lead, "leadid", "leadoid", "srid", "sroid", "id", "requestid") or _pick(d, "id")
    when = _pick(lead, "createdate", "createdat", "leaddate", "timestamp")
    return "lead", str(ext or ""), _str_fields(fields), (str(when) if when else None)


def zapier_event(db: str, body: dict) -> tuple[str, str, dict, str | None, str, float | None]:
    """(event_type, external_id, fields, received_at, source_key, cost) from a Zap's POST. The Zap sends plain fields:
    name (or first_name + last_name), phone, email, service, message, zip, city, address, source (a lead source
    key - unknown keys count as 'other'), cost, id. Bark, Nextdoor, Yelp and Facebook Lead Ads all reach the CRM
    this way."""
    import crm_lead_intake
    d = _ci(body)
    name = _pick(d, "name", "fullname", "customername") or \
        " ".join(str(x) for x in (_pick(d, "firstname"), _pick(d, "lastname")) if x) or None
    fields = {"name": name, "phone": _pick(d, "phone", "phonenumber", "mobile"), "email": _pick(d, "email"),
              "service": _pick(d, "service", "category", "job", "project", "title"),
              "message": _pick(d, "message", "description", "details", "comments", "notes"),
              "zip": _pick(d, "zip", "zipcode", "postalcode"), "city": _pick(d, "city"),
              "address": _pick(d, "address", "street")}
    key = str(_pick(d, "source", "sourcekey", "leadsource") or "").strip().lower()
    have = {s["source_key"] for s in crm_lead_intake.list_sources(db, include_inactive=True)}
    key = key if key in have else "other"
    cost = None
    raw_cost = _pick(d, "cost", "leadcost", "price")
    if raw_cost not in (None, ""):
        try:
            cost = round(float(str(raw_cost).replace("$", "").replace(",", "")), 2)
        except ValueError:
            cost = None
    ext = _pick(d, "id", "leadid", "externalid")
    when = _pick(d, "createdat", "created", "timestamp", "date")
    return "lead", str(ext or ""), _str_fields(fields), (str(when) if when else None), key, cost


def process(db: str, provider: str, body: dict) -> dict:
    import crm_lead_intake
    cost, key = None, PROVIDERS.get(provider)
    if provider == "thumbtack":
        event_type, ext, fields, when = thumbtack_event(body)
    elif provider == "angi":
        event_type, ext, fields, when = angi_event(body)
    elif provider == "zapier":
        event_type, ext, fields, when, key, cost = zapier_event(db, body)
    else:
        raise ValueError(f"no reader for '{provider}'")
    return crm_lead_intake.ingest(db, key, ext, fields, raw=body, received_at=when, event_type=event_type, cost=cost,
                                  actor=f"webhook:{provider}")


def check(db: str, path: str) -> tuple[int, str, str | None]:
    """(status, text, provider) for a request path - 404 for anything not a known provider with the right secret."""
    rest = path[len(PREFIX):] if path.startswith(PREFIX) else ""
    parts = [p for p in rest.split("/") if p]
    if len(parts) != 2 or parts[0] not in PROVIDERS:
        return 404, "Not Found", None
    have = secret_for(db, parts[0], make=False)
    if not have or not hmac.compare_digest(have, parts[1]):
        return 404, "Not Found", None
    return 200, "OK", parts[0]


# -- ASGI ---------------------------------------------------------------------------------------

async def _send(send, status: int, text: str) -> None:
    body = text.encode("utf-8")
    await send({"type": "http.response.start", "status": status,
                "headers": [[b"content-type", b"text/plain; charset=utf-8"], [b"content-length", str(len(body)).encode()]]})
    await send({"type": "http.response.body", "body": body, "more_body": False})


async def asgi(scope, receive, send) -> None:
    if scope.get("type") != "http" or scope.get("method") != "POST":
        await _send(send, 405, "Method Not Allowed")
        return
    chunks, size = [], 0
    while True:
        msg = await receive()
        part = msg.get("body", b"") or b""
        size += len(part)
        if size > MAX_BODY:
            await _send(send, 413, "Too Large")
            return
        chunks.append(part)
        if not msg.get("more_body"):
            break
    try:
        db = _db()
        status, text, provider = check(db, scope.get("path", ""))
    except Exception:  # noqa: BLE001
        log.exception("crm webhook: CRM not ready")
        await _send(send, 503, "Not Ready")
        return
    if status != 200:
        await _send(send, status, text)
        return
    try:
        body = json.loads(b"".join(chunks).decode("utf-8") or "{}")
        if not isinstance(body, dict):
            raise ValueError("not a JSON object")
    except ValueError:
        await _send(send, 400, "Bad Request")
        return
    await _send(send, 200, "OK")                 # answer fast; bring the lead in after
    try:
        # 2026-12-18: on a worker thread - bringing a lead in (matching, auto-reply, follow-ups) must never freeze
        # AI-Prowler's other apps and users while it runs.
        import asyncio
        await asyncio.to_thread(process, db, provider, body)
    except Exception:  # noqa: BLE001 - logged; the raw event is kept by ingest when it got that far
        log.exception("crm webhook: %s event could not be brought in", provider)
