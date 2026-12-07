"""Example pictures for price book material items and trade choices (2026-11-30, David).

"It would be great for showing the type of shutter or window": a picture can belong to
  - a price book item (any kind since 2026-12-04; materials only before)   ref "price:<price_key>"
  - a choice of a trade's question       ref "choice:<module>/<question>/<column>/<value>"
    (a list question's column, e.g. windows_doors/openings/style/casement; for a plain choice question the column is
    the question again: <module>/<question>/<question>/<value>)

Which picture shows: the company's own upload (table item_pictures, migration 32) first, else the trade's built-in
drawing (the manifest's choice `picture` / `price_pictures`, a file in the module's pictures/ folder), else none.

Uploads are JPEG, PNG or WebP only (never SVG - a script could hide in one), at most MAX_BYTES; the browser shrinks
photos to 800 px before sending. Adding or removing a picture is for the Price Book's roles (owner, manager, staff); seeing
them is for anyone signed in to the company (the quote shows them to the customer).
"""
from __future__ import annotations

import base64
import re
from datetime import datetime, timezone
from pathlib import Path

from estimator.errors import InvalidInput, NotFound, PermissionDenied

MAX_BYTES = 600_000          # sent as base64 in a JSON body, which the web API caps at 1 MB
UPLOAD_TYPES = {"image/jpeg": b"\xff\xd8\xff", "image/png": b"\x89PNG", "image/webp": b"RIFF"}
BUILTIN_TYPES = {".svg": "image/svg+xml", ".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg"}
EDIT_ROLES = ("owner", "manager", "staff")
API_URL = "/estimator-api/pictures"
_REF = re.compile(r"^(price:[A-Za-z0-9_.-]{1,80}|choice:[a-z0-9_]{1,64}/[a-z0-9_]{1,64}/[a-z0-9_]{1,64}/[A-Za-z0-9_.-]{1,64})$")


def _registry(registry=None):
    from estimator.modules import get_registry
    return registry or get_registry()


def price_ref(price_key: str) -> str:
    return f"price:{price_key}"


def choice_ref(module_id: str, question: str, column: str, value: str) -> str:
    return f"choice:{module_id}/{question}/{column}/{value}"


def _choice_holder(mod, question: str, column: str):
    """The question or list column that holds the choices, or None."""
    q = next((x for x in mod.questions if x.id == question), None)
    if q is None:
        return None
    if q.type == "list":
        return next((c for c in q.columns if c.id == column and c.type == "choice"), None)
    return q if q.type == "choice" and column == question else None


def _builtin(mod, name: str | None) -> Path | None:
    if not name:
        return None
    p = mod.folder / "pictures" / name
    return p if p.is_file() else None


def check_ref(conn, company_id: str, ref: str, registry=None) -> dict:
    """What a ref names, or InvalidInput: {"kind", "module", "builtin" (Path|None), "label"}."""
    if not isinstance(ref, str) or not _REF.match(ref):
        raise InvalidInput("that isn't a picture reference (price:<key> or choice:<trade>/<question>/<column>/<value>)",
                           field="ref")
    reg = _registry(registry)
    if ref.startswith("price:"):
        key = ref[len("price:"):]
        from estimator.pricing.price_book import get_price
        price = get_price(conn, company_id, key)
        owner = next((m for m in reg.list() if key in m.sample_prices), None)
        kind = price.kind if price is not None else (owner.sample_prices[key].kind if owner else None)
        if kind is None:
            raise NotFound(f"there's no price book item '{key}'", price_key=key)
        # 2026-12-04 (David: "allow pictures for the price book"): any price book item, not only materials
        desc = price.description if price is not None else owner.sample_prices[key].description
        return {"kind": "price", "module": owner, "label": desc,
                "builtin": _builtin(owner, owner.price_pictures.get(key)) if owner else None}
    mid, qid, col, value = ref[len("choice:"):].split("/")
    mod = reg.modules.get(mid)
    holder = _choice_holder(mod, qid, col) if mod else None
    choice = next((c for c in holder.choices if c["value"] == value), None) if holder else None
    if choice is None:
        raise NotFound(f"there's no choice '{value}' for {mid} {qid} {col}", ref=ref)
    return {"kind": "choice", "module": mod, "label": choice["label"], "builtin": _builtin(mod, choice.get("picture"))}


def _row(conn, company_id: str, ref: str):
    return conn.execute("SELECT mime, data, uploaded_at FROM item_pictures WHERE company_id = ? AND ref = ?",
                        (company_id, ref)).fetchone()


def uploaded_refs(conn, company_id: str) -> dict:
    """{ref: uploaded_at} for every picture the company added."""
    return {r["ref"]: r["uploaded_at"] for r in
            conn.execute("SELECT ref, uploaded_at FROM item_pictures WHERE company_id = ?", (company_id,))}


def get(conn, company_id: str, ref: str, registry=None) -> tuple[str, bytes, str]:
    """(mime, bytes, source) - source is "yours" or "built-in". NotFound when there's no picture."""
    info = check_ref(conn, company_id, ref, registry)
    row = _row(conn, company_id, ref)
    if row is not None:
        return row["mime"], bytes(row["data"]), "yours"
    if info["builtin"] is not None:
        return BUILTIN_TYPES[info["builtin"].suffix.lower()], info["builtin"].read_bytes(), "built-in"
    raise NotFound("there's no picture for this yet", ref=ref)


def url(ref: str, version: str = "") -> str:
    from urllib.parse import quote
    return f"{API_URL}?ref={quote(ref, safe=':/')}" + (f"&v={quote(version)}" if version else "")


def picture_info(ref: str, builtin: Path | None, uploads: dict) -> dict | None:
    """The page's view of one picture: {url, source} or None."""
    if ref in uploads:
        return {"url": url(ref, uploads[ref]), "source": "yours"}
    if builtin is not None:
        return {"url": url(ref, "b"), "source": "built-in"}
    return None


def _decode(image: str) -> tuple[str, bytes]:
    m = re.match(r"^data:(image/[a-z+]+);base64,(.+)$", (image or "").strip(), re.S)
    if not m:
        raise InvalidInput("send the picture as a JPEG, PNG or WebP data URL", field="image")
    mime = m.group(1)
    if mime not in UPLOAD_TYPES:
        raise InvalidInput("the picture must be a JPEG, PNG or WebP", field="image")
    try:
        data = base64.b64decode(m.group(2), validate=True)
    except ValueError:
        raise InvalidInput("the picture couldn't be read", field="image") from None
    if not data.startswith(UPLOAD_TYPES[mime]) or (mime == "image/webp" and data[8:12] != b"WEBP"):
        raise InvalidInput("that file isn't the picture type it says it is", field="image")
    if len(data) > MAX_BYTES:
        raise InvalidInput(f"the picture is too big (at most {MAX_BYTES // 1000} KB)", field="image")
    return mime, data


def _can_edit(ctx) -> None:
    if ctx.role not in EDIT_ROLES:
        raise PermissionDenied("only the owner and estimators can add or remove pictures", role=ctx.role)


def save(conn, ctx, ref: str, image: str, registry=None) -> dict:
    """Add or replace the company's picture for a material item or a choice."""
    _can_edit(ctx)
    info = check_ref(conn, ctx.company_id, ref, registry)
    mime, data = _decode(image)
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    from estimator.estimating.service import transaction
    with transaction(conn):
        conn.execute("INSERT INTO item_pictures (company_id, ref, mime, data, uploaded_by, uploaded_at) VALUES (?,?,?,?,?,?)"
                     " ON CONFLICT (company_id, ref) DO UPDATE SET mime = excluded.mime, data = excluded.data,"
                     " uploaded_by = excluded.uploaded_by, uploaded_at = excluded.uploaded_at",
                     (ctx.company_id, ref, mime, data, ctx.actor, now))
    return {"ok": True, "ref": ref, "label": info["label"], "picture": {"url": url(ref, now), "source": "yours"},
            "message": f"Picture saved for {info['label']}."}


def remove(conn, ctx, ref: str, registry=None) -> dict:
    """Take the company's picture off; the built-in drawing (if any) shows again."""
    _can_edit(ctx)
    info = check_ref(conn, ctx.company_id, ref, registry)
    from estimator.estimating.service import transaction
    with transaction(conn):
        n = conn.execute("DELETE FROM item_pictures WHERE company_id = ? AND ref = ?", (ctx.company_id, ref)).rowcount
    if not n:
        raise NotFound("there's no picture of yours to remove here", ref=ref)
    back = picture_info(ref, info["builtin"], {})
    return {"ok": True, "ref": ref, "picture": back,
            "message": f"Picture removed from {info['label']}" + (" - the built-in drawing shows again." if back else ".")}


# ------------------------------------------------------------------ what pages and quotes show

def add_to_questions(conn, company_id: str, mod, payload: dict) -> dict:
    """Put each choice's picture ({url, source}) and its ref on a questions payload (est_quick_questions shape)."""
    uploads = uploaded_refs(conn, company_id)
    for qd in payload.get("questions") or []:
        q = next((x for x in mod.questions if x.id == qd["id"]), None)
        if q is None:
            continue
        holders = [(q, qd, q.id)] if q.type == "choice" else []
        if q.type == "list":
            holders = [(c, cd, c.id) for c, cd in zip(q.columns, qd.get("columns") or []) if c.type == "choice"]
        for holder, hd, col in holders:
            for ch, chd in zip(holder.choices, hd.get("choices") or []):
                ref = choice_ref(mod.id, q.id, col, ch["value"])
                chd["picture_ref"] = ref
                pic = picture_info(ref, _builtin(mod, ch.get("picture")), uploads)
                if pic:
                    chd["picture"] = pic
            hd["pictures"] = any(c.get("picture") for c in hd.get("choices") or [])
    return payload


def add_to_prices(conn, company_id: str, prices: list[dict], registry=None) -> list[dict]:
    """Put picture info on each price book row (every kind since 2026-12-04): picture_ref, and picture ({url, source})
    when there is one."""
    reg = _registry(registry)
    uploads = uploaded_refs(conn, company_id)
    owners = {}
    for m in reg.list():
        for k in m.sample_prices:
            owners.setdefault(k, m)
    for p in prices:
        key = p.get("price_key") or p.get("key")
        if not key:
            continue
        ref = price_ref(key)
        p["picture_ref"] = ref
        m = owners.get(key)
        pic = picture_info(ref, _builtin(m, m.price_pictures.get(key)) if m else None, uploads)
        if pic:
            p["picture"] = pic
    return prices


def choice_lists(mod) -> list[dict]:
    """The trade's choices that can take a picture, grouped for the Price Book: [{question, column, label, choices}]."""
    out = []
    for q in mod.questions:
        holders = [(q, q.id, q.label)] if q.type == "choice" else \
            [(c, c.id, f"{q.label}: {c.label}") for c in q.columns if c.type == "choice"] if q.type == "list" else []
        for holder, col, label in holders:
            if q.type == "choice" and not any(c.get("picture") for c in holder.choices):
                continue                                    # plain choice questions only when the trade drew them
            out.append({"question": q.id, "column": col, "label": label,
                        "choices": [{"value": c["value"], "label": c["label"], "ref": choice_ref(mod.id, q.id, col, c["value"]),
                                     "builtin": bool(c.get("picture"))} for c in holder.choices]})
    return out


def line_ref(conn, company_id: str, mod, line: dict, answers: dict | None, uploads: dict | None = None) -> str | None:
    """Which picture a quote line shows, or None. Material lines only: the price item's own upload, else the picture
    of the row's choice (a list line: the row's first choice column that has pictures - window style, shutter type),
    else the price item's built-in drawing. Since 2026-12-04 any line whose price item has the company's own picture
    shows it (equipment, a dumpster...): the company chose to add it."""
    if mod is None:
        return None
    uploads = uploaded_refs(conn, company_id) if uploads is None else uploads
    key = line.get("price_key")
    pref = price_ref(key) if key else None
    if pref and pref in uploads:
        return pref
    if line.get("kind") != "material":
        return None
    calc = line.get("calc") or {}
    per_row, row = calc.get("per_row"), calc.get("row")
    if per_row and row and not calc.get("override"):
        q = next((x for x in mod.questions if x.id == per_row and x.type == "list"), None)
        rows = (answers or {}).get(per_row) or []
        if q is not None and 0 < int(row) <= len(rows):
            r = rows[int(row) - 1]
            for c in q.columns:
                if c.type != "choice":
                    continue
                refs = {ch["value"]: choice_ref(mod.id, q.id, c.id, ch["value"]) for ch in c.choices}
                has_any = any(ch.get("picture") for ch in c.choices) or any(x in uploads for x in refs.values())
                if not has_any:
                    continue
                v = r.get(c.id)
                ch = next((x for x in c.choices if x["value"] == v), None)
                if ch is not None and (refs[v] in uploads or ch.get("picture")):
                    return refs[v]
                break
    if key and mod.price_pictures.get(key):
        return pref
    return None


def data_uri(conn, company_id: str, ref: str, registry=None) -> str | None:
    try:
        mime, data, _ = get(conn, company_id, ref, registry)
    except (NotFound, InvalidInput):
        return None
    return f"data:{mime};base64," + base64.b64encode(data).decode("ascii")
