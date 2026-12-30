"""The pictures of a job, kept with its estimate (2026-12-28, the owner: "we should have that file stay with the estimate for viewing").

A photo, a pasted screenshot or the satellite map, and a second copy with what was highlighted on it. They're in estimator.db, so the automatic
backups have them, a new version of the estimate gets them, and they go along when a project is sent to the server (project_sync.py).
marks: what was highlighted, as the page drew it, so it can be changed later. info: where the picture is from and what was measured on it.
"""
from __future__ import annotations

import base64
import io
import json
import re
from datetime import datetime, timezone

from estimator.context import RequestContext
from estimator.errors import InvalidInput, NotAvailable, NotFound, PermissionDenied

MAX_PICTURES = 20                      # on one estimate
MAX_BYTES = 5 * 1024 * 1024            # as sent
MAX_PX, QUALITY = 1600, 88
MAX_JSON = 200_000
SOURCES = ("photo", "screenshot", "satellite")
B64 = "base64:"                        # how a picture travels in a project file


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def jpeg(image, field: str = "image") -> bytes:
    """A picture from the page (a data: URL), checked to be a real one."""
    m = re.match(r"^data:image/(png|jpe?g|webp|gif|bmp);base64,([A-Za-z0-9+/=\s]+)$", str(image or ""))
    if not m:
        raise InvalidInput("that isn't a picture (PNG, JPG or WebP)", field=field)
    try:
        from PIL import Image
    except ImportError:                                             # pragma: no cover - Pillow ships with AI-Prowler
        raise NotAvailable("pictures can't be read on this PC (Pillow is missing)") from None
    raw = base64.b64decode(m.group(2), validate=False)
    if len(raw) > MAX_BYTES:
        raise InvalidInput(f"the picture is over {MAX_BYTES // (1024 * 1024)} MB", field=field)
    try:
        with Image.open(io.BytesIO(raw)) as im:
            im.load()
            if im.format == "JPEG" and im.mode == "RGB" and max(im.size) <= MAX_PX:
                return raw                                           # as it came: no second loss of sharpness
            im = im.convert("RGB")
            im.thumbnail((MAX_PX, MAX_PX))
            out = io.BytesIO()
            im.save(out, "JPEG", quality=QUALITY)
            return out.getvalue()
    except Exception:  # noqa: BLE001 - not a picture Pillow can open
        raise InvalidInput("the picture couldn't be read", field=field) from None


def _json(value, field: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, (dict, list)):
        raise InvalidInput(f"{field} isn't usable", field=field)
    text = json.dumps(value)
    if len(text) > MAX_JSON:
        raise InvalidInput("there's too much drawn on this picture. Use another picture for the rest", field=field)
    return text


def _load(value):
    try:
        return json.loads(value) if value else None
    except ValueError:
        return None


def _may_edit(ctx: RequestContext) -> None:
    from estimator.estimating import service
    if ctx.role not in service.QUICK_ROLES:
        raise PermissionDenied("your role can't change an estimate's pictures", role=ctx.role)


def _estimate(conn, ctx, estimate_id: int) -> int:
    from estimator.estimating import service
    return int(service._load_row(conn, ctx, int(estimate_id))["id"])          # NotFound unless it's this company's


def _out(r) -> dict:
    return {"id": r["id"], "estimate_id": r["estimate_id"], "name": r["name"], "source": r["source"], "has_marked": bool(r["has_marked"]),
            "marks": _load(r["marks_json"]), "info": _load(r["info_json"]) or {}, "created_by": r["created_by"], "created_at": r["created_at"],
            "version": r["updated_at"]}


_COLS = ("id, estimate_id, name, source, marked IS NOT NULL AS has_marked, marks_json, info_json, created_by, created_at, updated_at")


def listing(conn, ctx: RequestContext, estimate_id: int) -> list[dict]:
    eid = _estimate(conn, ctx, estimate_id)
    return [_out(r) for r in conn.execute(f"SELECT {_COLS} FROM job_pictures WHERE company_id = ? AND estimate_id = ? ORDER BY id",
                                          (ctx.company_id, eid))]


def estimates_of_job(conn, ctx: RequestContext, job_id: str, quote: str = "") -> list[int]:
    """The estimate a job in the Jobs app came from (2026-12-29, the owner: the crew sees the marked-up maps there). By the job's
    number, or by the quote its notes name: the next visits of a repeating job, and one-time work split off, have numbers of their own."""
    job, quote = str(job_id or "").strip(), str(quote or "").strip().upper()
    ids = {r[0] for r in conn.execute("SELECT id FROM estimates WHERE company_id = ? AND job_id = ? UNION SELECT estimate_id FROM bids WHERE company_id = ?"
                                      " AND (job_id = ? OR (number = ? AND job_id IS NOT NULL))", (ctx.company_id, job, ctx.company_id, job, quote))} if job else set()
    return sorted(ids)


def for_job(conn, ctx: RequestContext, job_id: str, quote: str = "") -> list[dict]:
    return [p for eid in estimates_of_job(conn, ctx, job_id, quote) for p in listing(conn, ctx, eid)]


def one(conn, ctx, estimate_id: int, picture_id: int) -> dict:
    r = conn.execute(f"SELECT {_COLS} FROM job_pictures WHERE id = ? AND company_id = ? AND estimate_id = ?",
                     (int(picture_id), ctx.company_id, _estimate(conn, ctx, estimate_id))).fetchone()
    if r is None:
        raise NotFound("that picture isn't there any more")
    return _out(r)


def data(conn, ctx, estimate_id: int, picture_id: int, marked: bool = False) -> bytes:
    """The picture itself; marked: with what was highlighted, or as it is when nothing was."""
    r = conn.execute("SELECT picture, marked FROM job_pictures WHERE id = ? AND company_id = ? AND estimate_id = ?",
                     (int(picture_id), ctx.company_id, _estimate(conn, ctx, estimate_id))).fetchone()
    if r is None:
        raise NotFound("that picture isn't there any more")
    return bytes(r["marked"] if marked and r["marked"] is not None else r["picture"])


def add(conn, ctx, estimate_id: int, image, *, name: str = "", source: str = "photo", info=None) -> dict:
    from estimator.estimating import service
    _may_edit(ctx)
    eid = _estimate(conn, ctx, estimate_id)
    pic = jpeg(image)
    n = conn.execute("SELECT COUNT(*) FROM job_pictures WHERE company_id = ? AND estimate_id = ?", (ctx.company_id, eid)).fetchone()[0]
    if n >= MAX_PICTURES:
        raise InvalidInput(f"an estimate keeps up to {MAX_PICTURES} pictures. Remove one first", field="image")
    name = " ".join(str(name or "").split())[:120] or "Picture"
    now = _now()
    with service.transaction(conn):
        pid = conn.execute("INSERT INTO job_pictures (company_id, estimate_id, name, source, picture, info_json, created_by, created_at, updated_at)"
                           " VALUES (?,?,?,?,?,?,?,?,?)",
                           (ctx.company_id, eid, name, source if source in SOURCES else "photo", pic, _json(info, "info"), ctx.actor, now, now)).lastrowid
        service._log(conn, ctx, eid, "picture_added", {"picture_id": pid, "name": name})
    return one(conn, ctx, eid, pid)


SAME = object()


def mark(conn, ctx, estimate_id: int, picture_id: int, *, image=None, marked=SAME, marks=None, info=None) -> dict:
    """What was highlighted on a picture. marked None: nothing any more; left out: as it was. image: the picture itself is another one now
    (the map was moved); it comes on its own, before its highlights, so those must not be lost if the second one doesn't get here."""
    from estimator.estimating import service
    _may_edit(ctx)
    was = one(conn, ctx, estimate_id, picture_id)
    sets = {} if marked is SAME else {"marked": jpeg(marked, "marked") if marked else None, "marks_json": _json(marks, "marks") if marked else None}
    sets |= {"info_json": _json(info, "info") if info is not None else json.dumps(was["info"]),
            "updated_at": datetime.now(timezone.utc).isoformat(timespec="milliseconds")}
    if image:
        sets["picture"] = jpeg(image)
    with service.transaction(conn):
        conn.execute(f"UPDATE job_pictures SET {', '.join(k + ' = ?' for k in sets)} WHERE id = ? AND company_id = ?",
                     [*sets.values(), was["id"], ctx.company_id])
        service._log(conn, ctx, was["estimate_id"], "picture_marked", {"picture_id": was["id"], "name": was["name"]})
    return one(conn, ctx, estimate_id, picture_id)


def remove(conn, ctx, estimate_id: int, picture_id: int) -> dict:
    from estimator.estimating import service
    _may_edit(ctx)
    was = one(conn, ctx, estimate_id, picture_id)
    with service.transaction(conn):
        conn.execute("DELETE FROM job_pictures WHERE id = ? AND company_id = ?", (was["id"], ctx.company_id))
        service._log(conn, ctx, was["estimate_id"], "picture_removed", {"picture_id": was["id"], "name": was["name"]})
    return {"id": was["id"], "name": was["name"]}


MOST_IN_QUOTE = 12
IN_QUOTE = "quote_pictures"


def chosen(conn, ctx, estimate_id: int) -> list[int]:
    """The pictures that go in this estimate's quotes: ticked by a person (2026-12-29). None until then, since the customer sees them."""
    r = conn.execute("SELECT after_json FROM estimate_events WHERE company_id = ? AND estimate_id = ? AND action = ? ORDER BY id DESC LIMIT 1",
                     (ctx.company_id, int(estimate_id), IN_QUOTE)).fetchone()
    pics = listing(conn, ctx, estimate_id)
    if r:
        want = (_load(r["after_json"]) or {}).get("ids") or []
        return [p["id"] for p in pics if p["id"] in want]
    # a project received from another PC comes without its history: the ones its quote shows (their numbers are others here)
    b = conn.execute("SELECT snapshot_json FROM bids WHERE company_id = ? AND estimate_id = ? AND status != 'void' ORDER BY version DESC LIMIT 1",
                     (ctx.company_id, int(estimate_id))).fetchone()
    shown = {(p["name"], p["version"]) for p in (_load(b["snapshot_json"]) or {}).get("job_pictures") or []} if b else set()
    return [p["id"] for p in pics if (p["name"], p["version"]) in shown]


def choose(conn, ctx, estimate_id: int, which) -> list[int]:
    """which: the ids, "all" or "none"."""
    from estimator.estimating import service
    _may_edit(ctx)
    have = [p["id"] for p in listing(conn, ctx, estimate_id)]
    if isinstance(which, str):
        word = which.strip().lower()
        if word in ("all", "none"):
            which = have if word == "all" else []
        else:
            which = [w for w in re.split(r"[\s,]+", word) if w]
    try:
        ids = {int(x) for x in which}
    except (TypeError, ValueError):
        raise InvalidInput('pictures are their numbers, or "all" or "none"', field="pictures") from None
    if ids - set(have):
        raise InvalidInput("one of those pictures isn't there any more", field="pictures")
    if len(ids) > MOST_IN_QUOTE:
        raise InvalidInput(f"a quote shows up to {MOST_IN_QUOTE} pictures. Untick one first", field="pictures")
    ids = [i for i in have if i in ids]
    if ids != chosen(conn, ctx, estimate_id):
        with service.transaction(conn):
            service._log(conn, ctx, int(estimate_id), IN_QUOTE, {"ids": ids})
    return ids


def for_quote(conn, ctx, estimate_id: int) -> list[dict]:
    """The ticked pictures as the quote keeps them: made smaller, with what's highlighted. Changing a picture later doesn't change a quote."""
    from PIL import Image
    ids, out = chosen(conn, ctx, estimate_id), []
    for p in listing(conn, ctx, estimate_id):
        if p["id"] not in ids:
            continue
        with Image.open(io.BytesIO(data(conn, ctx, estimate_id, p["id"], marked=True))) as im:
            im = im.convert("RGB")
            im.thumbnail((1200, 1200))
            buf = io.BytesIO()
            im.save(buf, "JPEG", quality=80)
        out.append({"id": p["id"], "version": p["version"], "name": p["name"], "marked": p["has_marked"],
                    "uri": "data:image/jpeg;base64," + base64.b64encode(buf.getvalue()).decode("ascii")})
    return out


def copy_choice(conn, ctx, from_estimate: int, to_estimate: int) -> None:
    """A new version's quote shows the same ones (inside the caller's transaction, after copy())."""
    from estimator.estimating import service
    ids = chosen(conn, ctx, from_estimate)
    if ids:
        there = [p["id"] for p in listing(conn, ctx, to_estimate)]
        pairs = zip((p["id"] for p in listing(conn, ctx, from_estimate)), there)
        service._log(conn, ctx, int(to_estimate), IN_QUOTE, {"ids": [b for a, b in pairs if a in ids]})


def copy(conn, from_estimate: int, to_estimate: int) -> None:
    """A new version of the estimate has the same pictures (inside the caller's transaction)."""
    cols = "company_id, name, source, picture, marked, marks_json, info_json, created_by, created_at, updated_at"
    conn.execute(f"INSERT INTO job_pictures (estimate_id, {cols}) SELECT ?, {cols} FROM job_pictures WHERE estimate_id = ? ORDER BY id",
                 (int(to_estimate), int(from_estimate)))


# ---- in a project file (JSON), the pictures are text
def packed(rows: list[dict]) -> list[dict]:
    return [{k: B64 + base64.b64encode(v).decode("ascii") if isinstance(v, bytes) else v for k, v in r.items()} for r in rows]


def unpacked(value):
    return base64.b64decode(value[len(B64):]) if isinstance(value, str) and value.startswith(B64) else value
