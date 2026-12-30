"""The Estimator Web App's JSON API and static files - plain Python, no web framework.

route(Request) -> Response. The HTTP host (estimator/api/server.py, or later
AI-Prowler's own middleware) only turns bytes into a Request and a Response back
into bytes, so every path, permission and error case here is unit tested
directly, the same way as the Service Desk's desk_http.route().

Every API call goes through the SAME service layer the MCP tools use
(estimator.estimating.service, .setup ...) with a RequestContext that names the
user, so the web app, chat and API-key agents follow one set of rules.

API (all JSON; /estimator-api/...):
  GET  /health                      no login: app is up, version, mode
  POST /auth/login                  {username, password} -> session cookie (+ token for the PWA)
  POST /auth/logout
  GET  /me                          who I am, my role, permissions and left menu
  GET  /dashboard                   counts by status, recent estimates, setup checklist
  GET  /estimates?status=&limit=    list
  POST /estimates                   {title, customer_id, address, due_date}
  GET  /estimates/<id>              one estimate (margins hidden for roles that can't see them)
  GET  /estimates/<id>/events       audit trail
  GET  /updates?since=<cursor>      live-update polling
  GET  /events                      server-sent events (streamed by the host; see server.py)
Sprint 2 (Coder 2):
  GET  /estimates/<id>/project      project page: estimate, per-trade subtotals and run (est_project_status), plan sets
  GET  /estimates/<id>/plans        plan sets on the estimate (plan_status estimate_id=...)
  POST /estimates/<id>/plans/stage?name=<file>[&supersedes=<plan set>]
                                    raw file body (streamed to disk, up to 300 MB); checked with plan_upload's
                                    checks and NOT attached yet: returns stage_id + what will be attached
  POST /estimates/<id>/plans/attach {stage_id, supersedes_plan_set_id} -> plan_upload confirm=true
  POST /sync/receive[?replace=1]     a project bundle sent from a PC (project_sync.py; streamed, up to 500 MB):
                                     new estimate the first time, updated in place after (kept beside a server copy
                                     changed since, unless replace=1)
  GET  /sync/received               projects this server has received from PCs
  DELETE /estimates/<id>/plans/stage/<stage_id>   cancel a staged upload
  GET  /modules?path=quick          trade/service modules (est_list_modules)
  GET  /modules/<id>/questions      intake questions (est_quick_questions)
  POST /quick                       {module_id, answers, title?, address?, due_date?, customer_id?}
                                    or {estimate_id, rev, module_id, answers}: price it (est_quick_answer),
                                    creating the project first when there's no estimate_id
Sprint 3 (Coder 2), owner and estimator only:
  GET  /price-book?module_id=&samples_only=1     prices, yours or sample (pricebook_get)
  POST /price-book {prices: {key: "dollars"}, effective_date?, confirm?}     (pricebook_update; asks first)
  POST /price-book/import {csv_text, mapping?, add_new?, effective_date?, confirm?}   (pricebook_import; asks first)
Sprint 4 (Coder 2):
  GET  /jobs?mine=1&done=1          Jobs board (est_jobs_board)
  POST /jobs {request?, module_id?, answers?, address?, customer?}   start a job (est_director_start)
  GET  /jobs/<id>                   one job: next step, steps, estimate, latest bid (est_job_status)
  POST /jobs/<id>/next {answers?, approve?, confirm_sample_prices?, checklist_done?, reviewed?, customer?,
                        send?, send_to?, outcome?, convert?, service_date?, scenarios?, choose_scenario?,
                        scenario_module?, rev?, confirm?}   (est_director_next;
                        send and convert ask first: they need confirm=true)
  POST /quick (no estimate_id) now starts a quick-quote Director job, so the quote shows on the Jobs board
  POST /director/intake {request, has_plans?, customer?, address?, due_date?, module_id?, preview?, assembly_key?}
                                    the Dashboard's "Start a new quote or estimate": starts the right job, returns route
  POST /estimates/<id>/archive|restore|delete {confirm?, title?}   owner: hide / bring back / delete a project and its
                                    revisions (asks first; delete needs the name typed and refuses a quoted project)
    POST /estimates/<id>/edit {title?, address?, customer_id?, due_date?}   owner, manager, staff: fix the
                                      project's name or address in place (lines, totals, status untouched; no ask-first)
  POST /estimates/<id>/director     the project's Director job (made the first time; project lane) and its next step
                                    (2026-11-12: every project gets one; POST /estimates makes it straight away)
  Bids (owner, manager, staff - the bid_send roles): GET /bids?status=&estimate_id=, GET /bids/<id> (bid_preview),
       GET /bids/<id>/file?kind=html|pdf, POST /bids/<id>/send {to?, message?, confirm?} (asks first),
       POST /bids/<id>/status {status}, POST /bids/<id>/convert {customer?, service_date?, confirm?} (asks first)
     GET /prowler-customers?q=&limit=   AI-Prowler's customers (read only), to pick one when a quote becomes a job;
     customer {customer_id} uses that customer, {first_name, last_name, company, customer_type, ...} makes a new one
  GET  /help/guides?q=&screen=      how-to guides; GET /help/guides/<id> one guide
Sprint 5 (Coder 2), Plans screen (owner, manager, staff, field; changes by owner, manager and staff):
  GET  /plans                       every plan set on the company's projects
  GET  /plan-sets/<id>              status and sheets (plan_status, plan_get_sheets)
  POST /plan-sets/<id>/process {confirm?}   read it with the plan engine (plan_process; asks first)
  POST /plan-sets/<id>/remove {confirm?}    remove the plan set and everything from it (asks first)
  POST /sheets/<id>/remove {confirm?}       remove one sheet and everything from it (asks first)
  GET  /sheets/<id>                 the sheet with its paper size, and its viewports (plan_get_viewports)
  GET  /sheets/<id>/image           the rendered sheet (plan_get_sheet_image)
  POST /viewports/<id>/scale {scale_note, scale_note_v? | scale_ratio | calibration: {p1, p2, distance, axis?: h|v}, confirm?}
                                     (plan_set_scale; scale_note_v or axis: a profile's own vertical scale)
Sprint 6-7 (Coder 2):
  GET  /sheets/<id> also returns found (what the plan engine found, by kind) and tiles (zoom levels for the viewer)
  GET  /sheets/<id>/objects?kind=   drawing objects with their shapes and layer group (plan_get_objects), up to 5,000
  GET  /sheets/<id>/tiles/<level>/<x>/<y>.png   one 512 px viewer tile (plan_engine/tiles.py)
Sprint 9 (Coder 2):
  GET  /plan-sets/<id>/schedules?type=   schedules read from the plans, rows linked to plan tags (plan_get_schedules)
  GET  /plan-sets/<id>/legends           legends and the symbol dictionary (plan_get_legends)
  POST /schedule-rows/<id> {mark?, fields?, confirm?}   correct a row read from the plans (plan_update_schedule_row; asks)
Sprint 10 (Coder 2):
  GET  /plan-sets/<id>/symbols?type=&sheet=&room=&status=&min=&review=   symbols found from the legend, with counts by
                                         type, sheet and room (symbol_detections_list)
Sprint 11 (Coder 2): Reviews, Symbol Library and Agents screens - see estimator/api/symbols_api.py:
  GET /symbol-reviews, POST /symbol-detections/review|similar, GET /symbol-detections/<id>/crop.png,
  GET /symbol-library, POST /symbol-library/define|import, GET /symbol-library/export, GET /agents,
  POST /agents/<module_id>, GET /runs/<id>, POST /runs, POST /runner-tasks/<id>/retry (writes ask first)
Sprint 12 (Coder 2): Plan quantities - see estimator/api/quantities_api.py: GET /estimates/<id>/quantities?height=&proposed=
  (the shared wall-and-room model and each trade's answers from it; read only)
Sprint 13 (Coder 2): reviews on a phone - see estimator/api/mobile_api.py: GET /mobile/reviews,
  GET /mobile/symbols/<id>/view.png, GET /mobile/measurements/<id>/view.png
  Blueprint Review (Takeoffs screen: owner, manager, staff): see estimator/api/takeoff_api.py -
  GET /takeoffs, GET /estimates/<id>/takeoff, POST /estimates/<id>/measurements[/propose], GET /measurements/<id>,
  POST /measurements/approve, POST /measurements/<id>/edit|reject|suggest (takeoff_* tools; writes ask first)
Sprint 17 (Coder 2): Reports and the plan revision overlay - see estimator/api/reports_api.py (GET /reports/summary,
  /reports/takeoff/<id>, /reports/actuals, POST /reports/export, GET /reports/files/<name>, GET|POST /reports/revisions,
  GET /reports/revisions/<id>); Settings (owner) - see estimator/api/settings_api.py (GET /settings, POST
  /settings/<section>, POST /settings/backup, GET /settings/audit); the full Price Book: POST /price-book/import/preview
  (columns and the guessed mapping), GET /price-book/history/<key>, GET /price-book/markups.
  Sprint 18 (Coder 2): guided tours - see estimator/api/tours_api.py (GET|POST /help/tours/progress, GET /help/practice).
  Concrete auto-run (Phase 1) - see estimator/api/autorun_api.py: GET /viewports/<id>/slab-candidates,
  POST /auto-run, GET /auto-run/<id>, POST /auto-run/<id>/rerun, POST /measurements/<id>/retarget|mark-agent
  Company assemblies (2026-12-03) - see estimator/api/assemblies_api.py: GET /assemblies, GET /assemblies/<key>,
    POST /assemblies/save, POST /estimates/<id>/company-assembly
  Working together (2026-12-04) - see estimator/api/collab_api.py: GET /collab/plans, GET|POST /estimates/<id>/presence,
    GET /estimates/<id>/changes, POST /estimates/<id>/changes/since-i-left, GET|POST /sheets/<id>/comments,
    POST /comments/<id>/resolve.
  AI Log - see estimator/api/ai_log_api.py: GET /ai-log?limit=&offset=&auto_run_id=&task_id=&role=&estimate_id=,
  GET /ai-log/<id>, GET /ai-log/<id>/image/<n> (the Agents screen's AI Log page, #/agents/ai-log)
Pictures (2026-11-30) - see estimator/api/pictures_api.py: GET /pictures?ref=, GET /pictures/choices?module_id=,
  POST /pictures {ref, image}, POST /pictures/remove {ref} (price book material items and trade choices)
Sprint 8 (Coder 2): Estimates screen - see estimator/api/estimate_api.py: GET /estimates/<id>/detail|validate|history,
  POST /estimates/<id>/options[/choose], /lines, /calculate, /revision, /use-measurements; links in estimator/api/links.py
Static: /estimator and /estimator/<file> from estimator/ui/web/.
"""
from __future__ import annotations

import json
import logging
import mimetypes
import re
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit

import estimator
from estimator.api import auth, live, nav
from estimator.errors import EstimatorError

log = logging.getLogger("estimator.api")

API = "/estimator-api"
APP = "/estimator"
WEB_DIR = Path(__file__).resolve().parents[1] / "ui" / "web"
MAX_JSON_BODY = 1024 * 1024
STATIC_TYPES = {".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8",
                ".css": "text/css; charset=utf-8", ".svg": "image/svg+xml", ".png": "image/png",
                ".ico": "image/x-icon", ".json": "application/json", ".webmanifest": "application/manifest+json"}
ERROR_STATUS = {"not_found": 404, "invalid_input": 400, "stale_revision": 409, "not_editable": 409,
                "permission_denied": 403, "needs_confirmation": 428}
# Keys never sent to a role that can't see margins (spec: field staff don't see margins).
MARGIN_WORDS = ("cost", "margin", "overhead", "profit", "burden", "markup")

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    # Sprint 3: the Jobs app (same site, port 8000) shows the Estimator in its Estimates tab, so it may be
    # framed by pages from its own origin only - never by another site.
    "X-Frame-Options": "SAMEORIGIN",
    "Referrer-Policy": "no-referrer",
    # Self-contained app (spec: no CDN, no web fonts): only our own files may load.
    "Content-Security-Policy": "default-src 'self'; img-src 'self' data: blob:; style-src 'self'; "
                               "media-src 'self' blob:; "          # floating Lexi's voice (2026-12-23)
                               "script-src 'self'; connect-src 'self'; frame-ancestors 'self'; base-uri 'none'",
}


@dataclass
class Request:
    method: str
    path: str                       # may include ?query
    headers: dict = field(default_factory=dict)
    body: bytes = b""
    client_ip: str = "127.0.0.1"
    secure: bool = False            # HTTPS (sets the cookie's Secure flag)
    stream: object = None           # plan uploads: the socket to read the body from (not read by the host)
    length: int = 0                 # ... and how many bytes it holds (Content-Length)

    def __post_init__(self):
        parts = urlsplit(self.path)
        self.path = unquote(parts.path) or "/"
        self.query = {k: v[-1] for k, v in parse_qs(parts.query, keep_blank_values=True).items()}
        self.method = self.method.upper()


@dataclass
class Response:
    status: int
    content_type: str
    body: bytes
    headers: dict = field(default_factory=dict)

    def json(self) -> dict:
        return json.loads(self.body.decode("utf-8"))


def _json(status: int, payload: dict, headers: dict | None = None) -> Response:
    h = {"Cache-Control": "no-store", **SECURITY_HEADERS, **(headers or {})}
    return Response(status, "application/json", json.dumps(payload, default=str).encode("utf-8"), h)


def _ok(**payload) -> Response:
    return _json(200, {"ok": True, **payload})


def _fail(status: int, error: str, message: str, **extra) -> Response:
    return _json(status, {"ok": False, "error": error, "message": message, **extra})


def _body(req: Request) -> dict:
    if not req.body:
        return {}
    if len(req.body) > MAX_JSON_BODY:
        raise _Refuse(413, "too_large", "the request is too large")
    try:
        data = json.loads(req.body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise _Refuse(400, "invalid_input", "the request body is not valid JSON") from None
    if not isinstance(data, dict):
        raise _Refuse(400, "invalid_input", "the request body must be a JSON object")
    return data


class _Refuse(Exception):
    def __init__(self, status: int, error: str, message: str):
        super().__init__(message)
        self.status, self.error, self.message = status, error, message


def _open_db():
    from estimator.database import open_database
    return open_database()


# ------------------------------------------------------------------ role redaction

def redact(value, see_margins: bool):
    """Drop cost and margin fields for roles that may not see them."""
    if see_margins:
        return value
    if isinstance(value, dict):
        out = {k: redact(v, see_margins) for k, v in value.items()
               if k != "calc" and not any(w in k.lower() for w in MARGIN_WORDS)}
        # 2026-12-04 (human-style test, field role): a Director step's `say` (for the AI) quotes the estimate check's
        # margin and cost warnings; these roles get the people text instead
        if isinstance(out.get("say"), str) and isinstance(out.get("show"), str):
            out["say"] = out["show"]
        return out
    if isinstance(value, list):
        from estimator.director.engine import COST_FINDINGS
        return [redact(v, see_margins) for v in value
                if not (isinstance(v, dict) and v.get("code") in COST_FINDINGS)]   # a margin / cost finding
    return value


# ------------------------------------------------------------------ entry point

def route(req: Request, open_db=None) -> Response:
    """Handle one request. Never raises: every failure becomes a JSON (or text) error."""
    try:
        if req.path == APP or req.path.startswith(APP + "/"):
            return static(req.path)
        if req.path == API or req.path.startswith(API + "/"):
            return _api(req, open_db or _open_db)
        return _fail(404, "not_found", "no such page")
    except _Refuse as e:
        return _fail(e.status, e.error, e.message)
    except EstimatorError as e:
        return _json(ERROR_STATUS.get(e.code, 400), e.as_dict())
    except Exception:  # noqa: BLE001 - never show a stack trace to the browser
        log.exception("Estimator web API error on %s %s", req.method, req.path)
        return _fail(500, "server_error", "something went wrong in the Estimator; see the Estimator log")


def _me(caller: auth.Caller) -> dict:
    ctx = caller.ctx
    return {"user_id": ctx.user_id, "name": caller.name, "role": ctx.role, "mode": ctx.mode,
            "company_id": ctx.company_id, "signed_in_by": caller.how,
            "can_sign_out": caller.how == "session",
            "permissions": nav.permissions(ctx.role), "menu": nav.menu_for(ctx.role),
            "version": estimator.__version__}


_web_build_cache: dict = {}


def web_build() -> str:
    """A short hash of the web app's own files (html, js, css), so an open page can tell that a newer version was
    installed and offer to refresh (2026-11-13: a restart after a deploy changed nothing a page already open could
    see). Recomputed only when a file's size or time changes."""
    import hashlib
    files = sorted(p for p in WEB_DIR.iterdir() if p.is_file() and p.suffix.lower() in (".html", ".js", ".css"))
    # Lexi floating widget (Sprint 1.5) is loaded by this page from
    # /lexi/widget.js; hashing it here means a widget update also gets a
    # fresh versioned address instead of a 4-hour Cloudflare cache hit.
    _lexi_widget = WEB_DIR.parents[2] / "lexi" / "web" / "widget.js"
    if _lexi_widget.is_file():
        files.append(_lexi_widget)
    key = tuple((p.name, p.stat().st_mtime_ns, p.stat().st_size) for p in files)
    if _web_build_cache.get("key") != key:
        h = hashlib.sha256()
        for p in files:
            h.update(p.name.encode("utf-8"))
            h.update(p.read_bytes())
        _web_build_cache.update(key=key, build=h.hexdigest()[:10])
    return _web_build_cache["build"]


def _api(req: Request, open_db) -> Response:
    sub = req.path[len(API):] or "/"
    m = req.method

    if sub == "/health" and m == "GET":
        return _ok(app="AI-Prowler Estimator", version=estimator.__version__, mode=auth.mode(), build=web_build())

    if not auth.write_allowed(m, req.headers):
        return _fail(403, "csrf", "this change must come from the Estimator web app")

    if sub == "/auth/login" and m == "POST":
        b = _body(req)
        try:
            token, caller = auth.login(str(b.get("username", "")), str(b.get("password", "")), req.client_ip)
        except auth.LoginError as e:
            return _fail({"locked": 429, "invalid_input": 400, "not_configured": 503,
                          "permission_denied": 403}.get(e.code, 401), e.code, e.message)
        return _json(200, {"ok": True, "token": token, "me": _me(caller)},
                     {"Set-Cookie": auth.cookie_header(token, req.secure)})

    caller = auth.resolve(req.headers, req.client_ip)

    if sub == "/auth/logout" and m == "POST":
        if caller is not None and caller.token:
            auth.end_session(caller.token)
        return _json(200, {"ok": True}, {"Set-Cookie": auth.clear_cookie_header()})

    if caller is None:
        return _fail(401, "login_required", "sign in to use the Estimator", mode=auth.mode())

    if sub == "/me" and m == "GET":
        return _ok(me=_me(caller))


    conn = open_db()
    try:
        return _api_data(m, sub, req, caller, conn)
    finally:
        conn.close()


def _tax_review_outdated(conn, ctx, eid: int) -> bool:
    """2026-12-16 (Vicki): the Director says "Something changed?" when the estimate's Tax collection review is older
    than its current prices (e.g. re-priced with the tax guide). False when there's no review or it's current."""
    try:
        from estimator.estimating import tax_review
        r = tax_review.latest_review(conn, ctx.company_id, eid)
        return bool(r and r.get("outdated"))
    except Exception:  # noqa: BLE001 - a hint only, never stops the panel
        return False


def _plans_changed(conn, ctx, eid: int):
    """After approval the Director is on approving / sending; if the plans were measured again since (new counts waiting,
    or approved counts the prices don't match), the panel leads with that (2026-11-21, David: the Director is the master
    guide all the way through). None when nothing changed, or when this person can't change the estimate."""
    from estimator.api.estimate_api import plan_changes
    from estimator.estimating import reopen, service
    from estimator.modules import get_registry
    est = service.get_estimate(conn, ctx, int(eid))
    if est["status"] in service.EDITABLE_STATUSES or ctx.role not in service.EDIT_ROLES or not reopen.can_reopen(conn, est):
        return None
    waiting = conn.execute("SELECT COUNT(*) FROM measurements WHERE company_id = ? AND estimate_id = ? AND status ="
                           " 'proposed'", (ctx.company_id, est["id"])).fetchone()[0]
    behind = [t["name"] for t in plan_changes(conn, ctx, est, get_registry())]
    if not waiting and not behind:
        return None
    return {"waiting": waiting, "trades": behind, "rev": est["rev"], "status": est["status"]}


_EST = re.compile(r"^/estimates/(\d+)$")
_EST_EVENTS = re.compile(r"^/estimates/(\d+)/events$")
_EST_DIRECTOR = re.compile(r"^/estimates/(\d+)/director$")
_EST_ADMIN = re.compile(r"^/estimates/(\d+)/(archive|restore|delete)$")
_EST_EDIT = re.compile(r"^/estimates/(\d+)/edit$")
_PROJECT = re.compile(r"^/estimates/(\d+)/project$")
_PLANS = re.compile(r"^/estimates/(\d+)/plans$")
_STAGE = re.compile(r"^/estimates/(\d+)/plans/stage$")
_STAGE_ONE = re.compile(r"^/estimates/(\d+)/plans/stage/([A-Za-z0-9_-]{8,64})$")
_ATTACH = re.compile(r"^/estimates/(\d+)/plans/attach$")
_QUESTIONS = re.compile(r"^/modules/([A-Za-z0-9_]{1,64})/questions$")
QUICK_PATHS = ("quick_estimate", "both")


def is_upload(method: str, path: str) -> bool:
    """True for the one call whose body the host must NOT read into memory (plan files up to 300 MB)."""
    p = unquote(urlsplit(path).path)
    if method.upper() == "POST" and p.startswith(API + "/"):
        from estimator.api import bid_packages_api        # 2026-12-09: a bid's documents (up to 150 MB) stream too
        if bid_packages_api.is_upload(method, p[len(API):]):
            return True
        from estimator.api import spec_check_api          # 2026-12-23: specs and addenda (up to 150 MB)
        if spec_check_api.is_upload(method, p[len(API):]):
            return True
    return method.upper() == "POST" and p.startswith(API + "/") and (
        bool(_STAGE.match(p[len(API):])) or p[len(API):] == SYNC_RECEIVE)


SYNC_RECEIVE = "/sync/receive"      # a project sent from a PC (project_sync.py), streamed to disk like plan files


def _sync_receive(req: Request, ctx, conn) -> Response:
    from estimator import project_sync
    from estimator.api import staging
    if ctx.role not in project_sync.RECEIVE_ROLES:
        raise _Refuse(403, "permission_denied", "only the owner, a manager or a staff member can send projects here")
    length = req.length if req.stream is not None else len(req.body)
    if length <= 0:
        raise _Refuse(400, "invalid_input", "the project file is empty")
    if length > project_sync.MAX_BUNDLE_BYTES:
        raise _Refuse(413, "too_large", "the project file is over 500 MB")
    stage_id, path = staging.new(ctx, None, "project.zip")
    try:
        got = staging.receive(req.stream if req.stream is not None else io.BytesIO(req.body), length, path)
        if got != length:
            raise _Refuse(400, "upload_incomplete", "the upload was cut off; please send it again")
        replace = str(req.query.get("replace") or "").lower() in ("1", "true", "yes")
        out = project_sync.receive_bundle(conn, ctx, path, replace_anyway=replace,
                                          received_by=f"internet ({ctx.actor})")
    finally:
        staging.drop(stage_id)
    return _json(200, _no_paths(out))


def _api_data(m: str, sub: str, req: Request, caller: auth.Caller, conn) -> Response:
    from estimator.estimating import service

    ctx = caller.ctx
    see = nav.permissions(ctx.role).get("see_margins", False)

    if sub == "/dashboard" and m == "GET":
        listing = service.list_estimates(conn, ctx, limit=500)["estimates"]
        by_status: dict[str, int] = {}
        for e in listing:
            by_status[e["status"]] = by_status.get(e["status"], 0) + 1
        setup = None
        if ctx.role == "owner":
            try:
                from estimator.estimating.setup import setup_status
                setup = setup_status(conn, ctx)
            except EstimatorError:
                setup = None
        # Sprint 2: what needs a person now - estimates waiting for review, and my assigned work and notices.
        waiting_review = [e for e in listing if e["status"] == "in_review" and not e.get("practice")]
        try:
            from estimator.team import my_work
            mine = my_work(conn, ctx)
            mine = {k: mine[k] for k in ("estimates", "jobs", "notices", "summary")}
        except EstimatorError:
            mine = None
        return _ok(counts=by_status, total=len(listing), recent=redact(listing[:8], see), setup=setup,
                   attention=redact(waiting_review[:20], see), my_work=mine,
                   can_quick=ctx.role in service.QUICK_ROLES, cursor=live.latest_cursor(conn, ctx))

    if sub == "/estimates" and m == "GET":
        limit = req.query.get("limit") or 50
        status = req.query.get("status") or None
        try:
            limit = int(limit)
        except ValueError:
            raise _Refuse(400, "invalid_input", "limit must be a whole number") from None
        return _json(200, redact(service.list_estimates(conn, ctx, status=status, limit=limit), see))

    if sub == "/estimates" and m == "POST":
        b = _body(req)
        title = str(b.get("title") or "").strip()
        if not title:
            raise _Refuse(400, "invalid_input", "give the project a name")
        if len(title) > 200:
            raise _Refuse(400, "invalid_input", "the project name is too long (200 characters at most)")
        est = service.create_estimate(conn, ctx, title, customer_id=_opt(b, "customer_id"),
                                      address=_opt(b, "address"), due_date=_opt(b, "due_date"))
        # Every new project gets a Director job that guides it through to sending the quote (2026-11-12, David).
        from estimator.director import engine as director
        trades = b.get("trades")
        if trades is not None and not isinstance(trades, list):
            raise _Refuse(400, "invalid_input", "trades must be a list of trade ids")
        job = director.adopt(conn, ctx, est["id"])
        if trades:
            # 2026-11-14: the trades this project quotes, picked on the New project form.
            job = director.set_project_trades(conn, ctx, est["id"], trades)
        return _json(201, {**redact(est, see), "director_job_id": job["job"]["id"] if job else None})

    mm = re.match(r"^/estimates/(\d+)/trades$", sub)
    if mm and m == "POST":
        # The trades a project quotes (replaces the list): {trades: ["concrete", "framing"]} (2026-11-14).
        from estimator.director import engine as director
        b = _body(req)
        if not isinstance(b.get("trades"), list):
            raise _Refuse(400, "invalid_input", "trades must be a list of trade ids")
        return _json(200, _no_paths(redact(director.set_project_trades(conn, ctx, int(mm.group(1)), b["trades"]), see)))

    mm = re.match(r"^/estimates/(\d+)/(work|reprice-pictures|keep-price)$", sub)
    if mm and m == "POST":
        # 2026-12-29: what the project is made of ({trades: [...]}; asks first when a price goes or it has to be reopened), the new sizes on the
        # pictures into the price ({rev}; asks first), or the price left as it is.
        from estimator.director import engine as director
        from estimator.estimating import picture_prices
        eid, b = int(mm.group(1)), _body(req)
        confirm = b.get("confirm") is True
        if mm.group(2) == "work":
            if not isinstance(b.get("trades"), list):
                raise _Refuse(400, "invalid_input", "trades must be a list of trade ids")
            return _ask_first(lambda: _no_paths(redact(director.change_work(conn, ctx, eid, b["trades"], confirm=confirm), see)))
        if mm.group(2) == "keep-price":
            return _ok(**picture_prices.keep(conn, ctx, eid))
        return _ask_first(lambda: picture_prices.reprice(conn, ctx, eid, _int_opt(b.get("rev")), confirm=confirm))

    if sub == "/director/intake" and m == "POST":
        # The Dashboard's "Start a new quote or estimate": what's the job, who's it for, are there plans; then the right
        # job is started and the page says where to go next (2026-11-12, David).
        from estimator.director import engine as director
        if ctx.role not in service.QUICK_ROLES:
            raise _Refuse(403, "permission_denied", f"only {', '.join(service.QUICK_ROLES)} can start a quote or estimate")
        b = _body(req)
        for f in ("has_plans", "preview"):
            if f in b and b[f] is not None and not isinstance(b[f], bool):
                raise _Refuse(400, "invalid_input", f"{f} must be true or false")
        cust = b.get("customer")
        if cust not in (None, {}) and not isinstance(cust, dict):
            raise _Refuse(400, "invalid_input", "customer must be an object with name, email, phone, address")
        cust = {str(k): ("" if v is None else str(v).strip())[:200] for k, v in (cust or {}).items()}
        out = director.intake(conn, ctx, _opt(b, "request") or "", has_plans=b.get("has_plans"), customer=cust or None,
                              address=_opt(b, "address"), due_date=_opt(b, "due_date"), module_id=_opt(b, "module_id"),
                              preview=b.get("preview") is True, assembly_key=_opt(b, "assembly_key"))
        return _json(200 if b.get("preview") is True else 201, _no_paths(redact(out, see)))

    mm = _EST_ADMIN.match(sub)
    if mm and m == "POST":
        # Archive / restore / delete a project (owner; each asks first; delete needs the name typed). 2026-11-12.
        from estimator.estimating import project_admin
        eid, action, b = int(mm.group(1)), mm.group(2), _body(req)
        confirm = b.get("confirm") is True
        if action == "archive":
            return _ask_first(lambda: project_admin.archive(conn, ctx, eid, confirm=confirm))
        if action == "restore":
            return _ask_first(lambda: project_admin.restore(conn, ctx, eid, confirm=confirm))
        return _ask_first(lambda: project_admin.delete(conn, ctx, eid, confirm=confirm, title=_opt(b, "title")))

    mm = _EST_EDIT.match(sub)
    if mm and m == "POST":
        # Fix a project's name, address, customer or due date in place (owner, manager, staff; no
        # ask-first: nothing priced changes). 2026-11-17.
        if ctx.role not in service.EDIT_ROLES:
            raise _Refuse(403, "permission_denied", "only the owner, a manager or a staff member can edit a project")
        b = _body(req)
        kw = {f: _opt(b, f) for f in ("title", "address", "customer_id", "due_date") if f in b}
        return _json(200, redact(service.edit_estimate(conn, ctx, int(mm.group(1)), **kw), see))

    mm = _EST_DIRECTOR.match(sub)
    if mm and m == "POST":
        # The Director panel on the project and estimate pages: the project's job (made the first time) and its next
        # step, worked out again from where the project stands now.
        from estimator.bids import service as bids
        from estimator.director import engine as director
        eid = int(mm.group(1))
        out = director.adopt(conn, ctx, eid)
        if out is None:
            return _ok(job=None, next_step=None)
        bid = bids.latest_for_estimate(conn, ctx, out["job"]["estimate_id"])
        return _json(200, _no_paths(redact({**out, "bid": bids._public(bid) if bid else None,
                                            "can_open_bids": nav.can_open(ctx.role, "bids"),
                                            "plans_changed": _plans_changed(conn, ctx, out["job"]["estimate_id"]),
                                            "tax_review_outdated": _tax_review_outdated(conn, ctx, out["job"]["estimate_id"])},
                                           see)))

    mm = _EST.match(sub)
    if mm and m == "GET":
        return _json(200, redact(service.get_estimate(conn, ctx, int(mm.group(1))), see))

    mm = _EST_EVENTS.match(sub)
    if mm and m == "GET":
        evs = service.events(conn, ctx, int(mm.group(1)))
        if not see:
            evs = [{k: v for k, v in e.items() if k != "after_json"} for e in evs]
        return _ok(events=evs)

    if sub == "/updates" and m == "GET":
        since = live.parse_cursor(req.query.get("since")) if req.query.get("since", "") != "" else None
        return _json(200, live.updates(conn, ctx, since))

    # ---------------------------------------------------------- Sprint 2: project page and plan uploads
    mm = _PROJECT.match(sub)
    if mm and m == "GET":
        from estimator.drawing_model import store
        from estimator.runner import runner
        eid = int(mm.group(1))
        est = service.get_estimate(conn, ctx, eid)
        status = runner.project_status(conn, ctx, eid)
        plans = store.list_plan_sets(conn, ctx, eid)["plan_sets"]
        from estimator.director import engine as director_engine
        from estimator.estimating import reopen
        return _ok(estimate=redact(est, see), status=redact(status, see), plan_sets=plans,
                   work=director_engine.work_on(conn, ctx, eid),
                   can_reopen=ctx.role in service.EDIT_ROLES and reopen.can_reopen(conn, est),
                   services=director_engine.service_trades(conn, ctx, eid),        # not empty: a service job, no plans to upload
                   can_upload=ctx.role in store.UPLOAD_ROLES, can_quick=ctx.role in service.QUICK_ROLES,
                   editable=est["status"] in service.EDITABLE_STATUSES,
                   can_edit=ctx.role in store.EDIT_ROLES)

    mm = _PLANS.match(sub)
    if mm and m == "GET":
        from estimator.drawing_model import engine, store
        out = store.list_plan_sets(conn, ctx, int(mm.group(1)))
        return _ok(plan_sets=out["plan_sets"], count=out["count"], engine=engine.engine_info())

    mm = _STAGE.match(sub)
    if mm and m == "POST":
        return _stage_plan(req, ctx, conn, int(mm.group(1)))

    if sub == SYNC_RECEIVE and m == "POST":
        return _sync_receive(req, ctx, conn)

    if sub == "/sync/received" and m == "GET":
        from estimator import project_sync
        rows = project_sync.received(conn, ctx)
        return _ok(projects=rows, count=len(rows))

    mm = _ATTACH.match(sub)
    if mm and m == "POST":
        from estimator.api import staging
        from estimator.drawing_model import store
        eid, b = int(mm.group(1)), _body(req)
        stage_id = str(b.get("stage_id") or "")
        path = staging.get(stage_id, ctx, eid)
        try:
            out = store.upload(conn, ctx, eid, str(path), _int_opt(b.get("supersedes_plan_set_id")), confirm=True)
        finally:
            staging.drop(stage_id)
        return _json(201, out)

    mm = _STAGE_ONE.match(sub)
    if mm and m == "DELETE":
        from estimator.api import staging
        staging.get(mm.group(2), ctx, int(mm.group(1)))      # only the person who uploaded it can cancel it
        staging.drop(mm.group(2))
        return _ok(cancelled=True)

    # ---------------------------------------------------------- Sprint 2: quick estimate screen
    if sub == "/modules" and m == "GET":
        from estimator.agent_manager.configs import trades_off
        from estimator.modules import get_registry
        reg = get_registry()
        want = (req.query.get("path") or "").strip()
        # Trades switched off in AI-Prowler's 🏗 Estimator tab aren't offered (2026-11-17, David); all=1 lists them too,
        # marked off, for a page that must still show a trade a project already has.
        off, every = trades_off(conn, ctx.company_id), req.query.get("all") == "1"
        mods = [{**x.summary(), "off": x.id in off} for x in reg.list()
                if (not want or (want == "quick" and x.path in QUICK_PATHS) or x.path == want)
                and (every or x.id not in off)]
        mods.sort(key=lambda x: (x["category"] != "service", x["name"].lower()))
        return _ok(modules=mods, count=len(mods))

    mm = _QUESTIONS.match(sub)
    if mm and m == "GET":
        from estimator.estimating import quick
        from estimator.modules import get_registry
        from estimator.pricing import pictures
        # 2026-11-30: each choice's picture (yours or the trade's built-in drawing) for the windows list and pop-ups
        out = pictures.add_to_questions(conn, ctx.company_id, get_registry().get(mm.group(1)), quick.questions(mm.group(1)))
        # 2026-12-05 (T1 of the off-switch walks): the drawing box says the AI is off before a picture is picked,
        # not after a 10-30 second wait
        from estimator.agents import providers, roles
        if isinstance(out, dict) and roles.get_role(conn, ctx.company_id, "llm_takeoff")["provider"] \
                not in providers.API_PROVIDERS:
            out["ai_off"] = ("The AI is off, so it can't read a drawing or photo - turn on AI measuring in AI-Prowler's"
                             " 🏗 Estimator tab → 🤖 AI agents and budget. You can still answer the questions below.")
        return _json(200, out)

    if sub == "/quick" and m == "POST":
        return _quick(req, ctx, conn, see)

    # 2026-11-27 (Jamie): "Upload your drawing - let's get an estimate" - the AI answers a service's questions from a
    # drawing or photo; the page fills the form for a person to check, nothing is priced here
    if sub == "/quick/photo-fill" and m == "POST":
        from estimator.estimating import photo_fill, service
        if ctx.role not in service.QUICK_ROLES:
            raise _Refuse(403, "permission_denied", f"only {', '.join(service.QUICK_ROLES)} can give quick quotes")
        b = _body(req)
        eid = b.get("estimate_id")
        return _json(200, photo_fill.fill(conn, ctx, str(b.get("module_id") or "").strip(), b.get("images"),
                                          str(b.get("note") or ""), int(eid) if eid else None, facts=str(b.get("facts") or "")))

    # ---------------------------------------------------------- Sprint 3: Price Book screen (basic)
    if sub.startswith("/price-book"):
        return _price_book(m, sub, req, ctx, conn)

    # ---------------------------------------------------------- Sprint 4: Jobs board, Bids screen, Help
    if sub == "/jobs" or sub.startswith("/jobs/"):
        return _jobs(m, sub, req, ctx, conn, see)
    if sub == "/bids" or sub.startswith("/bids/"):
        return _bids(m, sub, req, ctx, conn, see)
    if sub == "/prowler-customers" and m == "GET":
        # 2026-11-14: AI-Prowler's existing customers, for "Use an existing customer" when a quote becomes a job.
        from estimator.bids import service as bids
        return _json(200, bids.find_customers(ctx, (req.query.get("q") or "").strip()[:100],
                                              int(req.query.get("limit") or 25)))
    if sub == "/help/guides" or sub.startswith("/help/guides/"):
        return _help(m, sub, req)

    # ---------------------------------------------------------- Concrete auto-run (Phase 1): slab candidates and runs.
    # Before Plans and Takeoffs: /viewports/<id>/slab-candidates and /measurements/<id>/retarget|mark-agent
    # would otherwise be swallowed by _plans / takeoff_api.
    from estimator.api import autorun_api
    if autorun_api.handles(sub):
        return autorun_api.route(m, sub, req, ctx, conn)

    # ---------------------------------------------------------- 2026-12-04: working together (takeoff parity F9)
    from estimator.api import collab_api
    if collab_api.handles(sub):
        from estimator import collab
        collab.remember_name(ctx.company_id, ctx.user_id, caller.name)   # "Maria Lopez is on A-101", not "maria"
        return collab_api.route(m, sub, req, ctx, conn)

    # ---------------------------------------------------------- 2026-12-03: company assemblies (takeoff parity F5)
    from estimator.api import assemblies_api
    if assemblies_api.handles(sub):
        return assemblies_api.route(m, sub, req, ctx, conn)

    # ---------------------------------------------------------- 2026-12-09: public bid packages (Bid Package agent)
    from estimator.api import bid_packages_api
    if bid_packages_api.handles(sub):
        return bid_packages_api.route(m, sub, req, ctx, conn)

    # ---------------------------------------------------------- 2026-12-23: the project workspace (menu and drawings)
    from estimator.api import workspace_api
    if workspace_api.handles(sub):
        return workspace_api.route(m, sub, req, ctx, conn)

    # ---------------------------------------------------------- 2026-12-28: a job's pictures and the satellite map
    from estimator.api import job_pictures_api
    if job_pictures_api.handles(sub):
        return job_pictures_api.route(m, sub, req, ctx, conn)

    # ---------------------------------------------------------- 2026-12-23: spec check (spec revisions and addenda)
    from estimator.api import spec_check_api
    if spec_check_api.handles(sub):
        return spec_check_api.route(m, sub, req, ctx, conn, see)

    # ---------------------------------------------------------- 2026-12-02: the project's generated drawings, in one list
    from estimator.api import drawings_api
    if drawings_api.handles(sub):
        return drawings_api.route(m, sub, req, ctx, conn)

    # ---------------------------------------------------------- 2026-11-19: the Wiring run (Measure screen)
    from estimator.api import wiring_api
    if wiring_api.handles(sub):
        return wiring_api.route(m, sub, req, ctx, conn)

    # ---------------------------------------------------------- 2026-11-21: AI design (Measure screen)
    from estimator.api import design_api
    if design_api.handles(sub):
        return design_api.route(m, sub, req, ctx, conn)

    # ---------------------------------------------------------- AI Log: what was sent to the AI and what came back.
    from estimator.api import ai_log_api
    if ai_log_api.handles(sub):
        return ai_log_api.route(m, sub, req, ctx, conn)

    # ---------------------------------------------------------- 2026-11-30: pictures of price book items and choices
    from estimator.api import pictures_api
    if pictures_api.handles(sub):
        return pictures_api.route(m, sub, req, ctx, conn)

    # ---------------------------------------------------------- 2026-12-23: sheets named from their title blocks
    from estimator.api import sheet_names_api
    if sheet_names_api.handles(sub):
        return sheet_names_api.route(m, sub, req, ctx, conn)

    # ---------------------------------------------------------- Sprint 5: Plans (plan engine, sheets, scales)
    if sub == "/plans" or sub.startswith(("/plan-sets/", "/sheets/", "/viewports/", "/schedule-rows/")):
        return _plans(m, sub, req, ctx, conn)

    # ---------------------------------------------------------- Sprint 8: Estimates screen (linked to measurements)
    from estimator.api import estimate_api
    if estimate_api.handles(sub):
        return estimate_api.route(m, sub, req, ctx, conn, see)

    # ---------------------------------------------------------- Sprint 7: Blueprint Review (Takeoffs screen)
    from estimator.api import takeoff_api
    if takeoff_api.handles(sub):
        return takeoff_api.route(m, sub, req, ctx, conn)

    # ---------------------------------------------------------- Sprint 11: Reviews, Symbol Library, Agents
    from estimator.api import symbols_api
    if symbols_api.handles(sub):
        return symbols_api.route(m, sub, req, ctx, conn)

    # ---------------------------------------------------------- Sprint 12: Plan quantities
    from estimator.api import quantities_api
    if quantities_api.handles(sub):
        return quantities_api.route(m, sub, req, ctx, conn)

    # ---------------------------------------------------------- Sprint 13: reviews on a phone or tablet
    from estimator.api import mobile_api
    if mobile_api.handles(sub):
        return mobile_api.route(m, sub, req, ctx, conn)

    # ---------------------------------------------------------- Sprint 17: Reports (and revision overlay), Settings
    from estimator.api import reports_api, settings_api
    if reports_api.handles(sub):
        return reports_api.route(m, sub, req, ctx, conn)
    if settings_api.handles(sub):
        return settings_api.route(m, sub, req, ctx, conn)

    # ---------------------------------------------------------- Sprint 18: guided tours (help progress)
    from estimator.api import tours_api
    if tours_api.handles(sub):
        return tours_api.route(m, sub, req, ctx, conn)

    return _fail(404, "not_found", f"no such Estimator API call: {m} {sub}")


def _question(message: str) -> str:
    """The service layer's confirm question without the 'call again with confirm=true' part meant for the AI."""
    cut = re.split(r"\s+(?:Call again|Show the user)\b", message, maxsplit=1)[0]
    return cut.strip()


def _ask_first(fn) -> Response:
    """Run a write that asks first: the page shows the question and the details, then sends confirm=true."""
    from estimator.errors import ConfirmationRequired
    try:
        return _ok(**fn())
    except ConfirmationRequired as e:
        return _ok(needs_confirmation=True, question=_question(e.message), **e.details)


def _stage_price_list(req: Request, ctx, conn) -> Response:
    """Receive a price list file from the browser, check it reads, and hold it until the import confirms."""
    import io

    from estimator.api import staging
    from estimator.pricing import importer

    if ctx.role not in ("owner", "manager", "staff"):
        raise _Refuse(403, "permission_denied", "only the owner, a manager or a staff member can import prices")
    name = (req.query.get("name") or "").strip()
    if not name:
        raise _Refuse(400, "invalid_input", "the file name is missing")
    ext = Path(staging.safe_name(name)).suffix
    if ext not in importer.SUFFIXES:
        shown = ext or "no extension"
        raise _Refuse(400, "invalid_input", shown + " cannot be used; "
                                            "price lists can be CSV or Excel (.csv, .txt, .xlsx, .xlsm)")
    length = req.length if req.stream is not None else len(req.body)
    if length <= 0:
        raise _Refuse(400, "invalid_input", f"{name} is empty")
    if length > importer.MAX_BYTES:
        raise _Refuse(413, "too_large", f"{name} is {length // (1024 * 1024)} MB; the limit is 5 MB. "
                                        "Split the list or save just the columns you need")
    stage_id, path = staging.new(ctx, None, name)
    try:
        got = staging.receive(req.stream if req.stream is not None else io.BytesIO(req.body), length, path)
        if got != length:
            raise _Refuse(400, "upload_incomplete", "the upload was cut off; please try again")
        headers, rows = importer.read_table(file_path=str(path))
        sheets = importer.list_sheets(str(path))
    except BaseException:
        staging.drop(stage_id)
        raise
    return _ok(stage_id=stage_id, file=staging.safe_name(name), sheets=sheets, columns=headers, row_count=len(rows))


def _stage_takeoff_export(req: Request, ctx, conn, plan_set_id: int) -> Response:
    """Receive a takeoff export (CSV or Excel from PlanSwift, zzTakeoff or Bluebeam's Markups Summary) and hold it
    until the import confirms (2026-12-03, takeoff parity F6)."""
    import io

    from estimator.api import staging
    from estimator.drawing_model import store
    from estimator.takeoff import measurements as ms
    from estimator.takeoff import takeoff_import

    if ctx.role not in ms.PROPOSE_ROLES:
        raise _Refuse(403, "permission_denied", "only the owner, a manager or a staff member can import takeoffs")
    store.load_plan_set(conn, ctx, plan_set_id)
    name = (req.query.get("name") or "").strip()
    if not name:
        raise _Refuse(400, "invalid_input", "the file name is missing")
    ext = Path(staging.safe_name(name)).suffix.lower()
    if ext not in takeoff_import.TABLE_SUFFIXES:
        raise _Refuse(400, "invalid_input", (ext or "no extension") + " cannot be used; takeoff exports can be CSV "
                                            "or Excel (.csv, .txt, .xlsx, .xlsm). Bluebeam markups are read from the "
                                            "plan PDF itself - use Import with no file")
    length = req.length if req.stream is not None else len(req.body)
    if length <= 0:
        raise _Refuse(400, "invalid_input", f"{name} is empty")
    if length > 5 * 1024 * 1024:
        raise _Refuse(413, "too_large", f"{name} is over 5 MB; export just the takeoff items")
    stage_id, path = staging.new(ctx, None, name)
    try:
        got = staging.receive(req.stream if req.stream is not None else io.BytesIO(req.body), length, path)
        if got != length:
            raise _Refuse(400, "upload_incomplete", "the upload was cut off; please try again")
        headers, rows = takeoff_import.read_table(str(path))        # 2026-12-04: a CSV's title line isn't the header
        found = takeoff_import._find_columns(headers, None)
        if "name" not in found or "qty" not in found:                     # a title above the real header row
            lower = takeoff_import._header_lower_down(headers, rows)
            if lower:
                headers, rows, _skip = lower
                found = takeoff_import._find_columns(headers, None)
    except BaseException:
        staging.drop(stage_id)
        raise
    return _ok(stage_id=stage_id, file=staging.safe_name(name), columns=headers, found_columns=found,
               row_count=len(rows))


def _price_source(b, ctx):
    """A price list to import or preview: either pasted CSV or a staged file. A file_path is the stage
       id returned by the stage endpoint, never a server path; it is resolved through staging.get."""
    from estimator.api import staging

    text = b.get("csv_text")
    staged = b.get("file_path")
    text_ok = isinstance(text, str) and bool(text.strip())
    staged_ok = isinstance(staged, str) and bool(staged.strip())
    if text_ok and staged_ok:
        raise _Refuse(400, "invalid_input", "give either pasted CSV or a staged file, not both")
    if text_ok:
        return {"csv_text": text}, None
    if staged_ok:
        path = staging.get(staged, ctx, None)
        return {"file_path": str(path), "sheet": _opt(b, "sheet")}, staged
    raise _Refuse(400, "invalid_input", "paste the price list (CSV with a header row)")


def _price_book(m: str, sub: str, req: Request, ctx, conn) -> Response:
    """GET  /price-book?module_id=&samples_only=1     pricebook_get
       POST /price-book {prices, effective_date, confirm}                         pricebook_update
       POST /price-book/import/stage?name=<file>     stage a CSV/Excel price list for import
       POST /price-book/import {csv_text | file_path, sheet, mapping, add_new, module_id, effective_date, confirm}   pricebook_import
       POST /price-book/import/preview {csv_text | file_path, sheet}   columns before an import
    POST /price-book/<key>/edit {description?, kind?, unit?, module_id?, confirm}   change a price's details
    POST /price-book/<key>/remove {confirm}   remove a saved price (a module key goes back to its sample)
    Costs are company secrets: only the roles that open the Price Book screen may read them here."""
    from estimator.pricing import importer, price_book

    if not nav.can_open(ctx.role, "price_book"):
        raise _Refuse(403, "permission_denied", "your role can't see the price book")
    if sub == "/price-book" and m == "GET":
        from estimator.agent_manager.configs import trades_off
        out = price_book.list_prices(conn, ctx.company_id, (req.query.get("module_id") or "").strip() or None,
                                     req.query.get("samples_only", "") in ("1", "true", "yes"))
        # A trade switched off in AI-Prowler's 🏗 Estimator tab isn't offered: its items are left out (2026-11-17, David).
        off = trades_off(conn, ctx.company_id)
        if off:
            out["prices"] = [p for p in out["prices"] if p.get("module_id") not in off]
            out.update(count=len(out["prices"]), samples_left=sum(1 for p in out["prices"] if p["sample"]),
                       trades_off=sorted(off))
        from estimator.pricing import pictures
        pictures.add_to_prices(conn, ctx.company_id, out["prices"])      # 2026-11-30: material items' pictures
        # 2026-12-04 (David): the unit as a code, so "each" matches a trade's "ea" line when an item is swapped on a line
        from estimator.core.units.units import unit_code
        for p in out["prices"]:
            p["unit_code"] = unit_code(p.get("unit"))
        return _json(200, out)
    if sub == "/price-book" and m == "POST":
        b = _body(req)
        prices = b.get("prices")
        if not isinstance(prices, dict) or not prices:
            raise _Refuse(400, "invalid_input", "change at least one price")
        if len(prices) > 500:
            raise _Refuse(400, "invalid_input", "change at most 500 prices at a time")
        return _ask_first(lambda: price_book.update_prices(conn, ctx, {str(k): str(v) for k, v in prices.items()},
                                                           confirm=b.get("confirm") is True,
                                                           effective_date=_opt(b, "effective_date")))
    if sub == "/price-book/import/stage" and m == "POST":
        return _stage_price_list(req, ctx, conn)
    if sub == "/price-book/import" and m == "POST":
        b = _body(req)
        source, stage_id = _price_source(b, ctx)
        mapping = b.get("mapping") or None
        if mapping is not None and not isinstance(mapping, dict):
            raise _Refuse(400, "invalid_input", "mapping must be an object, e.g. {\"cost\": \"Unit Price\"}")
        result = _ask_first(lambda: importer.import_prices(conn, ctx, mapping=mapping,
                                                            effective_date=_opt(b, "effective_date"),
                                                            add_new=b.get("add_new") is True,
                                                            module_id=_opt(b, "module_id"),
                                                            confirm=b.get("confirm") is True, **source))
        if stage_id is not None and b.get("confirm") is True:
            from estimator.api import staging
            staging.drop(stage_id)
        return result
    # Sprint 17: the full Price Book - column mapping before an import, each price's history, markups and tax.
    if sub == "/price-book/import/preview" and m == "POST":
        b = _body(req)
        source, stage_id = _price_source(b, ctx)
        headers, rows = importer.read_table(**source)
        extra = {}
        if stage_id is not None:
            extra["sheets"] = importer.list_sheets(source["file_path"])
        return _ok(columns=headers, fields=list(importer.FIELDS), mapping=importer.guess_mapping(headers),
                   rows=rows[:5], row_count=len(rows), **extra)
    mi = _PRICE_ITEM.match(sub)
    if mi and m == "POST":
        key, action = mi.group(1), mi.group(2)
        b = _body(req)
        if action == "edit":
            kwargs = {}
            if "description" in b:
                v = _opt(b, "description")
                if v is None:
                    raise _Refuse(400, "invalid_input", "give the price a description")
                kwargs["description"] = v
            if "kind" in b:
                v = _opt(b, "kind")
                if v is None:
                    raise _Refuse(400, "invalid_input", "give the price a kind")
                kwargs["kind"] = v
            if "unit" in b:
                v = _opt(b, "unit")
                if v is None:
                    raise _Refuse(400, "invalid_input", "give the price a unit, e.g. sqft")
                kwargs["unit"] = v
            if "module_id" in b:
                kwargs["module_id"] = _opt(b, "module_id")
            # 2026-11-12: the Edit row also changes the cost and the sample mark.
            if "cost" in b and b["cost"] is not None:
                if isinstance(b["cost"], bool) or not isinstance(b["cost"], (str, int, float)):
                    raise _Refuse(400, "invalid_input", 'give the cost as dollars, e.g. "250.00"')
                kwargs["cost"] = str(b["cost"])
            if "sample" in b and b["sample"] is not None:
                if not isinstance(b["sample"], bool):
                    raise _Refuse(400, "invalid_input", "sample must be true or false")
                kwargs["sample"] = b["sample"]
            if _opt(b, "effective_date"):
                kwargs["effective_date"] = _opt(b, "effective_date")
            return _ask_first(lambda: price_book.update_price_details(conn, ctx, key,
                                                                      confirm=b.get("confirm") is True, **kwargs))
        return _ask_first(lambda: price_book.remove_price(conn, ctx, key, confirm=b.get("confirm") is True))
    mm = _PRICE_HISTORY.match(sub)
    if mm and m == "GET":
        return _ok(**_price_history(conn, ctx, mm.group(1)))
    if sub == "/price-book/markups" and m == "GET":
        from estimator.api import settings_api
        from estimator.estimating import service
        row = conn.execute("SELECT * FROM markups WHERE company_id = ?", (ctx.company_id,)).fetchone()
        keys = ("overhead_pct", "profit_pct", "labor_burden_pct", "tax_pct")
        return _ok(**{k: settings_api._pct(row[k] if row else 0) for k in keys},
                   taxable_kinds=[k for k in (row["taxable_kinds"] if row else "material").split(",") if k],
                   tax_base=row["tax_base"] if row else "cost",
                   tax_mode=service._tax_mode(row) if row else "collect",
                   minimum_charge_cents=row["minimum_charge_cents"] if row else None,
                   can_change=nav.can_open(ctx.role, "settings"))
    return _fail(404, "not_found", f"no such Estimator API call: {m} {sub}")


_PRICE_HISTORY = re.compile(r"^/price-book/history/([A-Za-z0-9_.-]{1,100})$")
_PRICE_ITEM = re.compile(r"^/price-book/([A-Za-z0-9_.-]{1,100})/(edit|remove)$")


def _price_history(conn, ctx, key: str) -> dict:
    """Every dated price for one key (newest first), and what jobs really paid (est_compare_history)."""
    from estimator.errors import NotFound
    rows = [dict(r) for r in conn.execute(
        "SELECT description, kind, unit, cost_cents, is_sample, supplier, effective_date, created_by, created_at"
        " FROM price_book WHERE company_id = ? AND price_key = ? ORDER BY effective_date DESC, id DESC",
        (ctx.company_id, key))]
    for r in rows:
        r["sample"] = bool(r.pop("is_sample"))
    jobs, suggestions = None, []
    try:
        from estimator.learning import history
        got = history.compare_history(conn, ctx, None, key, None)
        jobs = got["prices"][0] if got.get("prices") else None
        suggestions = got.get("suggestions") or []
    except NotFound:
        pass
    if not rows and jobs is None:
        from estimator.pricing.price_book import _module_defaults
        if key not in _module_defaults():
            raise NotFound(f"no price called '{key}'", price_key=key)
    return {"price_key": key, "history": rows, "jobs": jobs, "suggestions": suggestions,
            "note": None if rows else "Not saved yet: the trade's sample price is used until you set your own."}


# ------------------------------------------------------------------ Sprint 4: Jobs board (Director)

_JOB = re.compile(r"^/jobs/(\d+)$")
_JOB_NEXT = re.compile(r"^/jobs/(\d+)/next$")
_BID = re.compile(r"^/bids/(\d+)$")
_BID_ACT = re.compile(r"^/bids/(\d+)/(send|status|convert|file)$")
_GUIDE = re.compile(r"^/help/guides/([a-z0-9_]{1,64})$")
# What the page may hand est_director_next. Flags must be literal true/false (never "yes" or 1).
# 2026-12-04 (UX review U1): scenarios / choose_scenario / scenario_module - the job page's good / better / best button
NEXT_FLAGS = ("approve", "confirm_sample_prices", "checklist_done", "reviewed", "send", "convert", "ready",
              "without_scope", "skip_audit", "scenarios", "new_quote")
NEXT_TEXT = ("module_id", "send_to", "outcome", "service_date", "choose_scenario", "scenario_module")
NEXT_KEYS = set(NEXT_FLAGS) | set(NEXT_TEXT) | {"answers", "customer", "rev", "confirm"}
# Where the bid files live on the PC or server: the browser gets them through /bids/<id>/file, never the path.
LOCAL_PATHS = ("html_path", "pdf_path")


def _flag(value) -> bool:
    return str(value or "").strip().lower() in ("1", "true", "yes")


def _no_paths(value):
    """Drop local file paths (C:\\Users\\...) from what goes to the browser; say whether a PDF exists instead."""
    if isinstance(value, dict):
        out = {k: _no_paths(v) for k, v in value.items() if k not in LOCAL_PATHS}
        if "pdf_path" in value:
            out["has_pdf"] = bool(value["pdf_path"])
        return out
    if isinstance(value, list):
        return [_no_paths(v) for v in value]
    return value


def _answers(b: dict) -> dict:
    a = b.get("answers")
    if a is None:
        return {}
    if not isinstance(a, dict):
        raise _Refuse(400, "invalid_input", "answers must be an object of question id -> answer")
    return a


def _customer(value) -> dict | None:
    if value in (None, {}):
        return None
    if not isinstance(value, dict):
        raise _Refuse(400, "invalid_input", "customer must be an object with name, email, phone, address")
    return {str(k): ("" if v is None else str(v).strip())[:200] for k, v in value.items()}


def _jobs(m: str, sub: str, req: Request, ctx, conn, see: bool) -> Response:
    """GET  /jobs?mine=1&done=1            est_jobs_board
       POST /jobs {request?, module_id?, answers?, address?, due_date?, customer?}   est_director_start
       GET  /jobs/<id>                     est_job_status, plus the estimate and its latest bid
       POST /jobs/<id>/next {...}          est_director_next (send and convert ask first: confirm=true)"""
    from estimator.bids import service as bids
    from estimator.director import engine as director
    from estimator.estimating import service

    if sub == "/jobs" and m == "GET":
        out = director.board(conn, ctx, mine=_flag(req.query.get("mine")), include_done=_flag(req.query.get("done")))
        # Sprint 10: every lane's progress (plans, symbols, takeoff, runner, reviews) and the board's counts.
        from estimator.api import jobs_board
        prog = jobs_board.progress(conn, ctx, out["jobs"])
        for lane_rows in out["by_lane"].values():
            for r in lane_rows:
                r["progress"] = prog.get(r["id"], {})
        return _json(200, {**redact(out, see), "can_start": ctx.role in service.QUICK_ROLES,
                           "summary": jobs_board.summary(out["jobs"], ctx.user_id),
                           "links": {"plans": nav.can_open(ctx.role, "plans"), "takeoffs": nav.can_open(ctx.role, "takeoffs"),
                                     "estimates": nav.can_open(ctx.role, "estimates")}})

    if sub == "/jobs" and m == "POST":
        if ctx.role not in service.QUICK_ROLES:
            raise _Refuse(403, "permission_denied", f"only {', '.join(service.QUICK_ROLES)} can start a job")
        b = _body(req)
        request, module_id = _opt(b, "request"), _opt(b, "module_id")
        if not request and not module_id:
            raise _Refuse(400, "invalid_input", "say what the job is (e.g. \"wash a 1,000 sq ft driveway\"), or pick "
                                                "a service")
        out = director.start(conn, ctx, request or "", module_id=module_id, answers=_answers(b),
                             address=_opt(b, "address"), due_date=_opt(b, "due_date"),
                             customer=_customer(b.get("customer")), customer_id=_opt(b, "customer_id"))
        return _json(201, _no_paths(redact(out, see)))

    mm = _JOB.match(sub)
    if mm and m == "GET":
        out = director.status(conn, ctx, int(mm.group(1)))
        eid = out["job"]["estimate_id"]
        est = service.get_estimate(conn, ctx, eid) if eid else None
        bid = bids.latest_for_estimate(conn, ctx, eid) if eid else None
        return _json(200, _no_paths(redact({**out, "estimate_detail": est, "bid": bids._public(bid) if bid else None,
                                            "can_open_bids": nav.can_open(ctx.role, "bids"),
                                            # 2026-12-18: field crew look only - the page shows no controls
                                            "can_act": ctx.role in service.QUICK_ROLES}, see)))

    mm = _JOB_NEXT.match(sub)
    if mm and m == "POST":
        jid, b = int(mm.group(1)), _body(req)
        unknown = sorted(set(b) - NEXT_KEYS)
        if unknown:
            raise _Refuse(400, "invalid_input", "the Director doesn't take: " + ", ".join(unknown))
        kw: dict = {}
        for f in NEXT_FLAGS:
            if f in b:
                if not isinstance(b[f], bool):
                    raise _Refuse(400, "invalid_input", f"{f} must be true or false")
                kw[f] = b[f]
        for f in NEXT_TEXT:
            if f in b:
                kw[f] = _opt(b, f)
        if "answers" in b:
            kw["answers"] = _answers(b)
        if "customer" in b:
            kw["customer"] = _customer(b["customer"])
        if b.get("rev") is not None:
            try:
                kw["rev"] = int(b["rev"])
            except (TypeError, ValueError):
                raise _Refuse(400, "invalid_input", "rev must be a whole number") from None
        # The Director asks before emailing a customer or creating a job (ConfirmationRequired): the page shows
        # its question and sends confirm=true only after Yes.
        kw["confirm"] = b.get("confirm") is True
        return _ask_first(lambda: _no_paths(redact(director.next_step(conn, ctx, jid, **kw), see)))

    return _fail(404, "not_found", f"no such Estimator API call: {m} {sub}")


# ------------------------------------------------------------------ Sprint 4: Bids screen

def _bids(m: str, sub: str, req: Request, ctx, conn, see: bool) -> Response:
    """GET  /bids?status=&estimate_id=     bid_list
       GET  /bids/<id>                     bid_preview
       GET  /bids/<id>/file?kind=html|pdf  the bid as the customer sees it (HTML shown sandboxed; PDF downloads)
       POST /bids/<id>/send {to?, message?, confirm?}               bid_send (asks first)
       POST /bids/<id>/status {status}                              bid_set_status
       POST /bids/<id>/convert {customer?, service_date?, confirm?} bid_convert_to_job (asks first)"""
    from estimator.bids import service as bids

    if not nav.can_open(ctx.role, "bids"):
        raise _Refuse(403, "permission_denied", "your role can't open the Bids screen")
    if sub == "/bids" and m == "GET":
        out = bids.list_bids(conn, ctx, status=(req.query.get("status") or "").strip() or None,
                             estimate_id=_int_opt(req.query.get("estimate_id")))
        return _json(200, _no_paths(redact(out, see)))
    mm = _BID.match(sub)
    if mm and m == "GET":
        out = bids.preview(conn, ctx, int(mm.group(1)))
        if out["status"] in ("draft", "sent", "viewed") and out["estimate_id"]:
            from estimator.estimating import picture_prices
            out["pictures_changed"] = picture_prices.pending(conn, ctx, out["estimate_id"])
        return _json(200, _no_paths(redact(out, see)))
    mm = _BID_ACT.match(sub)
    if not mm:
        return _fail(404, "not_found", f"no such Estimator API call: {m} {sub}")
    bid_id, act = int(mm.group(1)), mm.group(2)
    if act == "file" and m == "GET":
        return _bid_file(conn, ctx, bid_id, (req.query.get("kind") or "html").strip().lower())
    if m != "POST":
        return _fail(404, "not_found", f"no such Estimator API call: {m} {sub}")
    b = _body(req)
    if act == "send":
        return _ask_first(lambda: _no_paths(bids.send(conn, ctx, bid_id, to=_opt(b, "to"), message=_opt(b, "message"),
                                                      confirm=b.get("confirm") is True)))
    if act == "status":
        status = _opt(b, "status")
        if not status:
            raise _Refuse(400, "invalid_input", "status is missing (viewed, won, lost, expired or void)")
        return _json(200, _no_paths(bids.set_status(conn, ctx, bid_id, status)))
    return _ask_first(lambda: _no_paths(bids.convert_to_job(conn, ctx, bid_id, confirm=b.get("confirm") is True,
                                                            customer=_customer(b.get("customer")),
                                                            service_date=_opt(b, "service_date"))))


def _bid_file(conn, ctx, bid_id: int, kind: str) -> Response:
    from estimator import config
    from estimator.bids import service as bids

    if kind not in ("html", "pdf"):
        raise _Refuse(400, "invalid_input", "kind is html or pdf")
    b = bids._load(conn, ctx, bid_id)                      # not found / another company's bid
    stored = b["html_path"] if kind == "html" else b["pdf_path"]
    if not stored:
        raise _Refuse(404, "not_found", f"quote {b['number']} has no PDF (the PDF printer wasn't available); "
                                        "use the HTML copy")
    path, root = Path(stored).resolve(), config.data_dir().resolve()
    if root not in path.parents or not path.is_file():      # only files the Estimator wrote, in its own folder
        raise _Refuse(404, "not_found", f"the {kind.upper()} file for quote {b['number']} is missing")
    headers = {"Cache-Control": "no-store", **SECURITY_HEADERS}
    if kind == "html":
        # Shown in a frame on the Bids screen: no scripts, no network, nothing from outside the file itself.
        headers["Content-Security-Policy"] = ("default-src 'none'; img-src data:; style-src 'unsafe-inline'; "
                                              "frame-ancestors 'self'; sandbox")
        return Response(200, "text/html; charset=utf-8", path.read_bytes(), headers)
    headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'; sandbox"
    headers["Content-Disposition"] = f'attachment; filename="{re.sub(r"[^A-Za-z0-9_.-]", "_", b["number"])}.pdf"'
    return Response(200, "application/pdf", path.read_bytes(), headers)


# ------------------------------------------------------------------ Sprint 5: Plans

_PLAN_SET = re.compile(r"^/plan-sets/(\d+)$")
_PLAN_SET_PROCESS = re.compile(r"^/plan-sets/(\d+)/process$")
_PLAN_SET_REMOVE = re.compile(r"^/plan-sets/(\d+)/remove$")
_PLAN_SET_TABLES = re.compile(r"^/plan-sets/(\d+)/(schedules|legends|symbols)$")
_SCHEDULE_ROW = re.compile(r"^/schedule-rows/(\d+)$")
_SHEET = re.compile(r"^/sheets/(\d+)$")
_SHEET_TRADE = re.compile(r"^/sheets/(\d+)/trade-active$")
_SHEET_REMOVE = re.compile(r"^/sheets/(\d+)/remove$")
_SHEET_IMAGE = re.compile(r"^/sheets/(\d+)/image$")
_VP_SCALE = re.compile(r"^/viewports/(\d+)/scale$")
_SHEET_OBJECTS = re.compile(r"^/sheets/(\d+)/objects$")
_SHEET_TILE = re.compile(r"^/sheets/(\d+)/tiles/(\d{1,2})/(\d{1,5})/(\d{1,5})\.png$")
# 2026-12-03 takeoff parity Phase 1: sheet name fixes, scale from a clicked dimension, takeoff import.
_PLAN_SET_RENAME = re.compile(r"^/plan-sets/(\d+)/rename-sheets$")
_PLAN_SET_IMPORT = re.compile(r"^/plan-sets/(\d+)/import-takeoff$")
_PLAN_SET_IMPORT_STAGE = re.compile(r"^/plan-sets/(\d+)/import-takeoff/stage$")
_VP_SCALE_DIM = re.compile(r"^/viewports/(\d+)/scale-from-dimension$")
_SHEET_VIEWS = re.compile(r"^/sheets/(\d+)/viewports$")
_VP_REMOVE = re.compile(r"^/viewports/(\d+)/remove$")
_SHEET_FIND_VIEWS = re.compile(r"^/sheets/(\d+)/find-views$")
_SHEET_APPLY_VIEWS = re.compile(r"^/sheets/(\d+)/apply-views$")
SHEET_FIELDS = ("id", "plan_set_id", "page_no", "sheet_no", "title", "discipline", "revision", "revision_date",
                "units", "width", "height", "confidence")


MAX_VIEW_OBJECTS = 5000           # the plan engine keeps at most 5,000 objects a sheet (pdf_objects.MAX_OBJECTS_PER_SHEET)


def _in_data_dir(path) -> bool:
    from estimator import config
    if not path:
        return False
    p, root = Path(path).resolve(), config.data_dir().resolve()
    return root in p.parents


def _tile_rows(conn, ctx, sheet_id: int) -> tuple[dict, dict]:
    """The sheet and plan set rows for tiles, with any file outside the Estimator's data folder left out."""
    from estimator.drawing_model import store
    s = store._load_sheet(conn, ctx, sheet_id)
    ps = store.load_plan_set(conn, ctx, s["plan_set_id"])
    if not _in_data_dir(s["image_path"]):
        s = {**s, "image_path": None}
    if not _in_data_dir(ps["file_path"]):
        ps = {**ps, "file_path": None}
    return s, ps


def _plans(m: str, sub: str, req: Request, ctx, conn) -> Response:
    """GET  /plans                        every plan set on the company's projects (Plans screen)
       GET  /plan-sets/<id>               plan_status + plan_get_sheets
       GET  /plan-sets/<id>?module_id=<trade>     the sheets with active_for_trade for that trade
       GET  /plan-sets/<id>?module_id=all         the sheets with active_by_trade for every trade
       POST /plan-sets/<id>/process {confirm}     plan_process (asks first; reads in the background)
       POST /plan-sets/<id>/remove {confirm}      remove the plan set and everything from it (asks first)
       GET  /sheets/<id>                  the sheet (with its size, for calibration clicks) + plan_get_viewports
                                          + inactive_trades (the trades this sheet is switched off for)
       POST /sheets/<id>/trade-active {module_id, active}   switch a sheet on/off for one trade (owner, manager, staff)
       POST /sheets/<id>/remove {confirm}         remove one sheet and everything from it (asks first)
       GET  /sheets/<id>/image            the rendered sheet (plan_get_sheet_image), served only from the data folder
       POST /viewports/<id>/scale {scale_note | scale_ratio | calibration: {p1, p2, distance}, confirm}
                                          plan_set_scale (asks first)
       POST /viewports/<id>/scale-from-dimension {x, y, confirm}   plan_scale_from_dimension (asks first)
       POST /sheets/<id>/viewports {bbox: [x0, y0, x1, y1] in sheet inches, label, confirm}
                                          draw a view around one drawing so it gets its own scale (asks first)
       POST /viewports/<id>/remove {confirm}   take off a view a person drew (asks first)
       POST /sheets/<id>/find-views {}        🤖 the vision AI lists the drawings on the sheet (changes nothing)
       POST /sheets/<id>/apply-views {views, calibrate, confirm}   add them as views with scales (asks first)
       POST /plan-sets/<id>/rename-sheets {changes: [{sheet_id, sheet_no?, title?, discipline?}], confirm}
                                          plan_rename_sheets (asks first)
       POST /plan-sets/<id>/import-takeoff/stage?name=<file>   stage a PlanSwift/zzTakeoff/Bluebeam CSV or Excel export
       POST /plan-sets/<id>/import-takeoff {file_path: stage id? | csv_text?, sheet?, columns?, mapping?, confirm}
                                          takeoff_import (asks first): the staged export, or with no file the Bluebeam
                                          markups saved in the plan set's own PDF"""
    from estimator.drawing_model import engine as plan_engine
    from estimator.drawing_model import store
    from estimator.estimating import service

    if not nav.can_open(ctx.role, "plans"):
        raise _Refuse(403, "permission_denied", "your role can't open plans")
    can_edit = ctx.role in store.EDIT_ROLES

    if sub == "/plans" and m == "GET":
        out = []
        for e in service.list_estimates(conn, ctx, limit=200)["estimates"]:
            for ps in store.list_plan_sets(conn, ctx, e["id"])["plan_sets"]:
                out.append({**ps, "estimate_title": e["title"]})
        out.sort(key=lambda p: p["created_at"] or "", reverse=True)
        return _ok(plan_sets=out, count=len(out), engine=plan_engine.engine_info(), can_edit=can_edit)

    mm = _PLAN_SET.match(sub)
    if mm and m == "GET":
        pid = int(mm.group(1))
        st = store.status(conn, ctx, pid)
        est = service.get_estimate(conn, ctx, st["estimate_id"])
        sheets = store.sheets(conn, ctx, pid)["sheets"]
        extra = {}
        # The estimate's trades, priced first then picked-but-not-priced — the same list the
        # takeoff page measures (takeoff_api.py): the plan-set page defaults its trade to the first.
        from estimator.director import engine as director
        from estimator.modules import get_registry
        _reg, _mine, modules = get_registry(), set(), []
        for _mid in [s["module_id"] for s in est["sections"]] + director.planned_trades(conn, ctx, st["estimate_id"]):
            if _mid in _mine:
                continue
            try:
                _mod = _reg.get(_mid)
            except Exception:  # noqa: BLE001 - a module that was removed
                continue
            _mine.add(_mod.id)
            modules.append(_mod.id)
        trade = (req.query.get("module_id") or "").strip() or None
        if trade == "all":
            # "All trades": each sheet says which trades it is on for — only trades with a row
            # appear (no row means active), so the page can show on / off / mixed per sheet.
            from estimator.takeoff import sheet_trades
            states = sheet_trades.list_all_for_plan_set(conn, ctx.company_id, pid)
            for s in sheets:
                by_trade = states.get(s["id"], {})
                s["active_by_trade"] = by_trade
                s["active_for_trade"] = all(by_trade.values())
            extra = {"trade_module_id": trade}
        elif trade:
            # Per-trade sheet activation: each sheet says whether it counts for that trade's takeoff.
            from estimator.takeoff import sheet_trades
            states = {s["sheet_id"]: s["active"]
                      for s in sheet_trades.list_for_plan_set(conn, ctx.company_id, pid, trade)}
            for s in sheets:
                s["active_for_trade"] = states.get(s["id"], True)
            extra = {"trade_module_id": trade}
        return _ok(plan_set=st, sheets=sheets, engine=plan_engine.engine_info(),
                   estimate={"id": est["id"], "title": est["title"], "modules": modules},
                   can_edit=can_edit, **extra)

    mm = _PLAN_SET_TABLES.match(sub)
    if mm and m == "GET":
        # Sprint 9: schedules read from the plans (rows by mark, linked to plan tags) and legends with the dictionary.
        pid, what = int(mm.group(1)), mm.group(2)
        if what == "schedules":
            kind = (req.query.get("type") or "").strip() or None
            return _ok(**{k: v for k, v in store.schedules(conn, ctx, pid, kind).items() if k != "ok"}, can_edit=can_edit)
        if what == "symbols":
            # Sprint 10: symbols found from the legend, with counts (symbol_detections_list).
            from estimator.symbols import service as symbol_service
            q = req.query
            review = (q.get("review") or "").strip().lower()
            got = symbol_service.detections_list(
                conn, ctx, plan_set_id=pid, item_type=(q.get("type") or "").strip() or None,
                sheet_id=int(q["sheet"]) if (q.get("sheet") or "").isdigit() else None,
                room=(q.get("room") or "").strip() or None, status=(q.get("status") or "").strip() or None,
                min_confidence=(q.get("min") or "").strip() or None,
                needs_review=None if not review else review in ("1", "true", "yes"),
                limit=int(q["limit"]) if (q.get("limit") or "").isdigit() else 500,
                offset=int(q["offset"]) if (q.get("offset") or "").isdigit() else 0)
            return _ok(**{k: v for k, v in got.items() if k != "ok"}, can_edit=can_edit)
        return _ok(**{k: v for k, v in store.legends(conn, ctx, pid).items() if k != "ok"}, can_edit=can_edit)

    mm = _SCHEDULE_ROW.match(sub)
    if mm and m == "POST":
        if not can_edit:
            raise _Refuse(403, "permission_denied", "your role can't correct schedules")
        b = _body(req)
        fields = b.get("fields")
        if fields is not None and not isinstance(fields, dict):
            raise _Refuse(400, "invalid_input", "fields must be {column: value}")
        mark = b.get("mark")
        if mark is not None and not isinstance(mark, str):
            raise _Refuse(400, "invalid_input", "mark must be text")
        return _ask_first(lambda: store.update_schedule_row(conn, ctx, int(mm.group(1)), fields=fields, mark=mark,
                                                            confirm=b.get("confirm") is True))

    mm = _PLAN_SET_PROCESS.match(sub)
    if mm and m == "POST":
        b = _body(req)
        pid = int(mm.group(1))
        inline = plan_engine.RUN_INLINE
        return _ask_first(lambda: plan_engine.start(conn, ctx, pid, confirm=b.get("confirm") is True,
                                                    open_conn=None if inline else _open_db))

    mm = _PLAN_SET_REMOVE.match(sub)
    if mm and m == "POST":
        if not can_edit:
            raise _Refuse(403, "permission_denied", "your role can't remove plans")
        from estimator.takeoff import plan_delete
        b = _body(req)
        return _ask_first(lambda: plan_delete.delete_plan_set(conn, ctx, int(mm.group(1)),
                                                              confirm=b.get("confirm") is True))

    mm = _PLAN_SET_RENAME.match(sub)
    if mm and m == "POST":
        if not can_edit:
            raise _Refuse(403, "permission_denied", "your role can't rename sheets")
        b = _body(req)
        changes = b.get("changes")
        if not isinstance(changes, list) or not changes:
            raise _Refuse(400, "invalid_input", "changes must be a list of {sheet_id, sheet_no, title, discipline}")
        pid = int(mm.group(1))
        store.load_plan_set(conn, ctx, pid)                                   # not found / another company's
        for ch in changes:
            if not isinstance(ch, dict):
                raise _Refuse(400, "invalid_input", "each change must be an object")
            s = store._load_sheet(conn, ctx, int(ch.get("sheet_id") or 0))
            if s["plan_set_id"] != pid:
                raise _Refuse(400, "invalid_input", f"sheet {s['id']} isn't in this plan set")
        return _ask_first(lambda: store.rename_sheets(conn, ctx, changes, confirm=b.get("confirm") is True))

    mm = _VP_SCALE_DIM.match(sub)
    if mm and m == "POST":
        if not can_edit:
            raise _Refuse(403, "permission_denied", "your role can't set scales")
        from estimator.takeoff import auto_calibrate
        b = _body(req)
        if not isinstance(b.get("x"), (int, float)) or not isinstance(b.get("y"), (int, float)):
            raise _Refuse(400, "invalid_input", "x and y must be numbers (sheet inches from the top-left)")
        return _ask_first(lambda: auto_calibrate.scale_from_point(conn, ctx, int(mm.group(1)), b["x"], b["y"],
                                                                 confirm=b.get("confirm") is True))

    mm = _PLAN_SET_IMPORT_STAGE.match(sub)
    if mm and m == "POST":
        return _stage_takeoff_export(req, ctx, conn, int(mm.group(1)))

    mm = _PLAN_SET_IMPORT.match(sub)
    if mm and m == "POST":
        from estimator.api import staging
        from estimator.takeoff import measurements as ms
        from estimator.takeoff import takeoff_import
        if ctx.role not in ms.PROPOSE_ROLES:
            raise _Refuse(403, "permission_denied", "only the owner, a manager or a staff member can import takeoffs")
        b = _body(req)
        pid = int(mm.group(1))
        ps = store.load_plan_set(conn, ctx, pid)
        staged = b.get("file_path")
        source = {}
        text = b.get("csv_text")
        if isinstance(staged, str) and staged.strip() and isinstance(text, str) and text.strip():
            raise _Refuse(400, "invalid_input", "give either pasted CSV or a staged file, not both")
        if isinstance(staged, str) and staged.strip():
            source = {"file_path": str(staging.get(staged, ctx, None)), "sheet": _opt(b, "sheet")}
        elif isinstance(text, str) and text.strip():
            source = {"csv_text": text}
            staged = None
        for key in ("columns", "mapping"):
            if b.get(key) is not None and not isinstance(b.get(key), dict):
                raise _Refuse(400, "invalid_input", f"{key} must be an object")
        result = _ask_first(lambda: takeoff_import.import_takeoff(
            conn, ctx, ps["estimate_id"], plan_set_id=pid, columns=b.get("columns") or None,
            mapping=b.get("mapping") or None, confirm=b.get("confirm") is True, **source))
        if staged and "file_path" in source and b.get("confirm") is True:
            staging.drop(staged)
        return result

    mm = _SHEET.match(sub)
    if mm and m == "GET":
        s = store._load_sheet(conn, ctx, int(mm.group(1)))          # not found / another company's sheet
        sheet = {k: s[k] for k in SHEET_FIELDS}
        sheet["has_image"] = bool(s["image_path"])
        ps = store.load_plan_set(conn, ctx, s["plan_set_id"])
        # The sheet's display title carries its plan set's number within the project, like the
        # sheets list does — the Detail tab and the picker must show the same title.
        sheet["title"] = store.display_sheet_title(sheet["title"], ps["id"],
            store.plan_set_number(conn, ctx.company_id, ps["estimate_id"], ps["id"]), ps["file_type"])
        from estimator.plan_engine import tiles
        from estimator.takeoff import sheet_trades
        return _ok(sheet=sheet, viewports=store.viewports(conn, ctx, s["id"])["viewports"],
                   plan_set={"id": ps["id"], "file": ps["original_name"], "estimate_id": ps["estimate_id"],
                             "file_type": ps["file_type"], "status": ps["status"]},
                   found=_found_on_sheet(conn, s["id"]), tiles=tiles.info(*_tile_rows(conn, ctx, s["id"])),
                   inactive_trades=sheet_trades.inactive_for_sheet(conn, ctx.company_id, s["id"]),
                   can_edit=can_edit)

    mm = _SHEET_TRADE.match(sub)
    if mm and m == "POST":
        # Per-trade sheet activation: a plain save, not ask-first — flipping a sheet off for a trade is
        # one click to undo, and it never deletes anything (the sheet stays openable and measurable by hand).
        from estimator.takeoff import sheet_trades
        b = _body(req)
        if not isinstance(b.get("active"), bool):
            raise _Refuse(400, "invalid_input", "active must be true or false")
        return _ok(**sheet_trades.set_active(conn, ctx, int(mm.group(1)), b.get("module_id"), b["active"]))

    mm = _SHEET_VIEWS.match(sub)
    if mm and m == "POST":
        # 2026-12-10 (David, NSB Home): draw a view around one drawing on a sheet so it gets its own scale.
        if not can_edit:
            raise _Refuse(403, "permission_denied", "your role can't change the plans")
        b = _body(req)
        return _ask_first(lambda: store.add_viewport(conn, ctx, int(mm.group(1)), b.get("bbox"), label=_opt(b, "label"),
                                                     confirm=b.get("confirm") is True))

    mm = _SHEET_FIND_VIEWS.match(sub)
    if mm and m == "POST":
        # 2026-12-11 (David): 🤖 Find the views - the vision AI lists the drawings on the sheet (nothing changes) ...
        if not can_edit:
            raise _Refuse(403, "permission_denied", "your role can't change the plans")
        from estimator.takeoff import find_views as fv
        try:
            return _ok(**fv.find_views(conn, ctx, int(mm.group(1))))
        except fv.FindViewsError as exc:
            raise _Refuse(502, "ai_failed", f"the AI couldn't look at the sheet: {exc}")

    mm = _SHEET_APPLY_VIEWS.match(sub)
    if mm and m == "POST":
        # ... then, asked first, they're added as views with their printed scales.
        if not can_edit:
            raise _Refuse(403, "permission_denied", "your role can't change the plans")
        from estimator.takeoff import find_views as fv
        b = _body(req)
        return _ask_first(lambda: fv.apply_views(conn, ctx, int(mm.group(1)), b.get("views"),
                                                 confirm=b.get("confirm") is True))

    mm = _VP_REMOVE.match(sub)
    if mm and m == "POST":
        if not can_edit:
            raise _Refuse(403, "permission_denied", "your role can't change the plans")
        b = _body(req)
        return _ask_first(lambda: store.remove_viewport(conn, ctx, int(mm.group(1)), confirm=b.get("confirm") is True))

    mm = _SHEET_REMOVE.match(sub)
    if mm and m == "POST":
        if not can_edit:
            raise _Refuse(403, "permission_denied", "your role can't remove plans")
        from estimator.takeoff import plan_delete
        b = _body(req)
        return _ask_first(lambda: plan_delete.delete_sheet(conn, ctx, int(mm.group(1)),
                                                           confirm=b.get("confirm") is True))

    mm = _SHEET_OBJECTS.match(sub)
    if mm and m == "GET":
        # Sprint 7: what the plan engine found, with shapes, for the Blueprint Review overlays and layers panel.
        from estimator.plan_engine import layers
        sid, kind = int(mm.group(1)), (req.query.get("kind") or "").strip() or None
        got, offset, page = [], 0, None
        while len(got) < MAX_VIEW_OBJECTS:
            page = store.objects(conn, ctx, sheet_id=sid, kind=kind, include_geometry=True,
                                 limit=store.OBJECT_LIMIT, offset=offset)
            got += page["objects"]
            offset += page["returned"]
            if not page["returned"] or offset >= page["count"]:
                break
        got = got[:MAX_VIEW_OBJECTS]
        # Sprint 10: symbols found from the legend go in their trade's group, with what was found.
        found = {r["drawing_object_id"]: dict(r) for r in conn.execute(
            "SELECT id, drawing_object_id, item_type, trade, label, confidence, needs_review, status, origin"
            " FROM symbol_detections WHERE sheet_id = ? AND company_id = ?", (sid, ctx.company_id))}
        for o in got:
            o["group"] = layers.group_for(o["kind"], o.get("layer"), o.get("block_name"))
            d = found.get(o["id"])
            if d:
                # Sprint 11: the detection id and label, for the Symbols tab and ?symbol=<detection id> links.
                o["symbol"] = {k: d[k] for k in ("item_type", "trade", "label", "confidence", "status", "origin")} | {
                    "detection_id": d["id"], "needs_review": bool(d["needs_review"])}
                if d["trade"] in layers.GROUP_IDS:
                    o["group"] = d["trade"]
        return _ok(sheet_id=sid, objects=got, count=page["count"], returned=len(got), totals=page["totals"],
                   layers=layers.panel(got))

    mm = _SHEET_TILE.match(sub)
    if mm and m == "GET":
        from estimator import config
        from estimator.plan_engine import tiles
        s, ps = _tile_rows(conn, ctx, int(mm.group(1)))
        try:
            path = tiles.render(s, ps, int(mm.group(2)), int(mm.group(3)), int(mm.group(4)), config.data_dir())
        except ValueError as e:
            raise _Refuse(404, "not_found", str(e)) from None
        return Response(200, "image/png", path.read_bytes(), {"Cache-Control": "private, max-age=3600",
                                                               **SECURITY_HEADERS})

    mm = _SHEET_IMAGE.match(sub)
    if mm and m == "GET":
        from estimator import config
        img = store.sheet_image(conn, ctx, int(mm.group(1)))
        if not img.get("ok"):
            raise _Refuse(404, "not_found", img.get("message") or "this sheet has no image")
        path, root = Path(img["path"]).resolve(), config.data_dir().resolve()
        if root not in path.parents or path.suffix.lower() not in (".png", ".jpg", ".jpeg"):
            raise _Refuse(404, "not_found", "this sheet's image isn't in the Estimator's folder")
        ctype = "image/png" if path.suffix.lower() == ".png" else "image/jpeg"
        return Response(200, ctype, path.read_bytes(), {"Cache-Control": "private, max-age=300", **SECURITY_HEADERS})

    mm = _VP_SCALE.match(sub)
    if mm and m == "POST":
        b = _body(req)
        cal = b.get("calibration")
        if cal is not None and not isinstance(cal, dict):
            raise _Refuse(400, "invalid_input", "calibration must be {p1: [x, y], p2: [x, y], distance: \"12'-6\\\"\"}")
        ratio = b.get("scale_ratio")
        return _ask_first(lambda: store.set_scale(conn, ctx, int(mm.group(1)), scale_note=_opt(b, "scale_note"),
                                                  scale_ratio=None if ratio in (None, "") else str(ratio),
                                                  calibration=cal or None, confirm=b.get("confirm") is True,
                                                  scale_note_v=_opt(b, "scale_note_v")))

    return _fail(404, "not_found", f"no such Estimator API call: {m} {sub}")


def _found_on_sheet(conn, sheet_id: int) -> list[dict]:
    """What the plan engine found on a sheet, by kind: how many, and the measured total (feet or square feet) for the
    ones that could be measured. The sheet was already checked to belong to the caller's company."""
    from decimal import Decimal, InvalidOperation

    totals: dict[str, dict] = {}
    for kind, real in conn.execute("SELECT kind, real_units_json FROM drawing_objects WHERE sheet_id = ?", (sheet_id,)):
        t = totals.setdefault(kind, {"kind": kind, "count": 0, "measured": 0, "length_ft": Decimal(0),
                                     "area_sqft": Decimal(0)})
        t["count"] += 1
        if not real:
            continue
        try:
            r = json.loads(real)
            if r.get("length_ft") is not None:
                t["length_ft"] += Decimal(str(r["length_ft"]))
            if r.get("area_sqft") is not None:
                t["area_sqft"] += Decimal(str(r["area_sqft"]))
            t["measured"] += 1
        except (ValueError, InvalidOperation, AttributeError):
            continue
    order = ("room", "wall", "symbol", "dimension", "text", "polygon", "polyline", "line", "opening")
    out = []
    for kind in sorted(totals, key=lambda k: order.index(k) if k in order else 99):
        t = totals[kind]
        out.append({**t, "length_ft": str(t["length_ft"].quantize(Decimal("0.01"))),
                    "area_sqft": str(t["area_sqft"].quantize(Decimal("0.01")))})
    return out


# ------------------------------------------------------------------ Sprint 4: Help (how-to guides)

def _help(m: str, sub: str, req: Request) -> Response:
    """GET /help/guides?q=&screen=   the how-to guides (searchable)
       GET /help/guides/<id>         one guide's steps (Markdown text)"""
    from estimator.ui import help as guides

    if m != "GET":
        return _fail(404, "not_found", f"no such Estimator API call: {m} {sub}")
    if sub == "/help/guides":
        q = (req.query.get("q") or "").strip()[:200]
        found = guides.search(q) if q else guides.list_guides()
        screen = (req.query.get("screen") or "").strip()
        if screen:
            found = [g for g in found if g["screen"] == screen]
        return _ok(guides=found, count=len(found))
    mm = _GUIDE.match(sub)
    if mm:
        return _ok(guide=guides.get_guide(mm.group(1)))
    return _fail(404, "not_found", f"no such Estimator API call: {m} {sub}")


def _int_opt(value) -> int | None:
    if value in (None, "", 0, "0"):
        return None
    try:
        n = int(value)
    except (TypeError, ValueError):
        raise _Refuse(400, "invalid_input", "that should be a whole number") from None
    if n < 1:
        raise _Refuse(400, "invalid_input", "that should be a positive number")
    return n


def _stage_plan(req: Request, ctx, conn, eid: int) -> Response:
    """Receive a plan file from the browser, check it like plan_upload, and hold it until the user confirms."""
    import io

    from estimator.api import staging
    from estimator.drawing_model import store, uploads
    from estimator.errors import ConfirmationRequired
    from estimator.estimating import service

    # Everything that can be refused is refused BEFORE reading a byte of the (up to 300 MB) body.
    if ctx.role not in store.UPLOAD_ROLES:
        raise _Refuse(403, "permission_denied", f"only {', '.join(store.UPLOAD_ROLES)} can upload plans")
    service._load_row(conn, ctx, eid)                       # not found / another company's estimate
    name = (req.query.get("name") or "").strip()
    if not name:
        raise _Refuse(400, "invalid_input", "the file name is missing")
    ext = Path(staging.safe_name(name)).suffix
    if ext not in uploads.EXTENSIONS:
        raise _Refuse(400, "invalid_input", f"{ext or 'files without an extension'} can't be used; plans can be "
                                            "PDF, DXF or DWG (photos of plans aren't supported)")
    length = req.length if req.stream is not None else len(req.body)
    if length <= 0:
        raise _Refuse(400, "invalid_input", f"{name} is empty")
    if length > uploads.MAX_BYTES:
        raise _Refuse(413, "too_large", f"{name} is {length // (1024 * 1024)} MB; the limit is "
                                        f"{uploads.MAX_BYTES // (1024 * 1024)} MB. Split the set or upload the "
                                        "sheets you need")
    supersedes = _int_opt(req.query.get("supersedes"))
    stage_id, path = staging.new(ctx, eid, name)
    try:
        got = staging.receive(req.stream if req.stream is not None else io.BytesIO(req.body), length, path)
        if got != length:
            raise _Refuse(400, "upload_incomplete", "the upload was cut off; please try again")
        try:
            store.upload(conn, ctx, eid, str(path), supersedes, confirm=False)
        except ConfirmationRequired as e:
            question = e.message.replace(" Call again with confirm=true.", "")
            return _ok(needs_confirmation=True, stage_id=stage_id, question=question, details=e.details)
        raise _Refuse(500, "server_error", "the upload wasn't checked; please try again")   # never attach unasked
    except BaseException:
        staging.drop(stage_id)
        raise


def _quick(req: Request, ctx, conn, see: bool) -> Response:
    """Price a quick estimate: answers checked first, then (if needed) the project created, then est_quick_answer."""
    from estimator.estimating import quick, service
    from estimator.modules import get_registry

    if ctx.role not in service.QUICK_ROLES:
        raise _Refuse(403, "permission_denied", f"only {', '.join(service.QUICK_ROLES)} can give quick quotes")
    b = _body(req)
    module_id = str(b.get("module_id") or "").strip()
    if not module_id:
        raise _Refuse(400, "invalid_input", "pick a service")
    mod = get_registry().get(module_id)                     # not_found lists the modules
    if mod.path not in QUICK_PATHS:
        raise _Refuse(400, "invalid_input", f"{mod.name} doesn't have a quick estimate; use a project instead")
    answers = b.get("answers")
    if not isinstance(answers, dict):
        raise _Refuse(400, "invalid_input", "answers must be an object of question id -> answer")
    quick.resolve_answers(mod, answers)                     # bad answers never leave an empty project behind
    eid = _int_opt(b.get("estimate_id"))
    jid = _int_opt(b.get("job_id"))
    if eid is None and jid is not None:
        # 2026-12-04 (human-style test B1): Price it again on the same quick estimate updates the project it made
        # (the Director re-prices with the new answers and works out the next step again), instead of a second project.
        # A quote already approved or sent isn't changed: that one stays as it went out and a new project is made.
        from estimator.director import engine as director
        from estimator.director import jobs as jobstore
        job = jobstore.load_job(conn, ctx, jid)
        est = service.get_estimate(conn, ctx, job["estimate_id"]) if job.get("estimate_id") else None
        if (est and est["status"] in service.EDITABLE_STATUSES and job["module_id"] == module_id
                and job["lane"] in ("quick_quote", "standard_estimate") and job["state"] not in ("done", "cancelled")):
            out = director.next_step(conn, ctx, jid, answers=answers, replace_answers=True)
            est = service.get_estimate(conn, ctx, out["job"]["estimate_id"])
            return _json(200, _no_paths(redact({**est, "warnings": out.get("notes") or [], "job": out["job"],
                                                "next_step": out["next_step"], "created": False, "updated": True}, see)))
    if eid is None:
        # Sprint 4: a new quick quote is a Director job (quick quote lane), so it shows on the Jobs board and the
        # page can carry on to approve, send and convert it - the same steps est_director_start gives in chat.
        from estimator.director import engine as director
        address = _opt(b, "address")
        title = _opt(b, "title") or (f"{mod.name} – {address}" if address else mod.name)
        if len(title) > 200:
            raise _Refuse(400, "invalid_input", "the project name is too long (200 characters at most)")
        out = director.start(conn, ctx, title, module_id=module_id, answers=answers, address=address,
                             due_date=_opt(b, "due_date"), customer_id=_opt(b, "customer_id"),
                             customer=_customer(b.get("customer")))
        est = service.get_estimate(conn, ctx, out["job"]["estimate_id"])
        return _json(201, _no_paths(redact({**est, "warnings": out.get("notes") or [], "job": out["job"],
                                            "next_step": out["next_step"], "created": True}, see)))
    try:
        rev = int(b.get("rev"))
    except (TypeError, ValueError):
        raise _Refuse(400, "invalid_input", "rev is needed to change an existing estimate") from None
    result = quick.answer(conn, ctx, eid, module_id, answers, rev)
    # 2026-12-06 (human-style test, quick deep link): re-pricing an existing estimate updates it, like the
    # job_id path above - the page says "Updated project #N" only when it sees updated.
    return _json(200, {**redact(result, see), "created": False, "updated": True})


def _opt(b: dict, key: str) -> str | None:
    v = b.get(key)
    if v is None:
        return None
    v = str(v).strip()
    if len(v) > 500:
        raise _Refuse(400, "invalid_input", f"{key} is too long")
    return v or None


# ------------------------------------------------------------------ static files

_ASSET_REF = re.compile(rb'((?:src|href)=")([A-Za-z0-9_\-]+\.(?:js|css)|/lexi/widget\.js)(")')


def _versioned_page(page: bytes) -> bytes:
    """index.html as served: every script and style sheet it loads gets ?v=<web build> (2026-11-13). Through the
    Cloudflare tunnel the browser was told to keep .js/.css for 4 hours (Cloudflare replaces our no-cache with
    max-age=14400), so after an update a computer kept running the old screens. A new build is a new address, so
    the new files are always fetched; the page itself is never kept (no-cache, and Cloudflare doesn't cache it)."""
    try:
        v = web_build().encode("ascii")
    except OSError:
        return page
    return _ASSET_REF.sub(lambda m: m.group(1) + m.group(2) + b"?v=" + v + m.group(3), page)


def static(path: str) -> Response:
    if path == APP:   # relative links in index.html need the trailing slash
        return Response(301, "text/plain; charset=utf-8", b"", {"Location": APP + "/", **SECURITY_HEADERS})
    rel = path[len(APP):].lstrip("/") or "index.html"
    if rel.endswith("/"):
        rel += "index.html"
    try:
        target = (WEB_DIR / rel).resolve()
        target.relative_to(WEB_DIR.resolve())
    except (ValueError, OSError):
        return _fail(404, "not_found", "no such file")
    ext = target.suffix.lower()
    if ext not in STATIC_TYPES or not target.is_file():
        # Unknown screens (#/plans etc. are hash routes, but a typed /estimator/plans also works).
        if "." not in Path(rel).name:
            target, ext = WEB_DIR / "index.html", ".html"
        else:
            return _fail(404, "not_found", "no such file")
    data = target.read_bytes()
    if target.name == "index.html":
        data = _versioned_page(data)
    headers = {**SECURITY_HEADERS, "Cache-Control": "no-cache"}
    return Response(200, STATIC_TYPES.get(ext) or mimetypes.guess_type(target.name)[0] or "application/octet-stream",
                    data, headers)
