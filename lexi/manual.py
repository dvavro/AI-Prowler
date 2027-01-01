"""Lexi manual-RAG help (core function, 2026-12-19).

Lexi's main job is making AI-Prowler user-friendly: how-to / setup /
help-me-use questions are answered from the COMPLETE_USER_GUIDE.md
indexed in AI-Prowler's built-in RAG (ChromaDB), via the user's own
API-key provider + policy-filtered read-only RAG search tools.
Answers are grounded, cite the guide section/source, give plain
steps, and offer Take me there / open the app / do-it-for-me
(confirmation gates unchanged). If the guide is not indexed, Lexi
offers to index it with an exact confirmation card -- state-changing,
never silent. If the indexed copy is stale, she answers from it,
says so, and offers to refresh the index. Deterministic instant
help ('how can you help me') stays in session.py, no model.
"""
from __future__ import annotations

import inspect
import os
import re
import secrets
import threading
import time
import unicodedata
from pathlib import Path

from . import answers, debug_log, language, policy, server_limits, spending
from .contracts import redact

GUIDE_NAME = "COMPLETE_USER_GUIDE.md"
# Policy-filtered read-only RAG tools offered to the model. Each is
# re-checked with policy.is_offered before execution; anything else
# the model asks for is refused.
RAG_TOOLS = ("search_documents", "multi_query_search",
             "expand_search_result", "read_document",
             "search_within_directory", "how_to_use_ai_prowler")
_TOOL_DEFS = {
    "search_documents": {
        "name": "search_documents",
        "description": "Semantic search of the indexed knowledge "
                       "base (includes the AI-Prowler user guide).",
        "input_schema": {"type": "object", "properties": {
            "query": {"type": "string"},
            "n_results": {"type": "integer"}}, "required": ["query"]}},
    "multi_query_search": {
        "name": "multi_query_search",
        "description": "Parallel semantic searches, deduplicated.",
        "input_schema": {"type": "object", "properties": {
            "queries": {"type": "array", "items": {"type": "string"}},
            "n_results_each": {"type": "integer"}},
            "required": ["queries"]}},
    "expand_search_result": {
        "name": "expand_search_result",
        "description": "Chunks around a search result.",
        "input_schema": {"type": "object", "properties": {
            "filename": {"type": "string"},
            "chunk_index": {"type": "integer"},
            "window": {"type": "integer"}},
            "required": ["filename", "chunk_index"]}},
    "read_document": {
        "name": "read_document",
        "description": "Read an indexed document.",
        "input_schema": {"type": "object", "properties": {
            "filepath": {"type": "string"}}, "required": ["filepath"]}},
    "search_within_directory": {
        "name": "search_within_directory",
        "description": "Semantic search within one indexed directory.",
        "input_schema": {"type": "object", "properties": {
            "query": {"type": "string"},
            "directory": {"type": "string"}},
            "required": ["query", "directory"]}},
    "how_to_use_ai_prowler": {
        "name": "how_to_use_ai_prowler",
        "description": "Recommended Agentic RAG workflow guide.",
        "input_schema": {"type": "object", "properties": {}}},
}
# Order matters: specific app nouns first, so "crear un trabajo para un
# cliente" offers Jobs (not CRM) and "agregar un cliente" offers CRM.
APP_ROUTES = (("estimator", "/estimator/", "Estimator"),
               ("estimate", "/estimator/", "Estimator"),
               ("estimacion", "/estimator/", "Estimator"),
               ("estimado", "/estimator/", "Estimator"),
               ("cotizacion", "/estimator/", "Estimator"),
               ("presupuesto", "/estimator/", "Estimator"),
               ("service desk", "/desk/", "Service Desk"),
               ("mesa de ayuda", "/desk/", "Service Desk"),
               ("ticket", "/desk/", "Service Desk"),
               ("solicitud de servicio", "/desk/", "Service Desk"),
               ("hr", "/hr_admin/", "HR"), ("employee", "/hr_admin/", "HR"),
               ("empleado", "/hr_admin/", "HR"), ("nomina", "/hr_admin/", "HR"),
               ("recursos humanos", "/hr_admin/", "HR"),
               ("job", "/jobs/", "Jobs"), ("jobs", "/jobs/", "Jobs"),
               ("trabajo", "/jobs/", "Jobs"),
               ("invoice", "/jobs/", "Jobs"),
               ("factura", "/jobs/", "Jobs"), ("ruta", "/jobs/", "Jobs"),
               ("route", "/jobs/", "Jobs"), ("cita", "/jobs/", "Jobs"),
               ("appointment", "/jobs/", "Jobs"),
               ("schedule", "/jobs/", "Jobs"),
               ("horario", "/jobs/", "Jobs"),
               ("calendario", "/jobs/", "Jobs"),
               ("crm", "/crm/", "CRM"), ("customer", "/crm/", "CRM"),
               ("cliente", "/crm/", "CRM"),
               ("seguimiento", "/crm/", "CRM"),
               ("follow up", "/crm/", "CRM"),
               ("remote", "/remote/", "Remote"),
               ("remoto", "/remote/", "Remote"),
               ("telefono", "/remote/", "Remote"))


def _norm(text) -> str:
    t = unicodedata.normalize("NFKD", str(text or "").lower())
    t = "".join(c for c in t if not unicodedata.combining(c))
    return re.sub(r"\s+", " ", re.sub(r"[^a-z0-9 ]+", " ", t)).strip()

# Spanish -> English how-to vocabulary. The guide is English, so a raw
# Spanish query ("¿Cómo creo un trabajo nuevo?") retrieves poorly from
# the English index (live failure 2026-12-19: irrelevant HR chunk).
# Deterministic expansion -- no model call, no spend -- makes the one
# pre-retrieval search bilingual. Keys are _norm() forms (no accents).
ES_PHRASES = {
    "mesa de ayuda": "service desk ticket",
    "solicitud de servicio": "service desk ticket request",
    "recursos humanos": "hr human resources employee",
    "tiempo libre": "time off leave",
    "clave api": "api key provider",
    "mensaje de texto": "sms text message",
    "correo electronico": "email",
    "ventana de tiempo": "time window schedule",
    "dia de servicio": "service date schedule",
    "nuevo trabajo": "new job create job",
    "nuevo cliente": "new customer create customer",
}
ES_TERMS = {
    # verbs (infinitive + common conjugations)
    "crear": "create", "creo": "create", "crea": "create",
    "creando": "create", "hacer": "make create", "hago": "make create",
    "agregar": "add", "agrego": "add", "anadir": "add", "anado": "add",
    "enviar": "send", "envio": "send", "mandar": "send",
    "aprobar": "approve", "apruebo": "approve", "aprobado": "approved",
    "configurar": "configure setup settings",
    "configuro": "configure setup settings",
    "programar": "schedule", "programo": "schedule",
    "agendar": "schedule appointment", "agendo": "schedule appointment",
    "cancelar": "cancel", "cancelo": "cancel",
    "borrar": "delete remove", "borro": "delete remove",
    "eliminar": "delete remove", "editar": "edit change",
    "cambiar": "change edit", "buscar": "search find",
    "busco": "search find", "encontrar": "find",
    "abrir": "open", "abro": "open", "cerrar": "close",
    "pagar": "pay payment", "cobrar": "charge billing invoice",
    "imprimir": "print", "descargar": "download",
    "subir": "upload", "guardar": "save", "guardo": "save",
    "responder": "reply respond", "contesto": "reply",
    "llamar": "call phone", "medir": "measure takeoff",
    "usar": "use", "uso": "use", "instalar": "install setup",
    "conectar": "connect setup", "revisar": "review check",
    "ver": "view see", "poner": "set add", "pongo": "set add",
    "elegir": "pick select choose", "seleccionar": "select pick",
    "completar": "complete finish", "terminar": "finish complete",
    "empezar": "start begin", "pausar": "pause",
    # nouns
    "trabajo": "job jobs", "trabajos": "jobs job",
    "cliente": "customer crm", "clientes": "customers customer crm",
    "factura": "invoice billing", "facturas": "invoices invoice billing",
    "ruta": "route routing", "rutas": "routes route routing",
    "cita": "appointment schedule", "citas": "appointments schedule",
    "estimado": "estimate quote estimator",
    "estimacion": "estimate quote estimator",
    "cotizacion": "quote estimate estimator",
    "presupuesto": "estimate quote budget",
    "empleado": "employee hr staff", "empleados": "employees hr staff",
    "nomina": "payroll hr", "horario": "schedule hours",
    "calendario": "calendar schedule", "mensaje": "message",
    "mensajes": "messages message", "correo": "email",
    "llamada": "call phone", "solicitud": "request ticket",
    "servicio": "service", "precio": "price cost",
    "costo": "cost price", "pago": "payment pay",
    "recibo": "receipt payment", "contrato": "contract",
    "foto": "photo picture", "plano": "plan blueprint drawing",
    "planos": "plans blueprint drawings",
    "medida": "measure measurement takeoff",
    "material": "material", "herramienta": "tool",
    "usuario": "user account", "cuenta": "account user",
    "contrasena": "password sign in", "clave": "key password",
    "ajuste": "setting settings", "ajustes": "settings setting",
    "configuracion": "settings setup configure",
    "guia": "guide manual", "manual": "manual guide",
    "ayuda": "help", "pantalla": "screen page",
    "boton": "button", "pagina": "page screen",
    "ventana": "window", "fecha": "date", "hora": "time hour",
    "dia": "day", "semana": "week", "hoy": "today",
    "manana": "tomorrow morning", "pendiente": "pending",
    "pendientes": "pending", "completado": "completed done",
    "nuevo": "new", "nueva": "new", "telefono": "phone remote",
    "remoto": "remote access", "seguimiento": "follow-up crm",
    "equipo": "crew team", "tecnico": "technician crew",
    "direccion": "address", "nombre": "name",
    "impuesto": "tax", "descuento": "discount",
    "vacaciones": "time off vacation hr",
    "permiso": "permission time off", "rol": "role permission",
    "proveedor": "provider", "modelo": "model provider",
    "voz": "voice", "texto": "text printed",
    "indexar": "index guide", "indice": "index",
}
_STOP = frozenset(
    "how do i can you the a an to of in on for and or is are what where "
    "when me my it this that with from ai prowler complete user guide "
    "como puedo puede se el la los las un una unos unas de en y o que "
    "donde cuando para con por mi me lo le es son esta este eso quiero "
    "necesito favor gracias hola".split())
# Words too generic to prove a chunk is on-topic by themselves.
_WEAK = frozenset(
    "new open page screen button setting settings help use using set "
    "add save view see make create change edit find search check "
    "review start complete finish day time date name".split())


def english_terms(text) -> list:
    """English content terms for a question: translated Spanish terms
    plus any English content words already present, in order."""
    low = " " + _norm(text) + " "
    out = []
    # English only (2026-12-20): no Spanish translation while the
    # flag is off; English content words still pass through.
    spanish = language.spanish_enabled()
    if spanish:
        for phrase, english in ES_PHRASES.items():
            if f" {phrase} " in low:
                out.extend(english.split())
    for tok in _norm(text).split():
        if spanish and tok in ES_TERMS:
            out.extend(ES_TERMS[tok].split())
        elif tok not in _STOP and len(tok) > 2:
            out.append(tok)
    seen, terms = set(), []
    for t in out:
        if t not in seen and t not in _STOP:
            seen.add(t)
            terms.append(t)
    return terms


def expand_query(text, lang="en") -> str:
    """One bilingual pre-retrieval query. Spanish questions carry their
    English guide vocabulary so the English index can match them;
    English questions pass through unchanged. English only
    (2026-12-20): no Spanish expansion while the flag is off."""
    if not language.spanish_enabled():
        return str(text or "")
    terms = english_terms(text)
    spanish = lang == "es" or any(
        tok in ES_TERMS for tok in _norm(text).split())
    if not spanish or not terms:
        return str(text or "")
    return (f"{text} | English guide search: how to "
            f"{' '.join(terms)} in AI-Prowler")


def _stem(tok: str) -> str:
    for suf in ("ing", "ed", "es", "s"):
        if len(tok) > len(suf) + 3 and tok.endswith(suf):
            return tok[:-len(suf)]
    return tok


def _term_matches(term: str, chunk_tokens: set) -> bool:
    stem = _stem(term)
    if stem in chunk_tokens or term in chunk_tokens:
        return True
    # prefix match for estimate/estimator, configur*/routing etc.
    return len(stem) >= 5 and any(
        t.startswith(stem[:6]) or stem.startswith(t[:6])
        for t in chunk_tokens if len(t) >= 5)


def chunk_relevance(question, section: str, body: str,
                    similarity=None) -> float:
    """0..1 topical relevance of one guide chunk to the question.

    Lexical overlap on strong (non-generic) English terms is the gate:
    an HR chunk scores 0 for "create a new job" however the embedding
    ranked it. Similarity only decides when the question has no strong
    known terms (unknown vocabulary), and a very low similarity vetoes
    a single weak overlap."""
    terms = [t for t in english_terms(question) if t not in _WEAK]
    if not terms:
        if similarity is None:
            return 0.5
        return 1.0 if similarity >= 0.30 else 0.0
    tokens = {_stem(t) for t in _norm(f"{section} {body}").split()}
    hits = sum(1 for t in terms if _term_matches(t, tokens))
    if hits == 0:
        return 0.0
    score = hits / len(terms)
    if similarity is not None and similarity < 0.12 and hits < 2:
        return 0.0
    return max(score, 0.34)  # one strong hit is on-topic


RELEVANCE_MIN = 0.30
STATUS_TTL_SEC = 300.0
NOT_INDEXED_TTL_SEC = 60.0

# -- cold RAG search gate (2026-12-20 live failure) ------------------
# First search_documents after startup pays Chroma/embedding init
# under the RAG lock (warm: ~0.7s; cold: past the old 60s executor
# bound). The old path ran up to 3 sequential searches with no
# timeout_sec and no overall deadline, abandoned workers kept holding
# the lock, and repeats queued silently behind the session lock.
# Now: explicit per-search timeout + overall manual deadline, ONE
# actual search worker at a time (identical concurrent searches
# coalesce onto it; different ones queue visibly and spawn nothing
# while an abandoned worker still holds the RAG lock), and a
# nonblocking single-flight prewarm on Lexi greet/session so the
# cold init usually happens before the first question.
SEARCH_TIMEOUT_SEC = 25.0     # caller wait bound, one search
MANUAL_DEADLINE_SEC = 50.0    # overall manual answer bound
PREWARM_TIMEOUT_SEC = 180.0   # background cold-init wait bound
# The worker's own executor bound stays long: if it expired first,
# the gate would free while the abandoned Chroma worker still held
# the RAG lock and the next search would pile up behind it.
WORKER_TIMEOUT_SEC = 240.0


def _env_float(name, default):
    try:
        return max(0.1, float(os.environ.get(name) or default))
    except ValueError:
        return float(default)


def search_timeout_sec():
    return _env_float("LEXI_MANUAL_SEARCH_TIMEOUT_SEC",
                      SEARCH_TIMEOUT_SEC)


def manual_deadline_sec():
    from . import key_help
    return _env_float("LEXI_MANUAL_DEADLINE_SEC", 240.0 if key_help.which() == "open" else MANUAL_DEADLINE_SEC)


class ManualSearchError(Exception):
    """Distinct manual failure kinds; plain text lives in answer()."""

    def __init__(self, kind, detail=""):
        super().__init__(detail or kind)
        self.kind = kind
        self.detail = detail


_gate_lock = threading.Lock()
_inflight = {}        # key -> entry (one actual worker)
_active_key = None    # key of the single running search worker
_rag_warm = False     # a search has completed in this process
_prewarm = {"running": False, "done": False, "error_kind": "",
            "started_at": 0.0, "duration_ms": None}


def reset_search_state_for_tests():
    global _active_key, _rag_warm
    with _gate_lock:
        _inflight.clear()
        _active_key = None
        _rag_warm = False
        _prewarm.update(running=False, done=False, error_kind="",
                        started_at=0.0, duration_ms=None)


def search_state() -> dict:
    with _gate_lock:
        return {"warm": _rag_warm, "active": _active_key is not None,
                "prewarm_running": _prewarm["running"],
                "prewarm_done": _prewarm["done"]}


def _call_search(executor, query, n):
    """One executor search; explicit long worker bound when supported."""
    call = executor.call_tool
    try:
        params = inspect.signature(call).parameters
    except (TypeError, ValueError):
        params = {}
    if "timeout_sec" in params:
        return str(call("search_documents",
                        {"query": query, "n_results": n},
                        timeout_sec=WORKER_TIMEOUT_SEC))
    return str(call("search_documents",
                    {"query": query, "n_results": n}))


def run_search(executor, query, n=8, timeout=None, progress=None,
               request_id="", stage="topic", identity_key=""):
    """Bounded, coalescing, single-worker guide search.

    Identical concurrent searches share the one worker's result;
    a different search waits (progress: initializing) instead of
    spawning a second worker behind the RAG lock. Caller timeout
    raises ManualSearchError; the worker itself is never duplicated.
    """
    global _active_key, _rag_warm
    timeout = search_timeout_sec() if timeout is None else float(timeout)
    key = (str(identity_key), _norm(query), int(n))
    started = time.perf_counter()
    deadline = started + timeout
    progress_every = _env_float("LEXI_MANUAL_PROGRESS_SEC", 4.0)
    last_progress = 0.0
    queued = False
    coalesced = False
    entry = None
    while True:
        with _gate_lock:
            existing = _inflight.get(key)
            if existing is not None:
                entry = existing
                coalesced = entry["owner"] != request_id or queued
                break
            if _active_key is None:
                entry = {"event": threading.Event(), "result": None,
                         "error": None, "owner": request_id,
                         "stage": stage,
                         "started": time.perf_counter()}
                _inflight[key] = entry
                _active_key = key
                break
            queued = True
        # Another search worker holds the RAG lock: queue visibly,
        # spawn nothing (abandoned-worker pile-up was the failure).
        if time.perf_counter() >= deadline:
            debug_log.log_event(
                "search_timeout", request_id, search_stage=stage,
                error_kind="manual_initializing", queued=True,
                duration_ms=int((time.perf_counter() - started) * 1000))
            raise ManualSearchError(
                "manual_initializing",
                "queued behind an in-flight manual search")
        if progress and time.perf_counter() - last_progress >= \
                min(progress_every, 1.0):
            progress("manual_initializing")
            last_progress = time.perf_counter()
        time.sleep(0.05)

    if coalesced:
        debug_log.log_event("search_coalesced", request_id,
                            search_stage=stage, queued=queued)
    if entry["owner"] == request_id and not coalesced:
        debug_log.log_event("search_start", request_id,
                            search_stage=stage, queued=queued,
                            warm=_rag_warm, timeout_sec=timeout)

        def _worker():
            global _active_key, _rag_warm
            try:
                entry["result"] = _call_search(executor, query, n)
                with _gate_lock:
                    _rag_warm = True
            except BaseException as e:  # noqa: BLE001 - re-raised
                entry["error"] = e
            finally:
                with _gate_lock:
                    _inflight.pop(key, None)
                    if _active_key == key:
                        _active_key = None
                entry["event"].set()

        threading.Thread(target=_worker, daemon=True,
                         name="lexi-manual-search").start()

    while not entry["event"].wait(0.05):
        now = time.perf_counter()
        if now >= deadline:
            kind = ("manual_initializing"
                    if (queued or coalesced or not _rag_warm
                        or _prewarm["running"])
                    else "manual_search_timeout")
            debug_log.log_event(
                "search_timeout", request_id, search_stage=stage,
                error_kind=kind, queued=queued, coalesced=coalesced,
                duration_ms=int((now - started) * 1000))
            raise ManualSearchError(
                kind, f"search exceeded {timeout:.0f}s caller bound")
        if progress and now - started >= 1.0 and \
                now - last_progress >= progress_every:
            progress("manual_initializing" if not _rag_warm
                     else "manual_searching")
            last_progress = now
    duration_ms = int((time.perf_counter() - started) * 1000)
    if entry["error"] is not None:
        err = entry["error"]
        low = str(err).lower()
        kind = ("manual_search_timeout"
                if "timed out" in low or "timeout" in low
                else "manual_unavailable")
        debug_log.log_event("search_error", request_id,
                            search_stage=stage, error_kind=kind,
                            duration_ms=duration_ms,
                            detail=str(err)[:200])
        raise ManualSearchError(kind, str(err)[:300]) from err
    debug_log.log_event("search_done", request_id, search_stage=stage,
                        duration_ms=duration_ms, queued=queued,
                        coalesced=coalesced,
                        result_chars=len(entry["result"] or ""))
    return entry["result"] or ""


def parse_howto_request(text):
    """How-to/setup/help-me-use intent -> 'en'/'es'/None.

    Anchored phrases only: 'how is the weather', 'how many jobs',
    and the instant-help intent never route here."""
    low = " " + _norm(text) + " "
    es = (" como puedo ", " como hago ", " como se ", " como uso ",
          " donde esta ", " donde encuentro ", " ayudame a usar ",
          " explicame como ", " como configuro ", " como creo ",
          " como agrego ", " como envio ")
    if any(p in low for p in es):
        # English only (2026-12-20): gated off; the session's
        # English-only reply handles Spanish input first.
        return "es" if language.spanish_enabled() else None
    en = (" how do i ", " how can i ", " how to ", " how does ",
          " where do i ", " where is the setting", " show me how ",
          " help me use ", " explain how ", " steps to ",
          " guide me through ", " how do you ", " where can i find ")
    if any(p in low for p in en):
        return "en"
    return None


def parse_index_guide_request(text) -> bool:
    low = " " + _norm(text) + " "
    if any(p in low for p in (
            " index the user guide ", " index the guide ",
            " index the manual ", " update the manual index ",
            " refresh the guide index ", " reindex the guide ")):
        return True
    # Spanish phrases only if Spanish is re-enabled (2026-12-20).
    return language.spanish_enabled() and any(p in low for p in (
        " indexa la guia ", " actualiza el indice de la guia "))


def guide_candidates():
    here = Path(__file__).resolve().parent.parent
    return [here / GUIDE_NAME,
            Path(r"C:\Program Files\AI-Prowler") / GUIDE_NAME,
            Path.home() / "Documents" / "AI-Prowler" / GUIDE_NAME]


def find_guide():
    for p in guide_candidates():
        try:
            if p.is_file():
                return p
        except OSError:
            continue
    return None


def guide_disk_info(path=None) -> dict:
    p = Path(path) if path else find_guide()
    if not p or not p.is_file():
        return {"path": str(p or ""), "version": "", "mtime": 0.0}
    version = ""
    try:
        head = p.read_text(encoding="utf-8", errors="replace")[:2000]
        version = title_version(head)
    except OSError:
        pass
    return {"path": str(p), "version": version,
            "mtime": p.stat().st_mtime}


# Version only from the guide's title block (2026-12-20): the old
# "first 'Version N' anywhere" read changelog lines like "Version 9.2.0"
# and flagged a current guide as out of date.
_TITLE_VERSION = re.compile(
    r"^\s*#{1,3}\s*(?:.*?Complete User Guide\s*[-—–:]?\s*)?Version\s+"
    r"([0-9]+(?:\.[0-9]+)+)", re.M | re.I)


def title_version(text: str) -> str:
    """Version from the first few lines (the title block) only."""
    head = "\n".join(str(text or "").splitlines()[:6])
    m = _TITLE_VERSION.search(head)
    return m.group(1) if m else ""


def parse_guide_chunks(search_text: str) -> list:
    """Guide copies found in search_documents output. A copy's version
    is read only from its first chunk's title block."""
    out = []
    text = search_text or ""
    heads = list(re.finditer(
            r"\[SOURCE:\s*([^\]|]*" + re.escape(GUIDE_NAME) +
            r")\s*\|\s*chunk\s+(\d+)/(\d+)"
            r"(?:\s*\|\s*modified\s+([0-9-]+))?[^\]]*\]",
            text))
    for i, m in enumerate(heads):
        row = {"source": m.group(1).strip(),
               "chunk": int(m.group(2)),
               "chunks": int(m.group(3)),
               "modified": m.group(4) or ""}
        end = heads[i + 1].start() if i + 1 < len(heads) else len(text)
        body = text[m.end():end]
        v = title_version(body.lstrip("\n")) if row["chunk"] == 1 else ""
        if not v:
            # The title phrase itself (chunk headers repeat it).
            tm = re.search(r"Complete User Guide\s*[-—–:]?\s*(?:\n\s*#*\s*)?"
                           r"Version\s+([0-9]+(?:\.[0-9]+)+)", body)
            v = tm.group(1) if tm else ""
        if v:
            row["version"] = v
        out.append(row)
    return out


def _same_file(a: str, b: str) -> bool:
    na = str(a or "").replace("\\", "/").lower().rstrip("/")
    nb = str(b or "").replace("\\", "/").lower().rstrip("/")
    return bool(na and nb) and (na == nb or na.endswith("/" + nb) or
                                nb.endswith("/" + na))


def guide_status_from_search(search_text: str, disk: dict) -> dict:
    copies = parse_guide_chunks(search_text)
    if not copies:
        return {"indexed": False, "stale": False, "chunks": 0,
                "indexed_version": "", "copies": [],
                "disk_version": disk.get("version", ""),
                "guide_path": disk.get("path", "")}
    # The copy of the guide file on disk wins over an old copy from
    # another folder (2026-12-20 false "out of date": a V910 copy).
    mine = [c for c in copies if _same_file(c["source"], disk.get("path"))]
    pool = mine or copies
    latest = dict(max(pool, key=lambda c: (c.get("modified", ""),
                                           c.get("chunks", 0))))
    if not latest.get("version"):
        latest["version"] = next(
            (c["version"] for c in pool if c.get("version") and
             c["source"] == latest["source"]), "")
    stale = False
    if disk.get("version") and latest.get("version") and \
            latest["version"] != disk["version"]:
        stale = True
    if disk.get("mtime") and latest.get("modified"):
        import datetime
        disk_day = datetime.date.fromtimestamp(disk["mtime"]).isoformat()
        if latest["modified"] < disk_day:
            stale = True
    return {"indexed": True, "stale": stale,
            "chunks": latest["chunks"],
            "indexed_version": latest.get("version", ""),
            "copies": copies, "disk_version": disk.get("version", ""),
            "guide_path": disk.get("path", "")}


def _section_of(chunk_text: str) -> str:
    for line in (chunk_text or "").splitlines():
        m = re.match(r"\s*#{1,4}\s+(.+)", line)
        if m:
            return m.group(1).strip()[:120]
    return ""


def guide_chunks(search_text: str) -> list:
    """Guide chunks with section/body/similarity from search output.

    Live shape: a "[n] COMPLETE_USER_GUIDE.md chunk a/b similarity: s"
    header line, then "[SOURCE: ... | chunk a/b | modified d]", then
    the chunk body. Similarity is optional in older/fake output."""
    text = search_text or ""
    chunks = []
    pattern = re.compile(
        r"(?:similarity[: ]+([0-9]*\.?[0-9]+)[^\n]*\n)?"
        r"\[SOURCE:\s*([^\]]*" + re.escape(GUIDE_NAME) + r"[^\]]*)\]"
        r"(.*?)(?=\n\[\d+\]\s|\n\[SOURCE:|\Z)", re.S)
    for m in pattern.finditer(text):
        body = m.group(3).strip()
        sim = None
        if m.group(1):
            try:
                sim = float(m.group(1))
            except ValueError:
                sim = None
        if sim is None:  # similarity inside the source bracket/head
            sm = re.search(r"similarity[: ]+([0-9]*\.?[0-9]+)",
                           m.group(2) + body[:120])
            if sm:
                sim = float(sm.group(1))
        chunks.append({"section": _section_of(body), "body": body,
                       "similarity": sim, "source": m.group(2).strip()})
    return chunks


def relevant_chunks(search_text: str, question: str) -> list:
    """Only guide chunks actually on-topic for the question, best
    first. Irrelevant chunks are never cited, excerpted, or handed
    to the model as if they answered the question."""
    scored = []
    for chunk in guide_chunks(search_text):
        score = chunk_relevance(question, chunk["section"],
                                chunk["body"], chunk["similarity"])
        if score >= RELEVANCE_MIN:
            scored.append(dict(chunk, relevance=score))
    scored.sort(key=lambda c: -c["relevance"])
    return scored


# --- exact-text search of the guide file (2026-12-20) -----------------
# Claude answers how-to questions well because it greps the guide and
# reads around the hit; Lexi only had the vector search, which ranks
# whole chunks by meaning and often misses the one section with the
# steps. This reads the guide file on disk, splits it by headings into
# sections (long ones into ~1,800-character pieces, each keeping its
# heading path), and scores them on the question's words -- a heading
# hit counts most. No tools, no spend; runs alongside the RAG search.
FILE_BLOCK_CHARS = 1800
# The product's own name is in every section: never a signal.
_APP_WORDS = frozenset({"ai", "prowler", "aiprowler", "app", "apps"})
_guide_cache = {"path": "", "mtime": 0.0, "blocks": []}


def _guide_blocks(path) -> list:
    p = Path(path)
    st = p.stat().st_mtime
    if _guide_cache["path"] == str(p) and _guide_cache["mtime"] == st:
        return _guide_cache["blocks"]
    lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
    blocks, trail, buf = [], [], []

    def flush():
        body = "\n".join(buf).strip()
        if body:
            heading = " > ".join(trail[-2:])
            # split long sections at paragraph breaks
            parts, cur = [], ""
            for para in re.split(r"\n\s*\n", body):
                if cur and len(cur) + len(para) > FILE_BLOCK_CHARS:
                    parts.append(cur)
                    cur = ""
                cur = (cur + "\n\n" + para).strip()
            if cur:
                parts.append(cur)
            for part in parts:
                blocks.append({"section": heading, "body": part})
        buf.clear()

    for line in lines:
        m = re.match(r"^(#{1,4})\s+(.+?)\s*#*\s*$", line)
        if m:
            flush()
            level = len(m.group(1))
            trail[:] = trail[:level - 1] + [m.group(2).strip()]
            continue
        buf.append(line)
    flush()
    _guide_cache.update(path=str(p), mtime=st, blocks=blocks)
    return blocks


def guide_file_chunks(question: str, path=None, limit: int = 3) -> list:
    """Best guide sections for the question, from the file on disk."""
    p = Path(path) if path else find_guide()
    try:
        if not p or not p.is_file():
            return []
        blocks = _guide_blocks(p)
    except OSError:
        return []
    all_terms = [t for t in english_terms(question)
                 if t not in _APP_WORDS]
    terms = [t for t in all_terms if t not in _WEAK]
    weak = [t for t in all_terms if t in _WEAK]
    if not terms:
        return []
    scored = []
    for b in blocks:
        head_tokens = {_stem(t) for t in _norm(b["section"]).split()}
        body_tokens = {_stem(t) for t in _norm(b["body"]).split()}
        head = sum(1 for t in terms if _term_matches(t, head_tokens))
        body = sum(1 for t in terms if _term_matches(t, body_tokens))
        if not (head or body):
            continue
        # Weak words ("create", "new", "add") alone prove nothing, but in
        # a heading next to a strong hit they pick the how-to section.
        whead = sum(1 for t in weak if t in head_tokens)
        wbody = sum(1 for t in weak if _term_matches(t, body_tokens))
        score = 3.0 * head + body + (1.0 * whead if head else 0) + \
            0.25 * wbody
        if body == len(terms):
            score += 1.0
        scored.append((score, b))
    scored.sort(key=lambda x: -x[0])
    out = []
    for score, b in scored[:limit]:
        rel = chunk_relevance(question, b["section"], b["body"], None)
        if rel < RELEVANCE_MIN:
            continue
        out.append({"section": b["section"], "body": b["body"],
                    "similarity": None, "source": str(p),
                    "relevance": rel, "file_score": score,
                    "origin": "guide_file"})
    return out


def merge_chunks(rag: list, file_hits: list, limit: int = 5) -> list:
    """File hits first when they're stronger matches on headings, RAG
    chunks otherwise; one entry per section."""
    seen, out = set(), []
    for c in sorted(file_hits, key=lambda c: -c.get("file_score", 0)) + rag:
        key = (c.get("section") or "", (c.get("body") or "")[:80])
        if c.get("section") and any(c["section"] == s for s, _b in seen):
            continue
        if key in seen:
            continue
        seen.add(key)
        out.append(c)
        if len(out) >= limit:
            break
    return out


def _sources_from_chunks(chunks: list) -> list:
    sources, seen = [], set()
    for chunk in chunks:
        section = chunk.get("section") or ""
        label = "Complete User Guide" + (f" — {section}" if section else "")
        if label not in seen:
            seen.add(label)
            sources.append({"tool": "search_documents", "label": label,
                            "record_id": "", "route": "",
                            "exact": False})
    return sources


def _guide_sources(search_text: str, question: str = "") -> list:
    chunks = (relevant_chunks(search_text, question) if question
              else guide_chunks(search_text))
    return _sources_from_chunks(chunks)


# Spanish app-offer words in APP_ROUTES: skipped while English
# only (2026-12-20), so a Spanish noun in an English question
# never steers the offer; English words above still match.
_ES_ROUTE_WORDS = frozenset(
    "estimacion estimado cotizacion presupuesto mesa de ayuda "
    "solicitud de servicio empleado nomina recursos humanos "
    "trabajo factura ruta cita horario calendario cliente "
    "seguimiento remoto telefono".split()) | frozenset({
        "mesa de ayuda", "solicitud de servicio",
        "recursos humanos"})


def _app_offer(text: str):
    low = " " + _norm(text) + " "
    for word, route, label in APP_ROUTES:
        if word in _ES_ROUTE_WORDS and \
                not language.spanish_enabled():
            continue
        if (f" {word} " in low or f" {word}s " in low
                or f" {word}es " in low):
            return route, label
    return "", ""


def _tab_offer(text: str, here: str = "", server: bool = False) -> str:
    """The tab of the AI-Prowler window this asks about ('links & analysis'), or ''. A one-word name counts only with "tab" after it, or
    beside that window: "the settings page" in Jobs is the one of Jobs. (2026-12-28: "what is the Links and Analysis page for?" offered to
    open Lexi, so "Take me there" opened her web page.)"""
    from . import app_pages
    low = " " + app_pages.tab_key(text).replace(" and ", " & ") + " "
    names = {k: k for k in app_pages.DESKTOP if k != ("home" if server else "server")}
    names.update({"links": "links & analysis", "quick links": "links & analysis", "indexing": "index docs"})
    for name in sorted(names, key=len, reverse=True):
        kind = re.search(rf" {re.escape(name)} (tab|page|screen)s? ", low)
        if kind and (kind[1] == "tab" or " " in name or here == "desktop_gui") or f" {name} " in low and "&" in name:
            return names[name]
    return ""


def _place_offer(session, text: str) -> dict:
    """Where "Take me there" goes after an answer from the guide: {"tab"} of the AI-Prowler window or {"route"} of an app, with its label.
    {} when there is no such place, or this person can't go there: then nothing is offered."""
    from . import app_pages
    identity = getattr(session, "identity", None)
    here, server = (getattr(session, "location", None) or {}).get("app") or "", server_limits.on_server(identity)
    tab = _tab_offer(text, here, server) if server_limits.can_setup(identity) else ""
    if tab:
        return {"tab": tab, "label": app_pages.DESKTOP[tab]["label"]}
    route, label = _app_offer(text)
    if route == "/hr_admin/" and server and not server_limits.at_least(identity, "manager"):
        route = "/hr_portal/"
    if not route or server_limits.app_block(identity, route.strip("/")):
        return {}
    return {"route": route, "label": label}


class ManualEngine:
    """Manual-RAG answers on the operate engine's provider/executor."""

    def __init__(self, operate_engine, guide_path=None, now_fn=time.time):
        self.operate = operate_engine
        self.guide_path = guide_path
        self.now = now_fn
        # (saved_at, disk_key, status) -- see _cached_status.
        self._status_cache = None
        # Call counts for the last answer(), for latency tests/report.
        self.last_retrieval = {}
        self.last_diagnostics = {}

    # -- plumbing ---------------------------------------------------
    def _executor(self, session):
        return self.operate._executor_for(session.identity)

    def _close(self, executor):
        if getattr(self.operate, "executor", None) is None:
            try:
                executor.close()
            except Exception:
                pass

    # -- guide status (cached; one search in the happy path) --------
    def _disk_key(self, disk):
        return (disk.get("path", ""), disk.get("version", ""),
                disk.get("mtime", 0.0))

    def _cached_status(self, disk):
        """Fresh cached status, or None. Keyed on the guide file's
        path/version/mtime, so a guide update (stale check) or a
        re-index test fixture change invalidates it immediately."""
        if not self._status_cache:
            return None
        saved_at, key, status = self._status_cache
        if key != self._disk_key(disk):
            return None
        ttl = STATUS_TTL_SEC if status.get("indexed") \
            else NOT_INDEXED_TTL_SEC
        if self.now() - saved_at > ttl:
            return None
        return dict(status)

    def _remember_status(self, disk, status):
        self._status_cache = (self.now(), self._disk_key(disk),
                              dict(status))
        return status

    def invalidate_status(self):
        self._status_cache = None

    def _status_search(self, executor, disk, search_fn=None,
                       session=None):
        if search_fn is not None:
            out = search_fn("AI-Prowler Complete User Guide", 5,
                            stage="status")
        else:
            if isinstance(getattr(self, "last_retrieval", None), dict) and \
                    "search_documents" in self.last_retrieval:
                self.last_retrieval["search_documents"] += 1
            out = run_search(
                executor, "AI-Prowler Complete User Guide", 5,
                request_id="status-" + secrets.token_hex(4),
                stage="status",
                identity_key=self._identity_key(session)
                if session is not None else "")
        return self._remember_status(
            disk, guide_status_from_search(out, disk))

    def status(self, session, executor=None, force=False) -> dict:
        disk = guide_disk_info(self.guide_path)
        if not force:
            cached = self._cached_status(disk)
            if cached is not None:
                return cached  # no executor connect at all
        own = executor is None
        executor = executor or self._executor(session)
        try:
            return self._status_search(executor, disk, session=session)
        finally:
            if own:
                self._close(executor)


    def index_offer(self, session, lang="en", stale=False) -> dict:
        """Exact confirmation card to index/refresh the guide.
        index_path is never offered to the model; this deterministic
        server proposal + tap approval is the gate."""
        if server_limits.on_server(session.identity) and not \
                server_limits.at_least(session.identity, "manager"):
            return {"text": ("The AI-Prowler user guide isn't indexed on this "
                             "server yet, so I can't answer from the manual. "
                             "The owner or a manager can ask me to index it."),
                    "deterministic": True, "manual": True}
        disk = guide_disk_info(self.guide_path)
        path = disk["path"] or GUIDE_NAME
        summary = (f"Index the AI-Prowler user guide ({GUIDE_NAME}) "
                   "into the built-in knowledge base and track it "
                   "for updates, so Lexi can answer how-to "
                   "questions from the manual.")
        card = session.create_pending(
            tool="index_path", summary=summary,
            payload={"args": {"directory": path, "recursive": False,
                              "track": True}})
        session._operate_continuation = {
            "manual_index": True,
            "call": {"name": "index_path",
                     "args": {"directory": path, "recursive": False,
                              "track": True}},
            "messages": [], "executed": [], "failures": []}
        if lang == "es" and language.spanish_enabled():
            text = ("La guia del usuario todavia no esta indexada en "
                    "la base de conocimiento, asi que no puedo "
                    "responder desde el manual. ¿Quieres que la "
                    "indexe? Revisa la tarjeta exacta y toca "
                    "Aprobar; nada se indexa sin tu aprobacion.")
        else:
            text = ("The user guide isn't indexed in AI-Prowler's "
                    "knowledge base yet, so I can't answer from "
                    "the manual. Want me to index it? Check the "
                    "exact card and tap Approve -- nothing is "
                    "indexed without your approval. Setup help "
                    "and summaries still work meanwhile.")
        return {"text": text, "pending": card,
                "deterministic": True, "manual": True}

    # -- prewarm (cold RAG init before the first question) ----------
    def _identity_key(self, session):
        ident = getattr(session, "identity", {}) or {}
        return f"{ident.get('mode', 'personal')}:{session.user_id}"

    def prewarm(self, session, reason="greet") -> dict:
        """Nonblocking single-flight cold-RAG warm-up.

        Starts at most one background guide search per process;
        concurrent greets/searches coalesce or queue behind it via
        run_search instead of piling workers onto the RAG lock.
        Injected-executor (test) engines prewarm only when
        LEXI_MANUAL_PREWARM=1, so unit/E2E fakes stay untouched
        unless a test explicitly asks for the cold path.
        """
        flag = os.environ.get("LEXI_MANUAL_PREWARM", "").strip()
        if flag == "0":
            return {"started": False, "reason": "disabled"}
        if getattr(self.operate, "executor", None) is not None \
                and flag != "1":
            return {"started": False, "reason": "injected_executor"}
        with _gate_lock:
            if _rag_warm or _prewarm["done"]:
                return {"started": False, "reason": "warm"}
            if _prewarm["running"]:
                return {"started": False, "reason": "running"}
            _prewarm.update(running=True, started_at=time.time(),
                            error_kind="")
        request_id = "prewarm-" + secrets.token_hex(4)

        def _run():
            started = time.perf_counter()
            debug_log.log_event("prewarm_start", request_id,
                                reason=reason)
            executor = None
            try:
                executor = self._executor(session)
                run_search(
                    executor, "AI-Prowler Complete User Guide", 5,
                    timeout=_env_float("LEXI_MANUAL_PREWARM_TIMEOUT_SEC",
                                       PREWARM_TIMEOUT_SEC),
                    request_id=request_id, stage="prewarm",
                    identity_key=self._identity_key(session))
                with _gate_lock:
                    _prewarm.update(
                        running=False, done=True,
                        duration_ms=int(
                            (time.perf_counter() - started) * 1000))
                debug_log.log_event(
                    "prewarm_done", request_id, reason=reason,
                    duration_ms=_prewarm["duration_ms"])
            except Exception as e:  # noqa: BLE001 - background only
                kind = getattr(e, "kind", "manual_unavailable")
                with _gate_lock:
                    _prewarm.update(
                        running=False, error_kind=kind,
                        duration_ms=int(
                            (time.perf_counter() - started) * 1000))
                debug_log.log_event(
                    "prewarm_error", request_id, reason=reason,
                    error_kind=kind,
                    duration_ms=_prewarm["duration_ms"],
                    detail=str(e)[:200])
            finally:
                if executor is not None:
                    self._close(executor)

        threading.Thread(target=_run, daemon=True,
                         name="lexi-manual-prewarm").start()
        return {"started": True, "request_id": request_id}

    # -- main -------------------------------------------------------
    def answer(self, session, text, lang="en", surface_id=None,
               progress=None) -> dict:
        """One bilingual topic search in the happy path (was: a status
        search + a topic search, sequential, every question; plus a
        model tool-search round when the model chose to re-search).
        Guide status/stale is read off the topic results themselves;
        a dedicated status search runs only when the topic search
        found no guide chunk (not-indexed vs not-found must stay
        distinct) and no fresh not-indexed cache covers it.

        Bounded (2026-12-20): explicit per-search timeout, overall
        manual deadline, single-worker coalescing gate, distinct
        plain errors, structured debug + audit diagnostics. A
        timed-out search never spawns a second status/retry search.
        """
        if not language.spanish_enabled():
            lang = "en"  # English only (2026-12-20), any caller
        request_id = secrets.token_hex(6)
        started = time.perf_counter()
        deadline = started + manual_deadline_sec()
        counts = {"search_documents": 0, "status_search": 0,
                  "retry_search": 0, "list_tools": 0,
                  "model_tool_calls": 0}
        self.last_retrieval = counts
        diag = {"request_id": request_id, "intent": "manual_howto",
                "lang": lang, "search_count": 0, "tool_count": 0,
                "guide_indexed": None, "guide_stale": None,
                "model": "", "cost_usd": 0.0, "error_kind": "",
                "duration_ms": None, "input_tokens": 0,
                "output_tokens": 0}
        self.last_diagnostics = diag
        debug_log.log_event(
            "manual_start", request_id, intent="manual_howto",
            lang=lang, question_chars=len(text or ""),
            warm=search_state()["warm"],
            search_timeout_sec=search_timeout_sec(),
            deadline_sec=manual_deadline_sec())
        state = search_state()
        if progress:
            progress("manual_initializing"
                     if not state["warm"] or state["prewarm_running"]
                     or state["active"] else "manual_searching")
        executor = self._executor(session)
        disk = guide_disk_info(self.guide_path)

        def finish(result, error_kind=""):
            diag["error_kind"] = error_kind or diag.get("error_kind") or \
                str(result.get("error_kind") or "")
            diag["search_count"] = counts["search_documents"]
            diag["tool_count"] = counts["search_documents"] + \
                counts["model_tool_calls"]
            diag["duration_ms"] = int(
                (time.perf_counter() - started) * 1000)
            result = dict(result)
            result["diagnostics"] = dict(diag)
            result["request_id"] = request_id
            debug_log.log_event(
                "manual_error" if diag["error_kind"] else "manual_done",
                request_id, intent="manual_howto", lang=lang,
                error_kind=diag["error_kind"],
                duration_ms=diag["duration_ms"],
                search_count=diag["search_count"],
                tool_count=diag["tool_count"],
                guide_indexed=diag["guide_indexed"],
                guide_stale=diag["guide_stale"], model=diag["model"],
                cost_usd=diag["cost_usd"],
                input_tokens=diag["input_tokens"],
                output_tokens=diag["output_tokens"])
            return result

        def search(query, n=8, stage="topic"):
            remaining = deadline - time.perf_counter()
            if remaining <= 0:
                raise ManualSearchError(
                    "manual_deadline", "overall manual deadline")
            counts["search_documents"] += 1
            return run_search(
                executor, query, n,
                timeout=min(search_timeout_sec(), remaining),
                progress=progress, request_id=request_id, stage=stage,
                identity_key=self._identity_key(session))

        try:
            try:
                topic_out = search(expand_query(text, lang))
                chunks = relevant_chunks(topic_out, text)
                status = guide_status_from_search(topic_out, disk)
                if status["indexed"]:
                    cached = self._cached_status(disk)
                    if cached and cached.get("indexed") and \
                            not any(c.get("modified") or c.get("version")
                                    for c in status["copies"]):
                        status = cached
                    else:
                        self._remember_status(disk, status)
                else:
                    cached = self._cached_status(disk)
                    if cached is not None and not cached.get("indexed"):
                        status = cached  # fresh not-indexed: no search
                    else:
                        counts["status_search"] += 1
                        status = self._status_search(
                            executor, disk, search_fn=search)
                diag["guide_indexed"] = bool(status["indexed"])
                diag["guide_stale"] = bool(status["stale"])
                debug_log.log_event(
                    "guide_status", request_id,
                    guide_indexed=diag["guide_indexed"],
                    guide_stale=diag["guide_stale"],
                    guide_chunks=status.get("chunks"),
                    guide_version=status.get("indexed_version", ""),
                    relevant_chunks=len(chunks))
                if status["indexed"] and not chunks:
                    terms = english_terms(text)
                    retry_q = ("how to " + " ".join(terms) +
                               " AI-Prowler user guide") if terms else ""
                    if retry_q and retry_q not in expand_query(text, lang):
                        counts["retry_search"] += 1
                        retry_out = search(retry_q, stage="retry")
                        retry_chunks = relevant_chunks(retry_out, text)
                        if retry_chunks:
                            topic_out, chunks = retry_out, retry_chunks
            except ManualSearchError as e:
                texts = {
                    "manual_initializing":
                        "I'm still starting the manual search -- the "
                        "first guide search after AI-Prowler starts "
                        "can take a while, and it didn't finish in "
                        "time. Nothing was changed and no model was "
                        "used. Please try again in a moment; it "
                        "should be warm by then. Ask me 'what went "
                        "wrong' for the details.",
                    "manual_search_timeout":
                        "The manual search took too long, so I "
                        "stopped waiting. Nothing was changed and no "
                        "model was used. Please try again in a "
                        "moment. Ask me 'what went wrong' for the "
                        "details.",
                    "manual_deadline":
                        "That manual answer ran past its overall "
                        "time limit, so I stopped it instead of "
                        "hanging. Nothing was changed. Please try "
                        "again. Ask me 'what went wrong' for the "
                        "details.",
                    "manual_unavailable":
                        "I couldn't search AI-Prowler's knowledge "
                        "base just now. Nothing was changed and no "
                        "model was used. Please try again in a "
                        "moment. Ask me 'what went wrong' for the "
                        "details.",
                }
                return finish(
                    {"error_kind": e.kind,
                     "text": texts.get(e.kind,
                                       texts["manual_unavailable"])},
                    error_kind=e.kind)
            # Exact-text search of the guide file alongside RAG.
            file_hits = (guide_file_chunks(text, disk["path"])
                         if disk.get("path") else [])
            diag["file_hits"] = len(file_hits)
            if file_hits:
                debug_log.log_event(
                    "guide_file_search", request_id,
                    hits=len(file_hits),
                    sections=[c["section"][:60] for c in file_hits])
            chunks = merge_chunks(chunks, file_hits)
            if not status["indexed"] and not file_hits:
                return finish(self.index_offer(session, lang=lang))
            place = _place_offer(session, text)
            if not chunks:
                return finish(self._finish(
                    session, "", [], {}, status, lang, place, text))
            sources = _sources_from_chunks(chunks)
            offers = []
            if place.get("tab"):               # said as they would say it: her cursor then goes to the tab
                offers.append({"id": "take_me_there", "label": "Take me there", "prompt": f"Go to {place['label']}"})
            elif place:
                offers += [{"id": "take_me_there", "label": "Take me there", "route": place["route"]},
                           {"id": "open_app", "label": f"Open {place['label']}", "route": place["route"]}]
            offers.append({"id": "do_it", "label": "Do it for me", "prompt": f"Do it for me: {text}"})
            if status["stale"]:
                offers.append(
                    {"id": "refresh_index",
                     "label": "Refresh the guide index",
                     "prompt": "Index the user guide"})
            card = {"type": "manual_answer", "grounded": bool(sources),
                    "sources": sources, "offers": offers,
                    "guide": {"version": status["indexed_version"],
                              "chunks": status["chunks"],
                              "stale": status["stale"]}}
            excerpt = self._excerpt(chunks)
            chunks_text = "\n\n".join(
                f"[SOURCE: {GUIDE_NAME} | section: {c['section']}]\n"
                f"{c['body']}" for c in chunks)
            provider = getattr(self.operate, "provider", None)
            ready = getattr(provider, "ready", None)
            if callable(ready):
                ok, _why = ready()
                if ok and spending.why_not(session.identity):
                    ok = False                 # this month's AI money is used up: the guide's own words, for free
                if not ok:
                    return finish(self._finish(
                        session, excerpt, sources, card, status,
                        lang, place, text))
            if progress:
                progress("thinking")
            answer_text = self._model_loop(
                session, executor, text, chunks_text, lang, sources,
                deadline=deadline, diag=diag, request_id=request_id,
                progress=progress)
            if answer_text is None:
                return finish(self._finish(
                    session, excerpt, sources, card, status, lang,
                    place, text))
            return finish(self._finish(
                session, answer_text, sources, card, status, lang,
                place, text, model_text=True))
        finally:
            self._close(executor)

    def _excerpt(self, chunks) -> str:
        """Excerpt fallback: best RELEVANT chunk only (list of chunk
        dicts), or a raw search string filtered the same way."""
        if isinstance(chunks, str):
            chunks = guide_chunks(chunks)
        for chunk in chunks or []:
            body = re.sub(r"\s+", " ", chunk.get("body") or "")[:900]
            if body:
                return body
        return ""

    def _finish(self, session, body, sources, card, status, lang,
                place, question, model_text=False):
        if not sources or not (body or "").strip():
            honest = ("No encontre eso en el manual de AI-Prowler, "
                      "asi que no quiero inventarlo. Prueba con "
                      "otras palabras, o dime en que app estas."
                      if lang == "es" and language.spanish_enabled() else
                      "I couldn't find that in the AI-Prowler "
                      "manual, so I won't invent steps. Try "
                      "different words, or tell me which app "
                      "you're in and I'll look again.")
            return {"text": honest, "deterministic": True,
                    "manual": True}
        text = answers.strip_markdown(redact(str(body).strip()))
        section = ""
        if sources:
            section = sources[0]["label"].split("—", 1)[-1].strip()
        cite = (f"(Fuente: {GUIDE_NAME}" +
                (f", {section}" if section else "") + ".)"
                if lang == "es" and language.spanish_enabled() else
                f"(Source: {GUIDE_NAME}" +
                (f", {section}" if section else "") + ".)")
        if GUIDE_NAME not in text:
            text += " " + cite
        if status["stale"]:
            text += (" Nota: la copia indexada de la guia puede "
                     "estar desactualizada; di 'indexa la guia' "
                     "para actualizarla." if lang == "es" and language.spanish_enabled() else
                     " Note: the indexed guide copy may be stale; "
                     "say 'index the user guide' to refresh it.")
        opens = place.get("label") if place.get("route") else ""
        if lang == "es" and language.spanish_enabled():
            text += (" ¿Quieres que " + ("te lleve alli, " if place else "") + (f"abra {opens}, " if opens else "") + ("o " if place else "") +
                     "lo haga por ti?")
        else:
            text += (" Want me to " + ("take you there, " if place else "") + (f"open {opens}, " if opens else "") + ("or " if place else "") +
                     "do it for you? I'll confirm before anything consequential runs.")
        session.there = ("Go to " + place["label"] if place.get("tab") else "Open " + ("the HR portal" if place["route"] == "/hr_portal/" else place["label"])
                         if place else "", time.time())     # "take me there", said instead of pressed
        card = dict(card, grounded=True)
        return {"text": text, "card": card, "sources": sources,
                "deterministic": True, "manual": True,
                "spoken": answers.spoken_summary(text)}

    def _model_loop(self, session, executor, text, topic_out, lang,
                    sources, deadline=None, diag=None, request_id="",
                    progress=None):
        mode = session.settings().get("mode") or "printed"
        role = str(session.identity.get("role") or "owner")
        # English only (2026-12-20): pin the answer language even
        # if the question or guide text is another language (the
        # live failure answered Spanish to an English question).
        lang_rule = (
            "The guide is in English; the question may be in "
            "Spanish -- search with English terms if you must "
            "search, and always reply in the same language the "
            "user used."
            if language.spanish_enabled() else
            "The guide is in English. "
            + language.ENGLISH_ONLY_INSTRUCTION)
        tools = [_TOOL_DEFS[n] for n in RAG_TOOLS
                 if policy.is_offered(n, mode=mode, role=role, phase=4)]
        system = (
            "You are Lexi, AI-Prowler's dispatcher assistant. Answer "
            "this how-to question ONLY from the AI-Prowler user "
            "guide chunks provided / found with the read-only RAG "
            "search tools. The chunks below were already retrieved "
            "and relevance-checked: answer from them directly in "
            "this reply, without calling tools, unless they clearly "
            "do not cover the question. " + lang_rule +
            " Give plain numbered "
            "steps. Cite the guide section. If the manual does "
            "not cover it, say so plainly -- never invent steps. "
            "Keep it short and speakable, in plain text with no "
            "markdown formatting.")
        messages = [{"role": "user", "content":
                     f"Question: {text}\n\nGuide chunks already "
                     f"retrieved:\n{topic_out[:12000]}"}]
        provider = self.operate.provider
        begin = getattr(self.operate, "begin", None)
        if callable(begin):
            begin(session)
        for _round in range(3):
            remaining = (deadline - time.perf_counter()
                         if deadline else manual_deadline_sec())
            if remaining <= 0:
                debug_log.log_event(
                    "model_error", request_id,
                    error_kind="manual_deadline", round=_round)
                return None
            started = time.perf_counter()
            debug_log.log_event("model_start", request_id,
                                round=_round,
                                model=getattr(provider, "model", ""))
            box = {}

            def _call():
                try:
                    box["resp"] = provider(system, messages, tools)
                except BaseException as e:  # noqa: BLE001
                    box["error"] = e

            worker = threading.Thread(target=_call, daemon=True,
                                      name="lexi-manual-model")
            worker.start()
            worker.join(remaining)
            duration_ms = int((time.perf_counter() - started) * 1000)
            if worker.is_alive():
                debug_log.log_event(
                    "model_error", request_id,
                    error_kind="model_timeout",
                    duration_ms=duration_ms, round=_round)
                if diag is not None:
                    diag["error_kind"] = "model_timeout"
                return None
            if "error" in box:
                debug_log.log_event(
                    "model_error", request_id, error_kind="model_error",
                    duration_ms=duration_ms, round=_round,
                    detail=str(box["error"])[:200])
                return None
            resp = box.get("resp") or {}
            usage = resp.get("usage") or {}
            model = str(resp.get("model") or
                        getattr(provider, "model", "") or "")
            cost = 0.0
            charge = getattr(self.operate, "_charge", None)
            if callable(charge):
                try:
                    cost = float(charge(usage, model) or 0.0)
                except Exception:  # noqa: BLE001
                    cost = 0.0
            if diag is not None:
                diag["model"] = model
                diag["cost_usd"] = round(
                    float(diag.get("cost_usd") or 0.0) + cost, 6)
                diag["input_tokens"] = int(
                    diag.get("input_tokens") or 0) + int(
                        usage.get("input") or usage.get("prompt_tokens")
                        or 0)
                diag["output_tokens"] = int(
                    diag.get("output_tokens") or 0) + int(
                        usage.get("output")
                        or usage.get("completion_tokens") or 0)
            debug_log.log_event(
                "model_done", request_id, round=_round, model=model,
                duration_ms=duration_ms, cost_usd=cost,
                input_tokens=usage.get("input"),
                output_tokens=usage.get("output"),
                tool_calls=len(resp.get("tool_calls") or []))
            calls = resp.get("tool_calls") or []
            if not calls:
                return str(resp.get("text") or "").strip() or None
            messages.append(resp.get("assistant") or
                            {"role": "assistant",
                             "content": resp.get("text", "")})
            results = []
            for call in calls:
                name = str(call.get("name") or "")
                args = call.get("args") or {}
                if name not in RAG_TOOLS or not policy.is_offered(
                        name, mode=mode, role=role, phase=4):
                    out = ("REFUSED: only read-only manual search "
                           "tools are available for how-to help.")
                    results.append((call, out, True))
                    continue
                if name == "search_documents" and args.get("query"):
                    args = dict(args, query=expand_query(
                        str(args["query"]), lang))
                tool_started = time.perf_counter()
                try:
                    if name == "search_documents":
                        remaining = (deadline - time.perf_counter()
                                     if deadline
                                     else search_timeout_sec())
                        if remaining <= 0:
                            raise ManualSearchError(
                                "manual_deadline", "deadline")
                        out = run_search(
                            executor, str(args.get("query") or ""),
                            int(args.get("n_results") or 8),
                            timeout=min(search_timeout_sec(), remaining),
                            progress=progress, request_id=request_id,
                            stage="model",
                            identity_key=self._identity_key(session))
                    else:
                        out = str(executor.call_tool(name, args))
                    err = out.startswith("ERROR")
                except Exception as e:  # noqa: BLE001
                    out, err = f"ERROR: {e}", True
                if isinstance(getattr(self, "last_retrieval", None),
                              dict):
                    self.last_retrieval["model_tool_calls"] = \
                        self.last_retrieval.get("model_tool_calls", 0) + 1
                debug_log.log_event(
                    "tool_done", request_id, tool=name, error=err,
                    duration_ms=int(
                        (time.perf_counter() - tool_started) * 1000))
                for src in _guide_sources(out, text):
                    if src not in sources:
                        sources.append(src)
                results.append((call, redact(out)[:12000], err))
            tr = self.operate._tool_results(resp.get("format"), results)
            extra = tr.pop("_extra", []) if isinstance(tr, dict) else []
            messages.append(tr)
            messages.extend(extra)
        return None
