"""Lexi language policy: English only for now (David, 2026-12-20).

Spanish support was built 2026-12-19 (instant help, pending,
manual-RAG expansion + Spanish answers, transcript). David's ruling:
only support English for now; disable all Spanish in Lexi (the rest
of AI-Prowler is untouched). The Spanish code stays in place behind
this ONE flag so re-enabling later is a one-line change plus tests:

    SPANISH_ENABLED = True

While it is False:
- Spanish input gets one deterministic, polite English-only reply in
  the session, before help/manual/summaries/operate/model -- zero
  model or tool spend.
- Every Spanish intent/help/manual/persona surface is gated off:
  parsers return English/None only, query expansion does not
  translate, help/transcript/index-offer text is English, and the
  model prompts pin English even if user/tool text is another
  language (the 2026-12-20 live failure answered Spanish to an
  English question).
- Speech stays English: STT pins the English Whisper model, TTS
  uses an English voice with utterance lang en-US (panel + widget).
"""
from __future__ import annotations

import re
import unicodedata

# THE flag. False = English only (current). True re-enables every
# Spanish surface gated through spanish_enabled() below.
SPANISH_ENABLED = False

ENGLISH_ONLY_REPLY = (
    "Sorry -- I only support English for now. Please ask me in "
    "English and I'll be happy to help. For example: 'How can you "
    "help me?', 'How do I create a job?', or 'What's pending?'")

# Pinned into every Lexi model prompt while Spanish is off.
ENGLISH_ONLY_INSTRUCTION = (
    "Always reply in English only, even if the user or tool text "
    "is in another language; never translate your answer into "
    "Spanish.")


def spanish_enabled() -> bool:
    """Read the module flag live so tests can monkeypatch it."""
    return bool(SPANISH_ENABLED)


def _norm(text) -> str:
    t = unicodedata.normalize("NFKD", str(text or "").lower())
    t = "".join(c for c in t if not unicodedata.combining(c))
    t = re.sub(r"[^a-z0-9 ]+", " ", t)
    return re.sub(r"\s+", " ", t).strip()


# Accented Spanish words (accent present in the raw text). Names
# (Jose with an accent, Pena with a tilde, ...) are deliberately NOT
# here: an accented name in an English sentence is not Spanish input.
_ACCENTED = frozenset(
    "cómo qué dónde cuándo está están guía transcripción "
    "conversación atención ayúdame léeme envío cotización "
    "estimación configuración índice mañana español teléfono "
    "dirección número también después aquí allí así más "
    "información aplicación".split())

# Known Spanish intent phrases (normalized, accent-free). Strong
# markers: these sequences do not occur in English sentences.
_PHRASES = (
    "como puedes ayudarme", "en que puedes ayudarme",
    "como me puedes ayudar", "en que me puedes ayudar",
    "como puedes ayudar", "que puedes hacer", "que sabes hacer",
    "en que ayudas", "como ayudas", "necesito ayuda",
    "quiero ayuda", "puedes ayudarme", "me puedes ayudar",
    "dime como", "ayudame a", "ayudame con", "ayudame por favor",
    "que esta pendiente", "que tengo pendiente",
    "que necesita mi atencion", "que necesita atencion",
    "trabajos pendientes", "facturas pendientes",
    "como creo", "como puedo", "como hago", "como se hace",
    "como se usa", "como uso", "como configuro", "como agrego",
    "como envio", "como apruebo", "como agendo", "como abro",
    "donde esta", "donde encuentro", "donde estoy", "donde estas",
    "explicame como", "lee la transcripcion", "leeme la",
    "lee toda la", "lee la conversacion", "indexa la guia",
    "actualiza el indice", "por favor", "buenos dias",
    "buenas tardes", "buenas noches", "que tal", "muchas gracias",
    "abre el", "abre la", "crear un trabajo", "crear una",
    "agregar un cliente", "enviar una factura", "aprobar la ruta",
    "mesa de ayuda", "recursos humanos",
)

# Whole-message Spanish (short asks with no sequence to match).
_EXACT = frozenset({
    "ayuda", "ayudame", "gracias", "hola", "hola lexi", "adios",
    "pendiente", "pendientes", "resumen", "donde estoy",
    "que esta pendiente",
})

# Distinctive Spanish content words (not English cognates like
# manual/material/hotel, not names). Two or more, with no strong
# English framing, reads as Spanish; one alone never triggers --
# "the guia", "email Jose about the factura", "send it to Como"
# all stay English asks.
_CONTENT = frozenset(
    "trabajo trabajos cliente clientes factura facturas ruta rutas "
    "cita citas estimado estimados estimacion cotizacion "
    "presupuesto empleado empleados nomina horario calendario "
    "mensaje mensajes correo llamada llamadas solicitud servicio "
    "precio costo pago recibo contrato foto plano planos medida "
    "herramienta usuario cuenta contrasena clave ajuste ajustes "
    "configuracion guia ayuda pantalla boton pagina ventana fecha "
    "semana manana pendiente pendientes completado nuevo nueva "
    "telefono seguimiento equipo tecnico direccion nombre impuesto "
    "descuento vacaciones permiso proveedor modelo voz texto "
    "indexar indice crear creo crea agregar agrego enviar envio "
    "mandar aprobar apruebo aprobado configurar configuro "
    "programar programo agendar agendo cancelar cancelo borrar "
    "borro eliminar editar cambiar buscar busco encontrar abrir "
    "abro cerrar pagar cobrar imprimir descargar subir guardar "
    "guardo responder contesto llamar medir usar uso instalar "
    "conectar revisar elegir seleccionar completar terminar "
    "empezar pausar quiero necesito gracias hola ayudame "
    "ayudarte negocio hoy ahora".split())

# Spanish function words: only count toward the total, never alone.
_FUNCTION = frozenset(
    "el la los las un una unos unas de en y o que donde cuando "
    "para con por mi me lo le es son esta este eso como favor "
    "se al del su tu".split())

_VERBS = frozenset(
    "crear creo crea agregar agrego enviar envio mandar aprobar "
    "apruebo configurar configuro programar agendar cancelar "
    "borrar eliminar editar cambiar buscar busco encontrar abrir "
    "abro cerrar pagar cobrar imprimir descargar subir guardar "
    "responder llamar medir usar uso instalar conectar revisar "
    "elegir seleccionar completar terminar empezar pausar quiero "
    "necesito ayudame".split())

# English framing words. A sentence framed in English that merely
# mentions a Spanish word or name is an English ask.
_ENGLISH = frozenset(
    "how what where when why which who can could would should do "
    "does did is are was were the a an to of in on for and or "
    "please show open create send make me my i you it this that "
    "with from about tell give list find check".split())


def looks_spanish(text) -> bool:
    """Strong-marker Spanish detection (no model, no spend).

    True for inverted punctuation, accented Spanish words, known
    Spanish intent phrases, whole-message Spanish, or a run of
    Spanish content/function words without English framing. False
    for English sentences that merely contain a name or one Spanish
    word ("How does the estimator app work?", "Create a job for
    Alvarez", "Where is the guia?", "Send the manual to Como").
    """
    raw = str(text or "")
    if "¿" in raw or "¡" in raw:
        return True
    words = re.findall(r"[a-záéíóúñü]+", raw.lower())
    if any(w in _ACCENTED for w in words):
        return True
    low = _norm(raw)
    if not low:
        return False
    if low in _EXACT:
        return True
    padded = " " + low + " "
    if any(" " + p + " " in padded for p in _PHRASES):
        return True
    toks = low.split()
    # Spanish imperative opener ("abre CRM", "dime ..."): English
    # asks never start with these.
    if toks and toks[0] in ("abre", "cierra", "muestra", "dime",
                            "busca", "crea", "agrega", "envia",
                            "aprueba", "agenda", "cancela"):
        return True
    content = {t for t in toks if t in _CONTENT}
    function = {t for t in toks if t in _FUNCTION}
    english = {t for t in toks if t in _ENGLISH}
    # English-framed sentences need overwhelming Spanish to count;
    # otherwise two content words, or three markers total, is a
    # Spanish ask ("crea un trabajo nuevo", "factura del cliente").
    if len(english) >= 2:
        return len(content) + len(function) >= 4 and \
            len(content) > len(english)
    # Two Spanish nouns alone can be a name ("Trabajo Nuevo LLC");
    # a verb or function word with them is a Spanish ask.
    verbs = {t for t in toks if t in _VERBS}
    return (len(content) >= 2 and bool(verbs or function)) or \
        len(content) >= 3 or len(content) + len(function) >= 3


def english_only_reply(text):
    """The deterministic reply for Spanish input, or None.

    None while Spanish is enabled (the Spanish surfaces handle it)
    and None for English input (normal routing, untouched)."""
    if spanish_enabled():
        return None
    return ENGLISH_ONLY_REPLY if looks_spanish(text) else None
