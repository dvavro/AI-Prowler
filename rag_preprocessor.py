#!/usr/bin/env python3
"""
AI Prowler Document Preprocessor
Indexes local files and allows semantic search + LLM queries

Author: David
Version: 5.0.0 (Excel/PPTX/HTML/RTF/ODT/CSV format support; .doc/.ppt removed)
Date: March 2026
"""

# CRITICAL: Set environment variables BEFORE any imports to suppress warnings
import os
import sys

# ── Bulletproof stdout/stderr UTF-8 fix ──────────────────────────────────────
# rag_preprocessor.py has ~150 print() calls that include emoji and em-dashes.
# On Windows, three different stream conditions break those prints:
#
#   1. sys.stdout is None             — pythonw.exe (Tkinter, no console)
#   2. sys.stdout encoding is cp1252  — default on Windows in some shells
#   3. sys.stdout is a custom proxy   — some launchers / packagers
#
# A naive sys.stdout.reconfigure() handles only case 2 and silently fails
# on cases 1 and 3 — which is what was happening in the AI-Prowler GUI
# delete path (UnicodeEncodeError 'charmap' codec at print() time inside
# get_best_embedding_device()).
#
# This function returns a UTF-8-safe replacement for the stream, falling
# through several strategies to handle every case, and never crashes.
def _make_safe_text_stream(name):
    import io
    cur = getattr(sys, name, None)
    # Case 1: stream is None (pythonw.exe / windowless Python)
    if cur is None:
        return io.TextIOWrapper(io.BytesIO(), encoding="utf-8",
                                errors="replace", write_through=True)
    # Case 2: already UTF-8 — leave it alone
    enc = (getattr(cur, "encoding", "") or "").lower().replace("-", "")
    if enc in ("utf8", "utf8sig"):
        return cur
    # Case 3: stream supports reconfigure (Python 3.7+ on real consoles)
    if hasattr(cur, "reconfigure"):
        try:
            cur.reconfigure(encoding="utf-8", errors="replace")
            return cur
        except Exception:
            pass  # fall through to wrapping
    # Case 4: wrap the underlying byte buffer with a UTF-8 TextIOWrapper
    buf = getattr(cur, "buffer", None)
    if buf is not None:
        try:
            return io.TextIOWrapper(buf, encoding="utf-8",
                                    errors="replace", write_through=True)
        except Exception:
            pass
    # Case 5: opaque proxy — return a safe sink so prints don't crash.
    # We lose the output but never crash the caller. This is preferable
    # to a UnicodeEncodeError that bubbles out of a library function.
    return io.TextIOWrapper(io.BytesIO(), encoding="utf-8",
                            errors="replace", write_through=True)

# Apply at module import time, BEFORE any code that calls print() runs.
# Wrapped in try/except so a bug in the fix itself can never break startup.
try:
    sys.stdout = _make_safe_text_stream("stdout")
    sys.stderr = _make_safe_text_stream("stderr")
except Exception:
    pass

# Suppress all warnings from libraries
os.environ['TOKENIZERS_PARALLELISM'] = 'false'
os.environ['HF_HUB_DISABLE_TELEMETRY'] = '1'
os.environ['HF_HUB_DISABLE_PROGRESS_BARS'] = '1'
os.environ['HF_HUB_DISABLE_SYMLINKS_WARNING'] = '1'
os.environ['TRANSFORMERS_VERBOSITY'] = 'error'
os.environ['TRANSFORMERS_NO_ADVISORY_WARNINGS'] = '1'

# ── Errno 22 / double-backslash path fix ──────────────────────────────────────
# On some Windows 10 configurations huggingface_hub derives its cache path via
# string operations that leave a trailing backslash on the snapshot directory.
# When sentence-transformers appends a filename with os.path.join it produces
# "...\<hash>\\filename" — the double backslash Windows rejects as Errno 22
# Invalid argument.
#
# Setting HF_HUB_CACHE explicitly bypasses that derivation entirely: huggingface
# reads the env var and uses it verbatim, so our os.path.join-built string is
# always clean.  Must be set BEFORE huggingface_hub is imported (the library
# reads this env var at module import time).
#
# Only set if not already set so that users who have a custom HF cache location
# configured in their system environment are not overridden.
if not os.environ.get('HF_HUB_CACHE'):
    os.environ['HF_HUB_CACHE'] = os.path.join(
        os.path.expanduser('~'), '.cache', 'huggingface', 'hub'
    )

# Suppress Python warnings
import warnings
warnings.filterwarnings('ignore')
warnings.simplefilter('ignore')

# Now safe to import everything else
import json
import argparse
from pathlib import Path
from typing import List, Dict, Optional
import requests
from datetime import datetime
import time
import threading

# Email support
import email
from email import policy
from email.parser import BytesParser
import mailbox
import re

# Third-party imports (install via requirements.txt)
# Temporarily redirect stderr to suppress import warnings
import io
import contextlib

@contextlib.contextmanager
def suppress_stderr():
    """Temporarily suppress stderr output"""
    old_stderr = sys.stderr
    sys.stderr = io.StringIO()
    try:
        yield
    finally:
        sys.stderr = old_stderr

try:
    with suppress_stderr():
        import chromadb
        from chromadb.utils import embedding_functions
        import pdfplumber
        from docx import Document as DocxDocument
except ImportError as e:
    print(f"❌ Missing dependency: {e}")
    print("Please run: pip install -r requirements.txt")
    sys.exit(1)

# ── Pre-import sentence_transformers at module level ──────────────────────────
# v9.0.0 fix: sentence_transformers must be imported here, at module load
# time, NOT lazily inside _SentenceTransformerEmbedding.__init__().
#
# Root cause of 30-60s hang in every Claude Code / Claude Desktop MCP
# server session: when sentence_transformers is first imported inside a
# tool handler (i.e. the first call to get_chroma_client() → __init__()),
# the asyncio event loop is already running (FastMCP's mcp.run() loop).
# The sentence_transformers import triggers PyTorch initialization which
# internally tries to acquire locks or spawn threads that conflict with the
# running asyncio loop, causing a deadlock that lasts until the 60-second
# _prewarm_event.wait() timeout fires.
#
# Importing here — at rag_preprocessor module load time — happens
# BEFORE mcp.run() is called (ai_prowler_mcp.py imports rag_preprocessor
# at module level, before the stdio entry point). At that point there is
# no asyncio event loop running, so PyTorch initializes cleanly in 2-3s.
# Subsequent lazy imports inside __init__ are no-ops (sys.modules cache).
#
# Confirmed by debug tracing: the hang was at
#   from sentence_transformers import SentenceTransformer
# inside _SentenceTransformerEmbedding.__init__() called from
# get_chroma_client() called from a tool handler mid-session.
# Confirmed fix: check_ai_prowler_status completes in ~10s (was 60-72s).
try:
    with suppress_stderr():
        from sentence_transformers import SentenceTransformer as _SentenceTransformerPreload  # noqa: F401
        # Import succeeded — subsequent lazy imports inside __init__ will be
        # no-ops from sys.modules. The alias prevents name collision.
    _SENTENCE_TRANSFORMERS_AVAILABLE = True
except ImportError:
    _SENTENCE_TRANSFORMERS_AVAILABLE = False

# ── Excel support — optional but strongly recommended ─────────────────────────
# openpyxl handles modern .xlsx files; xlrd handles legacy .xls (BIFF8) files.
# Both are listed in requirements.txt. If missing, Excel files fall back to the
# raw-bytes loader which produces unreadable binary garbage — so we warn loudly.
try:
    with suppress_stderr():
        import openpyxl
    _OPENPYXL_AVAILABLE = True
except ImportError:
    _OPENPYXL_AVAILABLE = False
    print("⚠️  openpyxl not installed — .xlsx files will not be indexed properly.")
    print("   Run: pip install openpyxl")

try:
    with suppress_stderr():
        import xlrd
    _XLRD_AVAILABLE = True
except ImportError:
    _XLRD_AVAILABLE = False
    print("⚠️  xlrd not installed — .xls files will not be indexed properly.")
    print("   Run: pip install xlrd")

# ── PowerPoint / presentation support ─────────────────────────────────────────
# python-pptx handles modern .pptx files. Without it .pptx files fall back to
# empty (the ZIP-of-XML binary is not useful as raw text).
try:
    with suppress_stderr():
        from pptx import Presentation as _PptxPresentation
    _PPTX_AVAILABLE = True
except ImportError:
    _PPTX_AVAILABLE = False
    print("⚠️  python-pptx not installed — .pptx files will not be indexed.")
    print("   Run: pip install python-pptx")

# ── HTML tag stripping ─────────────────────────────────────────────────────────
# beautifulsoup4 strips HTML tags so only readable text is indexed.
# Without it, .html files are indexed with all tags/JS/CSS as noise.
try:
    with suppress_stderr():
        from bs4 import BeautifulSoup as _BeautifulSoup
    _BS4_AVAILABLE = True
except ImportError:
    _BS4_AVAILABLE = False
    print("⚠️  beautifulsoup4 not installed — .html files will be indexed with raw tags.")
    print("   Run: pip install beautifulsoup4")

# ── RTF stripping ──────────────────────────────────────────────────────────────
# striprtf removes RTF control codes so only clean text is indexed.
# Without it, .rtf files are flooded with \rtf1\ansi\deff0 noise.
try:
    with suppress_stderr():
        from striprtf.striprtf import rtf_to_text as _rtf_to_text
    _STRIPRTF_AVAILABLE = True
except ImportError:
    _STRIPRTF_AVAILABLE = False
    print("⚠️  striprtf not installed — .rtf files will be indexed with RTF control codes.")
    print("   Run: pip install striprtf")

# ── OpenDocument (.odt) support ───────────────────────────────────────────────
# odfpy extracts text from .odt files. Without it .odt produces binary garbage
# (it's a ZIP of XML, not readable as plain text).
try:
    with suppress_stderr():
        from odf.opendocument import load as _odf_load
        from odf.text import P as _OdfP
    _ODFPY_AVAILABLE = True
except ImportError:
    _ODFPY_AVAILABLE = False
    print("⚠️  odfpy not installed — .odt files will not be indexed.")
    print("   Run: pip install odfpy")

# ── OCR — required (not optional) ─────────────────────────────────────────────
# pytesseract wraps the Tesseract binary; pypdfium2 renders PDF pages to images
# without needing a separate poppler install; pillow handles image I/O.
# All three are listed in requirements.txt and installed by the .iss installer.
# The Tesseract binary itself is downloaded and installed by the .iss installer.
try:
    import pytesseract
    import pypdfium2 as pdfium
    from PIL import Image as _PILImage
except ImportError as e:
    print(f"❌ OCR dependency missing: {e}")
    print("Please run: pip install pytesseract pypdfium2 pillow")
    sys.exit(1)

# ── HEIC/HEIF support (iPhone photos) — optional ──────────────────────────────
# pillow-heif registers itself as a Pillow plugin so _PILImage.open() gains the
# ability to read .heic / .heif files with no other code changes.
# If the package is missing we set a flag so load_image_ocr() can print a
# helpful warning instead of a cryptic Pillow "cannot identify image" error.
try:
    import pillow_heif as _pillow_heif
    _pillow_heif.register_heif_opener()
    _HEIF_AVAILABLE = True
except ImportError:
    _HEIF_AVAILABLE = False
    print("⚠️  pillow-heif not installed — .heic/.heif files will not be indexed.")
    print("   Run: pip install pillow-heif")

# ── Auto-locate Tesseract binary on Windows ───────────────────────────────────
# The .iss installer puts Tesseract in the default location below.
# If it's already on PATH this has no effect; it only matters when PATH wasn't
# updated yet (e.g., first run before a reboot on some Windows configurations).
if sys.platform == 'win32':
    _local_appdata = os.environ.get('LOCALAPPDATA', '')
    _tess_candidates = [
        # 1st choice: per-user install (target of AI Prowler installer)
        os.path.join(_local_appdata, 'Programs', 'Tesseract-OCR', 'tesseract.exe'),
        # 2nd choice: system-wide install (e.g. manual install or old build)
        r'C:\Program Files\Tesseract-OCR\tesseract.exe',
        r'C:\Program Files (x86)\Tesseract-OCR\tesseract.exe',
    ]
    for _tc in _tess_candidates:
        if os.path.exists(_tc):
            pytesseract.pytesseract.tesseract_cmd = _tc
            break

# ═══════════════════════════════════════════════════════════
# CONFIGURATION
# ═══════════════════════════════════════════════════════════

# Default settings
OLLAMA_URL = "http://localhost:11434"
OLLAMA_MODEL = "llama3.2:1b"
# Database lives in the user's home folder (C:\Users\<name>\AI-Prowler\rag_database).
# This keeps it out of C:\Program Files\ which is write-protected after install,
# survives app upgrades/reinstalls, and follows standard Windows conventions.
CHROMA_DB_PATH = str(Path.home() / 'AI-Prowler' / 'rag_database')
COLLECTION_NAME = "documents"
# v9.0.1: settle delay applied once, right after a COLD chromadb.PersistentClient
# init, before that client is cached/returned. See get_chroma_client()'s docstring
# for the full rationale. Exposed as a module-level constant (rather than a bare
# literal in the function body) so tests can monkeypatch it to 0 for speed, or to
# a small nonzero value to assert the delay actually happens.
_CHROMA_COLD_INIT_SETTLE_SECONDS = 1.5
# Blocks (2026-12-30): the search model reads at most 256 "word pieces" of a text and
# ignores the rest. Blocks used to be 500 words, so search knew only about a third of
# each. Now a block is as many words as the model really reads. Measured on a real index,
# one search: a fact is found 59% of the time instead of 43%. index_upgrade.py moves an existing
# index over in the background; CHUNK_FORMAT is stamped on every block for that.
CHUNK_FORMAT  = 2
CHUNK_PIECES  = 180   # word pieces per block (about 100 words of plain text)
CHUNK_PIECES_OVERLAP = 35
CHUNK_SIZE    = 120   # words per chunk, only for chunk_text() without the model
CHUNK_OVERLAP = 20    # words overlap between chunks
# Scanned-PDF threshold: if pdfplumber finds fewer chars than this the
# document is treated as image-only and OCR is run automatically.
OCR_MIN_CHARS = 150
EMBEDDING_MODEL = "all-MiniLM-L6-v2"

def normalise_path(filepath: str) -> str:
    """
    Normalise a file path to Windows backslashes for consistent storage and
    lookup across ChromaDB metadata, tracking files, and the GUI.

    On Windows, filedialog returns forward slashes but Path.resolve() returns
    backslashes. If we store one form in ChromaDB metadata and query with the
    other, collection.delete(where={"filepath": ...}) silently matches nothing
    and stale chunks from modified files are never removed.

    Using backslashes everywhere gives a single canonical form that is native
    to Windows, matches what Explorer and cmd show, and allows users to
    copy-paste paths from the GUI directly into cmd/Explorer without conversion.

    NOTE: case is intentionally PRESERVED here. Windows is case-insensitive
    at the filesystem level, but we store the user's original casing so the
    GUI displays what the admin typed. All path COMPARISONS (tracking DB
    lookup, auto-update list deduplication, untrack operations) must use
    path_equals() or path_startswith() which do case-insensitive comparison
    on Windows — never raw string equality.
    """
    return str(filepath).replace('/', '\\')


def path_equals(a: str, b: str) -> bool:
    """Case-insensitive path equality on Windows, case-sensitive on POSIX.
    Always compares backslash-normalised forms. Use this everywhere two
    tracked paths need to be compared — never use raw string equality.

    v7.0.1 — introduced to fix the case-mismatch bug where untracking
    'David-Vavro-Private' would fail to find 'david-vavro-private' in the
    tracking DB even though Windows treats them as the same folder."""
    import sys as _sys
    na, nb = normalise_path(a), normalise_path(b)
    if _sys.platform == 'win32':
        return na.lower() == nb.lower()
    return na == nb


def path_startswith(child: str, parent: str) -> bool:
    """Return True if `child` is equal to or underneath `parent`, using
    case-insensitive comparison on Windows. Handles the trailing-separator
    edge case so 'C:\\Foo' does not spuriously match 'C:\\FooBar'.

    v7.0.1 — use this for ChromaDB chunk filepath matching and collection_map
    prefix resolution instead of raw str.startswith()."""
    import sys as _sys
    nc = normalise_path(child)
    np = normalise_path(parent).rstrip('\\')
    if _sys.platform == 'win32':
        nc, np = nc.lower(), np.lower()
    return nc == np or nc.startswith(np + '\\')

# When False, rag_query only prints the AI answer — no headers, chunk info,
# source list, or timing. Saved to config so the GUI toggle persists.
SHOW_SOURCES  = False  # default: clean answer-only mode

# Set to True by the GUI Stop button to abort a streaming query mid-response.
# query_ollama() checks this flag on every token and exits the stream early.
# Always reset to False before starting a new query.
QUERY_STOP    = False

# When True, prints all 🔬/⏱ timing and debug output to the answer box.
# When False (default) all debug lines are suppressed — clean answer only.
# Controlled by "Enable debug output" checkbox in Settings → Query Output.
DEBUG_OUTPUT  = False

# When True, prints the full raw OCR text to output during indexing — useful
# for verifying that Tesseract is reading scanned PDFs and images correctly.
# Controlled by the "Log full OCR text" checkbox in Settings → OCR → Debug.
OCR_DEBUG = False

# Stores the last OCR result so the GUI "View Last OCR Output" dialog can show it.
_last_ocr_text   = ""
_last_ocr_source = ""

# GPU_LAYERS: number of model layers to offload to the GPU for Ollama.
#   0  = CPU only (no GPU)
#  -1  = offload ALL layers automatically (Ollama decides how many fit in VRAM)
#  1-N = partial offload — useful for laptops with limited VRAM
# Sent as num_gpu in every Ollama API call.
GPU_LAYERS = -1   # -1 = auto (Ollama decides based on available VRAM)

# Model context window sizes (in tokens, approximate)
MODEL_CONTEXT_WINDOWS = {
    # Llama 3.2 models
    "llama3.2:1b": 128000,
    "llama3.2:3b": 128000,
    
    # Llama 3.1 models
    "llama3.1:8b": 128000,
    "llama3.1:70b": 128000,
    "llama3.1:405b": 128000,
    
    # Llama 3 models
    "llama3:8b": 8192,
    "llama3:70b": 8192,
    
    # Qwen models
    "qwen2.5:0.5b": 32768,
    "qwen2.5:1.5b": 32768,
    "qwen2.5:3b": 32768,
    "qwen2.5:7b": 128000,
    "qwen2.5:14b": 128000,
    "qwen2.5:32b": 128000,
    "qwen2.5:72b": 128000,
    
    # Mistral models
    "mistral:7b": 32768,
    "mixtral:8x7b": 32768,
    "mixtral:8x22b": 65536,
    
    # Gemma models
    "gemma:2b": 8192,
    "gemma:7b": 8192,
    "gemma2:9b": 8192,
    "gemma2:27b": 8192,
    
    # Default fallback
    "default": 8192
}

# Model metadata: download size (GB) and minimum RAM required (GB)
# size_gb  = approximate download size from Ollama registry
# min_ram_gb = minimum system RAM to run at acceptable speed (CPU inference)
MODEL_INFO = {
    # Llama 3.2 models
    "llama3.2:1b":   {"maker": "Meta",       "size_gb": 1.3,  "min_ram_gb": 4,   "description": "Fastest, great for quick queries"},
    "llama3.2:3b":   {"maker": "Meta",       "size_gb": 2.0,  "min_ram_gb": 6,   "description": "Good balance of speed and quality"},
    # Llama 3.1 models
    "llama3.1:8b":   {"maker": "Meta",       "size_gb": 4.7,  "min_ram_gb": 8,   "description": "Strong general-purpose model"},
    "llama3.1:70b":  {"maker": "Meta",       "size_gb": 40.0, "min_ram_gb": 48,  "description": "Very capable, needs high-end hardware"},
    "llama3.1:405b": {"maker": "Meta",       "size_gb": 231.0,"min_ram_gb": 256, "description": "Frontier model, requires server-grade RAM"},
    # Llama 3 models
    "llama3:8b":     {"maker": "Meta",       "size_gb": 4.7,  "min_ram_gb": 8,   "description": "Solid 8B model (older generation)"},
    "llama3:70b":    {"maker": "Meta",       "size_gb": 40.0, "min_ram_gb": 48,  "description": "Large model (older generation)"},
    # Qwen models
    "qwen2.5:0.5b":  {"maker": "Alibaba",    "size_gb": 0.4,  "min_ram_gb": 2,   "description": "Ultra-lightweight, fastest possible"},
    "qwen2.5:1.5b":  {"maker": "Alibaba",    "size_gb": 1.0,  "min_ram_gb": 4,   "description": "Very fast, surprisingly capable"},
    "qwen2.5:3b":    {"maker": "Alibaba",    "size_gb": 1.9,  "min_ram_gb": 6,   "description": "Efficient and capable small model"},
    "qwen2.5:7b":    {"maker": "Alibaba",    "size_gb": 4.7,  "min_ram_gb": 8,   "description": "Excellent quality-to-speed ratio"},
    "qwen2.5:14b":   {"maker": "Alibaba",    "size_gb": 9.0,  "min_ram_gb": 16,  "description": "High quality, needs 16GB+ RAM"},
    "qwen2.5:32b":   {"maker": "Alibaba",    "size_gb": 20.0, "min_ram_gb": 32,  "description": "Near-frontier quality on CPU"},
    "qwen2.5:72b":   {"maker": "Alibaba",    "size_gb": 47.0, "min_ram_gb": 64,  "description": "Top-tier quality, high RAM needed"},
    # Mistral models
    "mistral:7b":    {"maker": "Mistral AI", "size_gb": 4.1,  "min_ram_gb": 8,   "description": "Fast and efficient 7B model"},
    "mixtral:8x7b":  {"maker": "Mistral AI", "size_gb": 26.0, "min_ram_gb": 48,  "description": "Mixture-of-experts, high quality"},
    "mixtral:8x22b": {"maker": "Mistral AI", "size_gb": 80.0, "min_ram_gb": 128, "description": "Very large MoE model"},
    # Gemma models
    "gemma:2b":      {"maker": "Google",     "size_gb": 1.7,  "min_ram_gb": 4,   "description": "Compact and efficient model"},
    "gemma:7b":      {"maker": "Google",     "size_gb": 5.0,  "min_ram_gb": 8,   "description": "Solid 7B general-purpose model"},
    "gemma2:9b":     {"maker": "Google",     "size_gb": 5.5,  "min_ram_gb": 8,   "description": "Improved Gemma, strong at 9B"},
    "gemma2:27b":    {"maker": "Google",     "size_gb": 16.0, "min_ram_gb": 32,  "description": "Large model, high quality output"},
}

# ═══════════════════════════════════════════════════════════
# EXTERNAL LLM PROVIDERS
# ═══════════════════════════════════════════════════════════

EXTERNAL_PROVIDERS = {
    'local':     {'name': 'Local Ollama',  'maker': 'Local',      'model': None,                             'url': None,                                                                                  'auth': None,        'color': '#888888', 'key_url': None},
    'openai':    {'name': 'ChatGPT',       'maker': 'OpenAI',     'model': 'gpt-4o',                         'url': 'https://api.openai.com/v1/chat/completions',                                          'auth': 'Bearer',    'color': '#10a37f', 'key_url': 'https://platform.openai.com/api-keys'},
    'anthropic': {'name': 'Claude',        'maker': 'Anthropic',  'model': 'claude-opus-4-5',                'url': 'https://api.anthropic.com/v1/messages',                                               'auth': 'x-api-key', 'color': '#d4691e', 'key_url': 'https://console.anthropic.com/settings/keys'},
    'google':    {'name': 'Gemini',        'maker': 'Google',     'model': 'gemini-2.0-flash',               'url': 'https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent',      'auth': 'key_param', 'color': '#4285f4', 'key_url': 'https://aistudio.google.com/app/apikey'},
    'xai':       {'name': 'Grok',          'maker': 'xAI',        'model': 'grok-beta',                      'url': 'https://api.x.ai/v1/chat/completions',                                                'auth': 'Bearer',    'color': '#1da1f2', 'key_url': 'https://console.x.ai/'},
    'meta':      {'name': 'Llama API',     'maker': 'Meta',       'model': 'Llama-4-Scout-17B-16E-Instruct', 'url': 'https://api.llama.com/v1/chat/completions',                                           'auth': 'Bearer',    'color': '#0866ff', 'key_url': 'https://llama.developer.meta.com/'},
    'mistral':   {'name': 'Mistral Large', 'maker': 'Mistral AI', 'model': 'mistral-large-latest',           'url': 'https://api.mistral.ai/v1/chat/completions',                                          'auth': 'Bearer',    'color': '#ff7000', 'key_url': 'https://console.mistral.ai/api-keys/'},
}

# Currently active provider — 'local' uses Ollama, others call external APIs
ACTIVE_PROVIDER = 'local'

# API keys: {provider_id: api_key_string}
PROVIDER_API_KEYS: dict = {}

# Rate-limit timeouts: {provider_id: unix_timestamp_when_available_again}
PROVIDER_TIMEOUTS: dict = {}

# When True, fall back to local Ollama if an external provider call fails
FALLBACK_TO_LOCAL = True


def get_provider_status(provider_id: str) -> str:
    """
    Returns one of:
      'local'    — the local Ollama provider
      'ready'    — external, key present, not rate-limited
      'timeout'  — external, currently rate-limited
      'no_key'   — external, no API key configured
    """
    if provider_id == 'local':
        return 'local'
    key = PROVIDER_API_KEYS.get(provider_id, '').strip()
    if not key:
        return 'no_key'
    until = PROVIDER_TIMEOUTS.get(provider_id, 0)
    if until and time.time() < until:
        return 'timeout'
    return 'ready'


def get_provider_timeout_str(provider_id: str) -> str:
    """Returns human-readable string like 'until 3:45 PM', or empty string."""
    until = PROVIDER_TIMEOUTS.get(provider_id, 0)
    if until and time.time() < until:
        import datetime as _dt
        return f"until {_dt.datetime.fromtimestamp(until).strftime('%I:%M %p')}"
    return ''


def set_provider_timeout(provider_id: str, seconds: int = 3600):
    """Mark a provider as rate-limited for the given number of seconds."""
    PROVIDER_TIMEOUTS[provider_id] = time.time() + seconds


def query_external_llm(provider_id: str, prompt: str, max_tokens: int = 2000, images_b64: list = None) -> str:
    """
    Route prompt to the chosen external LLM API, return answer text.
    Supports OpenAI-compatible (Bearer), Anthropic (x-api-key), Google (key_param).
    Automatically sets a rate-limit timeout on HTTP 429 responses.
    Returns a string starting with \\n\\n❌ on any error (triggers fallback in rag_query).
    """
    import json as _json
    prov   = EXTERNAL_PROVIDERS[provider_id]
    apikey = PROVIDER_API_KEYS.get(provider_id, '').strip()
    model  = prov['model']
    # Allow {model} placeholder in URL (used by Gemini so URL stays in sync with model)
    url    = prov['url'].replace('{model}', model) if prov['url'] else ''
    auth   = prov['auth']

    if not apikey:
        return (f"\n\n❌ No API key for {prov['name']}.\n"
                f"Add your key in Settings → External AI APIs.")

    headers = {'Content-Type': 'application/json'}
    params  = {}

    if auth == 'Bearer':
        headers['Authorization'] = f"Bearer {apikey}"
        if images_b64:
            img_content = [{'type': 'text', 'text': prompt}]
            for img in images_b64:
                img_content.append({'type': 'image_url',
                                    'image_url': {'url': f'data:image/png;base64,{img}'}})
            payload = {'model': model, 'messages': [{'role': 'user', 'content': img_content}], 'max_tokens': max_tokens}
        else:
            payload = {'model': model, 'messages': [{'role': 'user', 'content': prompt}], 'max_tokens': max_tokens}

    elif auth == 'x-api-key':
        headers['x-api-key']         = apikey
        headers['anthropic-version'] = '2023-06-01'
        if images_b64:
            img_content = []
            for img in images_b64:
                img_content.append({'type': 'image',
                                    'source': {'type': 'base64', 'media_type': 'image/png', 'data': img}})
            img_content.append({'type': 'text', 'text': prompt})
            payload = {'model': model, 'max_tokens': max_tokens,
                       'messages': [{'role': 'user', 'content': img_content}]}
        else:
            payload = {'model': model, 'max_tokens': max_tokens, 'messages': [{'role': 'user', 'content': prompt}]}

    elif auth == 'key_param':
        params['key'] = apikey
        if images_b64:
            parts = []
            for img in images_b64:
                parts.append({'inline_data': {'mime_type': 'image/png', 'data': img}})
            parts.append({'text': prompt})
            payload = {'contents': [{'parts': parts}],
                       'generationConfig': {'maxOutputTokens': max_tokens}}
        else:
            payload = {'contents': [{'parts': [{'text': prompt}]}],
                       'generationConfig': {'maxOutputTokens': max_tokens}}
    else:
        return "\n\n❌ Unknown auth style for this provider."

    try:
        resp = requests.post(url, json=payload, headers=headers, params=params, timeout=120)

        if resp.status_code == 429:
            # Use the retry-after header if present, but cap at 5 minutes for
            # free-tier providers that incorrectly report 1-hour timeouts
            retry_after = min(int(resp.headers.get('retry-after', 300)), 300)
            set_provider_timeout(provider_id, retry_after)
            import datetime as _dt
            until_str = _dt.datetime.fromtimestamp(time.time() + retry_after).strftime('%I:%M %p')
            return (f"\n\n❌ {prov['name']} rate limit reached. Quota resets at {until_str}.\n"
                    f"Free tier allows ~15 requests/minute. Falling back to local Ollama.")

        if resp.status_code == 401:
            return (f"\n\n❌ {prov['name']}: Invalid API key (HTTP 401).\n"
                    f"Check your key in Settings → External AI APIs.")

        if resp.status_code == 403:
            return (f"\n\n❌ {prov['name']}: Access denied (HTTP 403).\n"
                    f"Your key may not have access to model '{model}'.\n"
                    f"Check your account permissions at the provider's console.")

        if not resp.ok:
            # Try to extract a useful message from the response body
            try:
                err_body = resp.json()
                err_msg  = (err_body.get('error', {}).get('message')
                            or err_body.get('message')
                            or resp.text[:300])
            except Exception:
                err_msg = resp.text[:300]
            return f"\n\n❌ {prov['name']} API error (HTTP {resp.status_code}): {err_msg}"

        data = resp.json()

        if auth == 'Bearer':
            return data['choices'][0]['message']['content']

        elif auth == 'x-api-key':
            return data['content'][0]['text']

        elif auth == 'key_param':
            # Gemini may return 200 OK but with no candidates if content was blocked
            candidates = data.get('candidates', [])
            if not candidates:
                block_reason = data.get('promptFeedback', {}).get('blockReason', 'unknown')
                return (f"\n\n❌ {prov['name']}: Response blocked by safety filters "
                        f"(reason: {block_reason}).\nTry rephrasing your question.")
            finish = candidates[0].get('finishReason', '')
            if finish == 'SAFETY':
                return (f"\n\n❌ {prov['name']}: Response blocked — SAFETY filter triggered.\n"
                        f"Try rephrasing your question.")
            try:
                return candidates[0]['content']['parts'][0]['text']
            except (KeyError, IndexError) as ke:
                return (f"\n\n❌ {prov['name']}: Unexpected response format — {ke}\n"
                        f"Raw response: {str(data)[:300]}")

    except requests.exceptions.Timeout:
        return f"\n\n❌ {prov['name']} timed out after 120s."
    except requests.exceptions.ConnectionError:
        return f"\n\n❌ Cannot reach {prov['name']}. Check your internet connection."
    except Exception as exc:
        return f"\n\n❌ {prov['name']} error: {type(exc).__name__}: {exc}"

    return "\n\n❌ Unknown error."


def test_provider_connection(provider_id: str, api_key: str = None) -> dict:
    """
    Fire a tiny 'say hello' request to verify a provider key works end-to-end.
    Uses the key supplied (not-yet-saved entry box value) or falls back to stored key.

    Returns a dict:
      ok        bool   — True = got a real reply
      status    int    — HTTP status code (0 = no network)
      provider  str    — display name
      model     str    — model string used
      message   str    — one-line human summary (shown in popup header)
      detail    str    — full diagnostic text (shown in popup body)
    """
    prov  = EXTERNAL_PROVIDERS.get(provider_id, {})
    name  = prov.get('name', provider_id)
    model = prov.get('model', '')
    auth  = prov.get('auth')
    url   = (prov.get('url') or '').replace('{model}', model)
    key   = (api_key or PROVIDER_API_KEYS.get(provider_id, '')).strip()

    def _r(ok, status, message, detail=''):
        return {'ok': ok, 'status': status, 'provider': name,
                'model': model, 'message': message, 'detail': detail}

    if not key:
        return _r(False, 0, 'No API key entered.',
                  'Type or paste your API key then click Test.')
    if not url:
        return _r(False, 0, 'Local Ollama does not need a connection test.', '')

    headers = {'Content-Type': 'application/json'}
    params  = {}
    ping    = "Reply with exactly one word: CONNECTED"

    if auth == 'Bearer':
        headers['Authorization'] = f"Bearer {key}"
        payload = {'model': model,
                   'messages': [{'role': 'user', 'content': ping}],
                   'max_tokens': 10}
    elif auth == 'x-api-key':
        headers['x-api-key']         = key
        headers['anthropic-version'] = '2023-06-01'
        payload = {'model': model, 'max_tokens': 10,
                   'messages': [{'role': 'user', 'content': ping}]}
    elif auth == 'key_param':
        params['key'] = key
        payload = {'contents': [{'parts': [{'text': ping}]}],
                   'generationConfig': {'maxOutputTokens': 10}}
    else:
        return _r(False, 0, f'Unknown auth style: {auth}')

    try:
        resp   = requests.post(url, json=payload, headers=headers,
                               params=params, timeout=20)
        status = resp.status_code
        try:
            body = resp.json()
        except Exception:
            body = {}
        raw = resp.text[:600]

        def _err_msg():
            return (body.get('error', {}).get('message')
                    or body.get('message') or raw)

        if status == 200:
            try:
                if auth == 'Bearer':
                    reply = body['choices'][0]['message']['content'].strip()
                elif auth == 'x-api-key':
                    reply = body['content'][0]['text'].strip()
                elif auth == 'key_param':
                    cands = body.get('candidates', [])
                    if not cands:
                        block = body.get('promptFeedback', {}).get('blockReason', 'unknown')
                        return _r(False, 200,
                                  f'Connected but response blocked (reason: {block}).',
                                  raw)
                    reply = cands[0]['content']['parts'][0]['text'].strip()
                detail = (f"Provider : {name}\n"
                          f"Model    : {model}\n"
                          f"HTTP     : 200 OK\n"
                          f"Reply    : {reply}")
                return _r(True, 200,
                          f'✅ Connected!  Model replied: "{reply}"', detail)
            except (KeyError, IndexError) as e:
                return _r(False, 200,
                          'Connected but response format was unexpected.',
                          f'Parse error: {e}\n\nRaw response:\n{raw}')

        elif status == 401:
            return _r(False, 401,
                      '❌ Invalid API key — rejected by server (HTTP 401).',
                      f'The key you entered was not accepted.\n'
                      f'Double-check you copied the full key.\n\n{_err_msg()}')

        elif status == 403:
            return _r(False, 403,
                      f'❌ Access denied (HTTP 403) — key valid but no access to "{model}".',
                      f'Your key works but may not have permission to use model "{model}".\n'
                      f'Check your plan at {prov.get("key_url","the provider console")}.\n\n{_err_msg()}')

        elif status == 404:
            return _r(False, 404,
                      f'❌ Model not found (HTTP 404) — "{model}" may not exist on your plan.',
                      f'The model name "{model}" was not recognised.\n'
                      f'Your plan may use a different model name.\n\n{_err_msg()}')

        elif status == 429:
            retry = int(resp.headers.get('retry-after', 300))
            import datetime as _dt
            until = _dt.datetime.fromtimestamp(time.time() + retry).strftime('%I:%M %p')
            return _r(False, 429,
                      f'⚠️ Key is valid but rate-limited until {until}.',
                      f'Free tier limit reached. Wait ~{retry}s and try again.\n\n{raw}')

        else:
            return _r(False, status,
                      f'❌ HTTP {status} error.',
                      f'Server returned an unexpected status.\n\n{_err_msg()}')

    except requests.exceptions.Timeout:
        return _r(False, 0, '❌ Timed out after 20s.',
                  'Server did not respond. Check your internet connection.')
    except requests.exceptions.ConnectionError as e:
        return _r(False, 0, f'❌ Cannot reach {name}.',
                  f'Network error — check your internet connection.\n\n{e}')
    except Exception as e:
        return _r(False, 0, f'❌ Unexpected error: {type(e).__name__}', str(e))


# GUI_MODE: set to True by rag_gui.py before calling any functions.
# When True, the terminal spinner is disabled and replaced with simple
# periodic progress lines that are safe for the Tkinter output queue.
GUI_MODE = False

# When True (set by ai_prowler_mcp.py at startup), query_ollama skips the
# terminal spinner entirely and returns the answer silently so _capture_stdout
# gets a clean string instead of spinner escape sequences mixed with tokens.
_MCP_MODE = False

# Module-level cache for ChromaDB client and embedding model.
# Populated on first get_chroma_client() call; reused for all subsequent
# calls so the embedding model (all-MiniLM-L6-v2) is only loaded once.
_chroma_client_cache = None
_embedding_func_cache = None

# ── Indexing serialisation lock ───────────────────────────────────────────────
# Protects against concurrent writes to ChromaDB from two independent sources:
#   1. MCP tool calls (index_path / reindex_file / reindex_directory) running
#      inside the uvicorn async event loop (serialized within one process, but
#      the event loop itself may interleave with OS threads).
#   2. The file watchdog daemon (file_watchdog.py) which runs its debounce
#      flush loop in a separate OS thread and calls index_file_list() directly.
#
# Without this lock the two can interleave their ChromaDB delete+add sequences,
# producing duplicate chunks or HNSW index corruption (the same root cause as
# the v7.0.0 E2E test contamination incident).
#
# RLock (reentrant) is used so that code paths that call index_file_list()
# from within another index_file_list() call (e.g. email archive expansion)
# don't deadlock on the same thread.
#
# The lock does NOT serialise read-only calls (search_documents, get_stats,
# etc.) — only write operations that modify ChromaDB collections.
import threading as _threading
_index_write_lock = _threading.RLock()

# Configuration file location
CONFIG_FILE = Path.home() / '.rag_config.json'

# Owner's display name for personal mode — shown as `source` in learnings
# recorded by the owner on a personal install. Set via Settings tab.
OWNER_NAME: str = ""

# Owner's home address — Street/City/State/ZIP, set via Settings tab under
# the owner name field (added v8.1.3). Used by Proactive Alerts (Morning
# Briefing fallback, Weekly Weather Watch) as the single source of truth
# for "what town's weather should we check" — previously each job read
# from its own separate, hardcoded default inside scheduler_engine.py's
# config schema, with no GUI field of any kind to change it. Weather
# lookups only use City/State/ZIP (Street isn't useful for geocoding);
# Street is stored for completeness as part of a real mailing address,
# not currently read by anything else. See ai_prowler_mcp.py's
# _get_personal_owner_address()/_get_personal_owner_location_string() for
# how this is actually consumed.
OWNER_STREET: str = ""
OWNER_CITY: str = ""
OWNER_STATE: str = ""
OWNER_ZIP: str = ""

# Allow the test sandbox (and power users) to redirect ChromaDB to a different
# directory via env var. AIPROWLER_TEST_STATE_DIR is the sandbox root; we place
# the DB in a 'rag_database' subdir there — same layout as production.
# If neither env var is set, defaults to the standard production location.
_TEST_STATE_DIR = os.environ.get("AIPROWLER_TEST_STATE_DIR", "").strip()
if _TEST_STATE_DIR:
    CHROMA_DB_PATH = str(Path(_TEST_STATE_DIR) / 'rag_database')

# The index may live in a newer folder beside the default one (index_upgrade.py builds it
# in the background and switches over when it is complete). _follow_index_switch() moves a
# running program over without a restart.
try:
    import index_upgrade as _index_upgrade
except Exception:                            # partial update without index_upgrade.py
    _index_upgrade = None
DEFAULT_CHROMA_DB_PATH = CHROMA_DB_PATH
_index_pointer_seen = None
if _index_upgrade is not None:
    _index_pointer_seen = _index_upgrade.pointer_stamp(DEFAULT_CHROMA_DB_PATH)
    CHROMA_DB_PATH = _index_upgrade.active_path(DEFAULT_CHROMA_DB_PATH)
_followed_db_path = CHROMA_DB_PATH
_retired_chroma_clients = []                 # still open: a search may be using one

# -- Safe-save helpers (2026-10-19) - defined BEFORE load_config(), which runs at import --
try:
    import safe_save as _safe_save          # shared crash-safe saves (2026-10-19)
except Exception:                            # partial update without safe_save.py
    _safe_save = None


def _atomic_write_text(path, text, retries=40, delay=0.05):
    """Atomic text save (see _atomic_write_json). UTF-8, '\\n' -> os.linesep
    like open(path, 'w')."""
    if _safe_save is not None:
        return _safe_save.atomic_write_text(path, text, retries=retries, delay=delay)
    path = Path(path)
    tmp = path.with_name(f"{path.name}.tmp-{os.getpid()}-{threading.get_ident()}")
    try:
        with open(tmp, 'w', encoding='utf-8') as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        for attempt in range(retries):
            try:
                os.replace(tmp, path)
                return
            except PermissionError:
                if attempt == retries - 1:
                    raise
                time.sleep(delay)
    finally:
        try:
            if tmp.exists():
                tmp.unlink()
        except OSError:
            pass


def _read_json_retry(path, default=None):
    """json.load with a few quick retries (an empty / half-written / locked read
    is retried before giving up). Returns `default` if missing or still
    unreadable."""
    if _safe_save is not None:
        return _safe_save.read_json_retry(path, default)
    path = Path(path)
    for attempt in range(5):
        try:
            with open(path, 'r', encoding='utf-8') as f:
                return json.load(f)
        except FileNotFoundError:
            return default
        except (ValueError, OSError):
            if attempt < 4:
                time.sleep(0.05)
    return default


def _read_json_for_update(path):
    """Read a JSON settings dict that is about to be CHANGED AND SAVED BACK
    (save_config & co.: load -> set one key -> save the whole dict).

    The old code did `except: config = {}` - so if the read hit a half-written
    or damaged file, the save that followed wrote back ONLY the one key being
    changed, wiping every other setting (API keys, model, tokens...). Now: retry
    the read, and if the file exists but still can't be read, keep a copy as
    <name>.unreadable-<timestamp> and RAISE, so the caller's save fails instead
    of writing over the user's settings. Missing file -> {} (first save)."""
    path = Path(path)
    if not path.exists():
        return {}
    _bad = object()
    data = _read_json_retry(path, _bad)
    if isinstance(data, dict):
        return data
    try:
        import shutil as _sh
        _sh.copy2(path, path.with_name(f"{path.name}.unreadable-{datetime.now().strftime('%Y%m%d-%H%M%S')}"))
    except Exception:
        pass
    raise ValueError(f"{path.name} exists but can't be read - not saving over it")


def _atomic_write_json(path, data, retries=40, delay=0.05):
    """Safe-save (2026-10-19, David): write `data` as JSON to a temp file in the
    same folder, flush it to disk, then swap it over `path` with os.replace().

    The old way - open(path, 'w') then json.dump - truncates the file first, so
    for a moment it is EMPTY. Anything reading it then (the MCP read allowlist
    check, the GUI, the file watcher, another process) got an empty list - and
    load_auto_update_list() returns [] on a bad read, so a caller that then
    added a folder and saved could WIPE the whole tracked list. os.replace() is
    atomic: a reader sees the old file or the new one, never a half-written one.

    On Windows os.replace() is refused (PermissionError) while another process
    has the target open for reading, so retry briefly (default ~2 s total).
    Raises on final failure; the temp file is always cleaned up."""
    if _safe_save is not None:
        return _safe_save.atomic_write_json(path, data, retries=retries, delay=delay)
    path = Path(path)
    tmp = path.with_name(f"{path.name}.tmp-{os.getpid()}-{threading.get_ident()}")
    try:
        with open(tmp, 'w', encoding='utf-8') as f:
            json.dump(data, f, indent=2)
            f.flush()
            os.fsync(f.fileno())
        for attempt in range(retries):
            try:
                os.replace(tmp, path)
                return
            except PermissionError:
                if attempt == retries - 1:
                    raise
                time.sleep(delay)
    finally:
        try:
            if tmp.exists():
                tmp.unlink()
        except OSError:
            pass


def load_config():
    """Load configuration from file"""
    global OLLAMA_MODEL, OLLAMA_URL, SHOW_SOURCES, GPU_LAYERS, DEBUG_OUTPUT
    global ACTIVE_PROVIDER, PROVIDER_API_KEYS, PROVIDER_TIMEOUTS, OCR_DEBUG, OWNER_NAME
    global OWNER_STREET, OWNER_CITY, OWNER_STATE, OWNER_ZIP

    config = {}
    if CONFIG_FILE.exists():
        try:
            config = _read_json_retry(CONFIG_FILE, {})     # retries a mid-save read
            if not isinstance(config, dict):
                config = {}
            if config:
                OLLAMA_MODEL     = config.get('model',           OLLAMA_MODEL)
                OLLAMA_URL       = config.get('url',             OLLAMA_URL)
                # 'chunk_size' / 'chunk_overlap' from older versions are not used any more:
                # blocks follow what the search model reads (CHUNK_PIECES).
                SHOW_SOURCES     = config.get('show_sources',    SHOW_SOURCES)
                GPU_LAYERS       = config.get('gpu_layers',      GPU_LAYERS)
                DEBUG_OUTPUT     = config.get('debug_output',    DEBUG_OUTPUT)
                OCR_DEBUG        = config.get('ocr_debug',       OCR_DEBUG)
                ACTIVE_PROVIDER  = config.get('active_provider', ACTIVE_PROVIDER)
                PROVIDER_API_KEYS= config.get('provider_api_keys', {})
                OWNER_NAME       = config.get('owner_name',      OWNER_NAME)
                # Load timeouts but discard any that have already expired
                raw_timeouts = config.get('provider_timeouts', {})
                now = time.time()
                PROVIDER_TIMEOUTS = {k: v for k, v in raw_timeouts.items() if v > now}
        except:
            pass

    # owner_name/owner_street/owner_city/owner_state/owner_zip are stored in
    # ~/.ai-prowler/config.json — read them from there so they survive
    # reinstall. Takes priority over any legacy value that may still exist
    # in ~/.rag_config.json.
    try:
        _ai_cfg_path = Path.home() / '.ai-prowler' / 'config.json'
        if _ai_cfg_path.exists():
            with open(_ai_cfg_path, 'r', encoding='utf-8') as f:
                _ai_cfg = json.load(f)
            if _ai_cfg.get('owner_name', '').strip():
                OWNER_NAME = _ai_cfg['owner_name'].strip()
            OWNER_STREET = _ai_cfg.get('owner_street', OWNER_STREET)
            OWNER_CITY   = _ai_cfg.get('owner_city',   OWNER_CITY)
            OWNER_STATE  = _ai_cfg.get('owner_state',  OWNER_STATE)
            OWNER_ZIP    = _ai_cfg.get('owner_zip',    OWNER_ZIP)
    except Exception:
        pass

    return config


def load_extension_config():
    """
    Merge user-customised extension lists from config into the live global sets.
    Called once at startup so custom additions survive restarts.

    Config keys used:
      'ext_supported_add'  : list of extensions to ADD to SUPPORTED_EXTENSIONS
      'ext_supported_remove': list of extensions to REMOVE from SUPPORTED_EXTENSIONS
      'ext_skipped_add'    : list of extensions to ADD to SKIP_EXTENSIONS
      'ext_skipped_remove' : list of extensions to REMOVE from SKIP_EXTENSIONS
      'dir_skipped_add'    : list of directory names to ADD to SKIP_DIRECTORIES
      'dir_skipped_remove' : list of directory names to REMOVE from SKIP_DIRECTORIES
    """
    global SUPPORTED_EXTENSIONS, SKIP_EXTENSIONS, SKIP_DIRECTORIES

    if not CONFIG_FILE.exists():
        return

    try:
        with open(CONFIG_FILE, 'r') as f:
            config = json.load(f)
    except Exception:
        return

    def _norm_ext(e):
        e = e.strip().lower()
        return e if e.startswith('.') else '.' + e

    for ext in config.get('ext_supported_add', []):
        SUPPORTED_EXTENSIONS.add(_norm_ext(ext))
    for ext in config.get('ext_supported_remove', []):
        SUPPORTED_EXTENSIONS.discard(_norm_ext(ext))
    for ext in config.get('ext_skipped_add', []):
        SKIP_EXTENSIONS.add(_norm_ext(ext))
    for ext in config.get('ext_skipped_remove', []):
        SKIP_EXTENSIONS.discard(_norm_ext(ext))
    for d in config.get('dir_skipped_add', []):
        SKIP_DIRECTORIES.add(d.strip())
    for d in config.get('dir_skipped_remove', []):
        SKIP_DIRECTORIES.discard(d.strip())

def save_config(model=None, url=None, chunk_size=None, chunk_overlap=None,
                show_sources=None, gpu_layers=None, mic_silence_secs=None,
                debug_output=None, debug_view=None, auto_start_ollama=None,
                active_provider=None, provider_api_keys=None, provider_timeouts=None,
                ocr_debug=None, owner_name=None, owner_street=None,
                owner_city=None, owner_state=None, owner_zip=None):
    """Save configuration to file"""
    # Load -> change -> save the whole dict, so an unreadable read must NOT
    # become {} silently (that saved back only this one key and wiped the rest).
    try:
        config = _read_json_for_update(CONFIG_FILE)
    except Exception:
        return False

    if model              is not None: config['model']              = model
    if url                is not None: config['url']                = url
    if chunk_size         is not None: config['chunk_size']         = chunk_size
    if chunk_overlap      is not None: config['chunk_overlap']      = chunk_overlap
    if show_sources       is not None: config['show_sources']       = show_sources
    if gpu_layers         is not None: config['gpu_layers']         = gpu_layers
    if mic_silence_secs   is not None: config['mic_silence_secs']   = mic_silence_secs
    if debug_output       is not None: config['debug_output']       = debug_output
    if debug_view         is not None: config['debug_view']         = debug_view
    if auto_start_ollama  is not None: config['auto_start_ollama']  = auto_start_ollama
    if active_provider    is not None: config['active_provider']    = active_provider
    if provider_api_keys  is not None: config['provider_api_keys']  = provider_api_keys
    if provider_timeouts  is not None: config['provider_timeouts']  = provider_timeouts
    if ocr_debug          is not None: config['ocr_debug']          = ocr_debug

    try:
        _atomic_write_json(CONFIG_FILE, config)
    except Exception:
        return False

    # owner_name/owner_street/owner_city/owner_state/owner_zip are stored in
    # ~/.ai-prowler/config.json (not CONFIG_FILE) so they survive reinstall —
    # the uninstaller always deletes ~/.rag_config.json but never touches
    # ~/.ai-prowler/. Also allows _get_personal_owner_name()/
    # _get_personal_owner_address() to read fresh on every call without
    # depending on the stale in-memory OWNER_* globals (fixes live-update
    # bug when these are set mid-session).
    if any(v is not None for v in
          (owner_name, owner_street, owner_city, owner_state, owner_zip)):
        try:
            _ai_cfg_path = Path.home() / '.ai-prowler' / 'config.json'
            _ai_cfg_path.parent.mkdir(parents=True, exist_ok=True)
            _ai_cfg = _read_json_for_update(_ai_cfg_path)
            if owner_name is not None:
                _ai_cfg['owner_name'] = owner_name.strip()
            if owner_street is not None:
                _ai_cfg['owner_street'] = owner_street.strip()
            if owner_city is not None:
                _ai_cfg['owner_city'] = owner_city.strip()
            if owner_state is not None:
                _ai_cfg['owner_state'] = owner_state.strip()
            if owner_zip is not None:
                _ai_cfg['owner_zip'] = owner_zip.strip()
            _atomic_write_json(_ai_cfg_path, _ai_cfg)
        except Exception:
            return False

    return True


def validate_model_config():
    """
    Verify that the model currently saved in config actually exists in Ollama.

    Called once at startup after load_config().  If the model from the config
    file is not present (e.g. after a reinstall where the config file survived
    but Ollama was wiped), the app resets to the compiled-in default
    (OLLAMA_MODEL = 'llama3.2:1b') and writes that back to the config so the
    stale value does not persist.

    This is the safety net that prevents a leftover ~/.rag_config.json from a
    previous install causing 'model not found' errors on a fresh install.
    """
    global OLLAMA_MODEL
    try:
        response = requests.get(f"{OLLAMA_URL}/api/tags", timeout=5)
        if response.status_code != 200:
            return  # Ollama not running yet — skip validation, don't reset
        available = [m['name'] for m in response.json().get('models', [])]
        if OLLAMA_MODEL not in available:
            # Saved model is missing — reset to the compiled-in default
            default = "llama3.2:1b"
            print(f"⚠️  Configured model '{OLLAMA_MODEL}' not found in Ollama — "                  f"resetting to default '{default}'.")
            OLLAMA_MODEL = default
            save_config(model=default)
    except Exception:
        pass  # Ollama not reachable — leave config unchanged


def save_extension_config(supported_extensions: set, skipped_extensions: set,
                          skipped_directories: set):
    """
    Persist the current (user-modified) extension and directory sets to config.

    Stores deltas relative to the built-in defaults so the file stays small
    and readable.  Also stores the full current sets for direct reload.
    """
    # Compute built-in defaults (re-import to compare cleanly)
    from importlib import import_module
    import importlib, types

    # We store the full current sets — simplest and most reliable approach
    try:
        config = _read_json_for_update(CONFIG_FILE)   # never silently {} (see save_config)
    except Exception:
        return False

    config['ext_supported_current']  = sorted(supported_extensions)
    config['ext_skipped_current']    = sorted(skipped_extensions)
    config['dir_skipped_current']    = sorted(skipped_directories)

    try:
        _atomic_write_json(CONFIG_FILE, config)
        return True
    except Exception:
        return False


def load_full_extension_config():
    """
    Load the full saved extension sets if they exist, otherwise return the
    built-in defaults.  Returns (supported_set, skipped_set, dir_set).
    """
    if CONFIG_FILE.exists():
        try:
            with open(CONFIG_FILE, 'r') as f:
                config = json.load(f)
            if 'ext_supported_current' in config:
                return (
                    set(config['ext_supported_current']),
                    set(config['ext_skipped_current']),
                    set(config['dir_skipped_current']),
                )
        except Exception:
            pass
    return (set(SUPPORTED_EXTENSIONS), set(SKIP_EXTENSIONS), set(SKIP_DIRECTORIES))

def get_model_context_window(model_name):
    """Get context window size for a model"""
    # Try exact match
    if model_name in MODEL_CONTEXT_WINDOWS:
        return MODEL_CONTEXT_WINDOWS[model_name]
    
    # Try base model name (without version tag)
    base_name = model_name.split(':')[0] if ':' in model_name else model_name
    for key in MODEL_CONTEXT_WINDOWS:
        if key.startswith(base_name):
            return MODEL_CONTEXT_WINDOWS[key]
    
    # Default fallback
    return MODEL_CONTEXT_WINDOWS["default"]

def calculate_optimal_chunks(model_name, max_chunks=3):
    """Calculate optimal number of chunks based on model context window.

    Capped at 3 (default).  Each chunk ≈ 500 words / 750 tokens, so 3 chunks
    ≈ 2,250 context tokens.  With 2,512 reserved for the system prompt +
    question + response (2000 tokens) that totals ≈ 4,750 tokens — comfortably 
    inside the 8,192 default num_ctx with plenty of headroom.
    """
    context_window   = get_model_context_window(model_name)
    available_tokens = context_window - 2500   # headroom for prompt+response (2000 tokens)
    tokens_per_chunk = 750
    max_possible     = available_tokens // tokens_per_chunk
    return min(max_possible, max_chunks)


# ─────────────────────────────────────────────────────────────────────────────
# num_ctx helpers
#
# CRITICAL RULE: prewarm_ollama() and every query_ollama() call MUST use the
# SAME num_ctx value.  If they differ, Ollama silently unloads and reloads the
# model between the prewarm and the first real query — causing 5-8 min delay.
#
# How the GUI "Context Chunks" dropdown maps to token counts:
#
#   Chunks | Context tokens | + 500 response | Total needed | Safe @ 8192?
#   -------+----------------+----------------+--------------+-------------
#   Auto=5 |   ~3,750       |    4,250       |   4,250      |  ✅ Yes
#     3    |   ~2,250       |    2,750       |   2,750      |  ✅ Yes
#     7    |   ~5,250       |    5,750       |   5,750      |  ✅ Yes
#    10    |   ~7,500       |    8,000       |   8,000      |  ⚠️ Borderline
#    15    |  ~11,250       |   11,750       |  11,750      |  ❌ Bumps to 12288
#    20    |  ~15,000       |   15,500       |  15,500      |  ❌ Bumps to 16384
#
# When the user picks 15 or 20 chunks, safe_num_ctx_for_prompt() bumps num_ctx
# automatically AND prewarm_ollama() is called again with the new value so the
# model is reloaded ONCE (intentionally) rather than silently mid-query.
# ─────────────────────────────────────────────────────────────────────────────

_MODEL_NUM_CTX = {
    # Small models — 8192 gives plenty of headroom for ≤7 chunks
    "llama3.2:1b":   8192,
    "qwen2.5:0.5b":  8192,
    "qwen2.5:1.5b":  8192,
    "gemma:2b":      8192,
    "phi3:mini":     8192,
    # Mid-range 3b-8b
    "llama3.2:3b":   8192,
    "qwen2.5:3b":    8192,
    "llama3.1:8b":   8192,
    "qwen2.5:7b":    8192,
    "mistral:7b":    8192,
    "gemma:7b":      8192,
    # Large
    "llama3.1:70b":  16384,
    "qwen2.5:14b":   16384,
    "qwen2.5:32b":   16384,
    "mixtral:8x7b":  16384,
    "default":       8192,
}

def get_model_num_ctx(model_name: str) -> int:
    """Return the baseline num_ctx for a model.

    This is the value used for prewarm and for queries where the prompt fits
    within the window.  Use safe_num_ctx_for_prompt() when you have an actual
    assembled prompt and need a guaranteed-safe value.
    """
    if model_name in _MODEL_NUM_CTX:
        return _MODEL_NUM_CTX[model_name]
    base = model_name.split(":")[0] if ":" in model_name else model_name
    for key, val in _MODEL_NUM_CTX.items():
        if key.startswith(base):
            return val
    return _MODEL_NUM_CTX["default"]


def safe_num_ctx_for_prompt(prompt: str, max_tokens: int, model_name: str) -> int:
    """Return the smallest num_ctx that fits prompt + response without overflow.

    CALIBRATED — measured from live Ollama output (prompt_eval_count field):
      5-chunk prompt: 2,566 words → 4,974 actual tokens  (ratio = 1.94 t/w)
      Old × 1.5 estimate = 3,849 → underestimate by 29% → Ollama silently
      hangs in streaming mode when context overflows, then corrupts model state
      so subsequent queries also fail until a full reload.

      Fix: use × 2.0 (safely above measured 1.94 ratio) + 512 safety buffer.

    Chunk capacity at each num_ctx with × 2.0 estimator (750 words/chunk):
      8,192  → max ~3 chunks before reload    (1b-8b models default)
      16,384 → max ~9 chunks before reload    (14b-70b models default)

    Steps:
      1. Estimate token count (words × 2.0).
      2. Add max_tokens + 512 safety buffer.
      3. If fits in baseline num_ctx → return baseline (no reload).
      4. If overflows → round up to next 1,024 and warn. Caller re-prewarns.
    """
    import math
    base_ctx      = get_model_num_ctx(model_name)
    prompt_tokens = int(len(prompt.split()) * 2.0)   # calibrated: actual ~1.94 t/w
    needed        = prompt_tokens + max_tokens + 512  # 512 = safety buffer
    if needed > base_ctx:
        bumped = math.ceil(needed / 1024) * 1024
        print(f"⚠️  CONTEXT OVERFLOW: prompt ~{prompt_tokens} tok + {max_tokens} response "
              f"= {needed} tok  >  num_ctx {base_ctx}.  "
              f"Bumping num_ctx → {bumped}.  "
              f"This triggers a model reload (~2min on CPU). "
              f"Use 3 or fewer chunks to stay within {base_ctx} and avoid this.")
        return bumped
    return base_ctx

# Load config at startup.
#
# v8.1.5 fix: this used to ALSO call validate_model_config() here,
# unconditionally, on every import of this module — including by
# ai_prowler_mcp.py (the MCP server), which never calls query_ollama(),
# rag_query(), prewarm_ollama(), or validate_model_config() itself, and
# doesn't need a local LLM at all in the current MCP-only design (Claude, Muse, or Grok
# does all reasoning; AI-Prowler just serves indexed chunks). That import-
# time call made every MCP server startup silently depend on Ollama being
# installed and reachable at localhost:11434, purely as an unrequested
# side effect of `import rag_preprocessor` — not because anything on the
# MCP path actually needed the result.
#
# validate_model_config() itself is UNCHANGED and still fully callable —
# this only stops it from running automatically as an import side effect.
# The desktop GUI's local-LLM feature (gated behind SUPPORT_LOCAL_HW_LLM)
# is the only caller that could ever need it; if/when that feature is
# revisited, call validate_model_config() explicitly from rag_gui.py's own
# SUPPORT_LOCAL_HW_LLM-gated startup path instead of relying on it firing
# here for every process that imports this module.
load_config()

# Supported file extensions — content-bearing files worth indexing
SUPPORTED_EXTENSIONS = {
    # Documents
    '.txt', '.md', '.markdown', '.rst',
    '.pdf', '.docx', '.xlsx', '.xls', '.pptx', '.odt', '.rtf',
    # NOTE: .doc (legacy Word binary) and .ppt (legacy PowerPoint binary) are
    # intentionally NOT listed here. Both are OLE compound binary formats that
    # produce unreadable garbage when read as text. They require external
    # binaries (antiword, LibreOffice) with no pure-Python alternative.
    # Users with .doc/.ppt files should convert them to .docx/.pptx first.
    # Code / markup
    '.py', '.js', '.ts', '.jsx', '.tsx', '.cs', '.java', '.cpp', '.c', '.h',
    '.hpp', '.go', '.rs', '.rb', '.php', '.swift', '.kt', '.scala', '.r',
    # Extra code-file aliases that must match every member of
    # CODE_SCAN_EXTENSIONS below — without these, files with these
    # extensions are silently never indexed at all (they're filtered out
    # before load_file() or chunking ever runs).
    '.cc', '.cxx',          # C++ alternate extensions (siblings of .cpp)
    '.mjs', '.cjs',         # JS module variants (siblings of .js)
    '.groovy',              # JVM language (sibling of .java/.kt/.scala)
    '.pl', '.pm',           # Perl
    '.html', '.htm', '.css', '.scss', '.sass', '.less', '.xml', '.xhtml',
    '.json', '.yaml', '.yml', '.toml', '.ini', '.cfg', '.conf',
    # NOTE: .env is intentionally NOT here — it contains secrets (API keys,
    # DB passwords, tokens). See SKIP_EXTENSIONS below.
    # Data / logs
    '.csv', '.tsv', '.log', '.sql',
    # Images — OCR extracts text content via Tesseract
    '.jpg', '.jpeg', '.png', '.bmp', '.tiff', '.tif', '.gif',
    '.webp',             # WebP (Android / Google Photos)
    '.heic', '.heif',    # HEIC/HEIF (iPhone default since iOS 11) — needs pillow-heif
    # Email — single-message files (one email per file)
    '.eml', '.msg', '.emlx',
    # Email — archive/export files (multiple messages, handled by incremental indexer)
    '.mbox',   # Gmail Takeout, Thunderbird, Apple Mail export, Yahoo (via tools)
    '.rmail',  # GNU Emacs RMAIL / Babyl format
    '.babyl',  # GNU Babyl (alternate extension)
    '.mmdf',   # MMDF format (legacy Unix / SCO)
    # Scripts / config
    '.sh', '.bash', '.zsh', '.ps1', '.bat', '.cmd',
    '.gitignore', '.dockerignore', '.editorconfig',
}

# ── Code / script extensions — security-scan only ────────────────────────────
# Indexed as ONE chunk containing only the first 500 lines, prefixed with
# [SECURITY SCAN ONLY]. Lets Claude, Muse, or Grok detect malicious scripts without flooding
# semantic search with code boilerplate. Use grep for code search.
#
# INTENTIONALLY EXCLUDED from this set (fully semantically chunked instead):
#   .css/.scss/.sass/.less — stylesheets are design documentation, not
#       executables; semantic chunking over class names and comments is useful.
#   .sql — schema definitions and query libraries are documentation; users
#       index these to ask "what tables exist" or "what does this query do".
#   .md/.rst/.markdown — handled by load_md() before this branch is even
#       reached in load_file(); listed here only for clarity.
#   .env — excluded from SUPPORTED_EXTENSIONS entirely (contains secrets).
CODE_SCAN_EXTENSIONS = {
    '.py', '.rb', '.pl', '.pm', '.r',
    '.js', '.ts', '.jsx', '.tsx', '.mjs', '.cjs',
    '.java', '.kt', '.scala', '.groovy',
    '.cs', '.cpp', '.c', '.h', '.hpp', '.cc', '.cxx',
    '.go', '.rs', '.swift', '.php',
    '.sh', '.bash', '.zsh', '.ps1', '.bat', '.cmd',
}
CODE_SCAN_LINES = 500

# Extensions to always skip — binary, compiled, executable, media, archive
SKIP_EXTENSIONS = {
    # Legacy Office binary formats — OLE compound documents with no pure-Python
    # text extractor. Indexed as raw bytes = unreadable garbage. Skip them and
    # let users convert to .docx / .pptx before indexing.
    '.doc', '.ppt',
    # Executables & compiled binaries
    '.exe', '.dll', '.so', '.dylib', '.lib', '.a', '.o', '.obj',
    '.class', '.pyc', '.pyd', '.pyo', '.pdb', '.ilk', '.exp',
    '.com', '.scr', '.sys', '.drv', '.ocx', '.ax',
    # Archives & packages
    '.zip', '.rar', '.7z', '.tar', '.gz', '.bz2', '.xz', '.tgz',
    '.jar', '.war', '.ear', '.whl', '.egg', '.nupkg', '.vsix',
    '.deb', '.rpm', '.msi', '.pkg', '.dmg', '.iso', '.img',
    # Media — images (common formats moved to SUPPORTED_EXTENSIONS for OCR indexing)
    # Camera RAW and design-tool formats remain skipped — no OCR value.
    '.ico', '.svg', '.psd', '.ai', '.eps', '.raw',  # .webp moved to SUPPORTED_EXTENSIONS
    '.cr2', '.nef', '.orf', '.arw',
    # Media — audio / video
    '.mp3', '.mp4', '.wav', '.flac', '.aac', '.ogg', '.wma',
    '.avi', '.mkv', '.mov', '.wmv', '.flv', '.webm', '.m4v',
    '.m4a', '.opus', '.aiff',
    # Fonts
    '.ttf', '.otf', '.woff', '.woff2', '.eot',
    # Database files
    '.db', '.sqlite', '.sqlite3', '.mdb', '.accdb',
    # Virtual machines / disk images
    '.vmdk', '.vhd', '.vhdx', '.ova', '.ovf',
    # Temp / cache / lock
    '.tmp', '.temp', '.cache', '.lock', '.bak', '.swp', '.swo',
    '.DS_Store', '.Thumbs.db',
    # Secret / credential files — must never be indexed
    # .env files contain API keys, DB passwords, tokens, and other secrets.
    # Indexing them into ChromaDB would expose credentials to every search query.
    '.env',
}

# ----- Code Tools write-side: backup-filename pattern check -----
# The plain '.bak' in SKIP_EXTENSIONS catches files named 'foo.bak' but NOT
# 'rag_gui.py.bak1' because Path('rag_gui.py.bak1').suffix == '.bak1'. The
# helper below catches BOTH and is used at every SKIP_EXTENSIONS site so
# .bak<N> backup files produced by the new write tools never get indexed.
# This is Layer 2 of the 'backups are never indexed' guarantee. Layer 1
# lives in ai_prowler_mcp.py (the write tools themselves never push backups
# to ChromaDB).
import re as _bak_re_for_backup_check
_BACKUP_FILENAME_RE = _bak_re_for_backup_check.compile(
    r'\.bak\d+$', _bak_re_for_backup_check.IGNORECASE
)

def is_backup_filename(filename: str) -> bool:
    """True if filename ends with .bak<N> where N is one or more digits.

    Used alongside `ext in SKIP_EXTENSIONS` checks throughout this module so
    Code Tools backup files (rag_gui.py.bak1, etc.) are excluded from the
    indexer in the same places suffixes like .exe or .zip are excluded.
    """
    if not filename:
        return False
    return _BACKUP_FILENAME_RE.search(filename) is not None

# Directory names to always skip when walking trees
SKIP_DIRECTORIES = {
    # Version control
    '.git', '.svn', '.hg', '.bzr',
    # Package managers / deps
    'node_modules', 'bower_components', 'vendor',
    'packages', '.nuget',
    # Python
    '__pycache__', '.venv', 'venv', 'env', '.env',
    'site-packages', 'dist-info', 'egg-info',
    # Build output
    'build', 'dist', 'out', 'output', 'bin', 'obj',
    'target', 'release', 'debug', 'Debug', 'Release',
    '.next', '.nuxt', '.svelte-kit',
    # IDE / editor
    '.idea', '.vscode', '.vs', '.eclipse',
    '__MACOSX',
    # OS / system
    '$RECYCLE.BIN', 'System Volume Information',
    'Windows', 'Program Files', 'Program Files (x86)',
}

# Apply any user customisations saved from the Auto Scan Configuration tab.
# This runs at import time so every subsequent scan/index uses the saved sets.
def _apply_saved_extension_config():
    global SUPPORTED_EXTENSIONS, SKIP_EXTENSIONS, SKIP_DIRECTORIES
    _cfg = Path.home() / '.rag_config.json'
    if not _cfg.exists():
        return
    try:
        import json as _json
        with open(_cfg, 'r') as _f:
            _c = _json.load(_f)
        if 'ext_supported_current' in _c:
            SUPPORTED_EXTENSIONS = set(_c['ext_supported_current'])
            SKIP_EXTENSIONS      = set(_c['ext_skipped_current'])
            SKIP_DIRECTORIES     = set(_c['dir_skipped_current'])
    except Exception:
        pass

_apply_saved_extension_config()

# ═══════════════════════════════════════════════════════════
# LICENSE KEY SYSTEM
# ═══════════════════════════════════════════════════════════

LICENSE_FILE = Path.home() / '.rag_license.key'
LICENSE_REQUIRED = False  # Set to True to require license key

def generate_machine_id():
    """Generate unique machine identifier"""
    import platform
    import hashlib
    
    # Combine machine-specific info
    machine_info = f"{platform.node()}{platform.machine()}{platform.system()}"
    
    # Create hash
    machine_hash = hashlib.sha256(machine_info.encode()).hexdigest()[:16]
    return machine_hash

def validate_license_key(license_key):
    """Validate license key format and checksum"""
    import hashlib
    
    if not license_key or len(license_key) != 29:  # Format: XXXXX-XXXXX-XXXXX-XXXXX-XXXXX
        return False
    
    parts = license_key.split('-')
    if len(parts) != 5:
        return False
    
    # Verify each part is 5 characters
    for part in parts:
        if len(part) != 5:
            return False
    
    # Verify checksum (last part)
    key_data = '-'.join(parts[:-1])
    checksum = hashlib.md5(key_data.encode()).hexdigest()[:5].upper()
    
    return parts[-1].upper() == checksum

def save_license_key(license_key):
    """Save validated license key"""
    try:
        _atomic_write_text(LICENSE_FILE, license_key)   # never left empty mid-save
        return True
    except Exception:
        return False

def load_license_key():
    """Load license key from file"""
    if LICENSE_FILE.exists():
        try:
            with open(LICENSE_FILE, 'r') as f:
                return f.read().strip()
        except:
            return None
    return None

def check_license():
    """Check if valid license exists"""
    if not LICENSE_REQUIRED:
        return True
    
    license_key = load_license_key()
    
    if not license_key:
        return False
    
    return validate_license_key(license_key)

def prompt_for_license():
    """Prompt user for license key"""
    print()
    print("=" * 70)
    print("LICENSE REQUIRED")
    print("=" * 70)
    print()
    print("This software requires a valid license key.")
    print()
    print("Machine ID:", generate_machine_id())
    print()
    
    license_key = input("Enter license key: ").strip()
    
    if validate_license_key(license_key):
        if save_license_key(license_key):
            print()
            print("✅ License key validated and saved!")
            print()
            return True
        else:
            print()
            print("❌ Could not save license key")
            print()
            return False
    else:
        print()
        print("❌ Invalid license key")
        print()
        return False

# ═══════════════════════════════════════════════════════════
# FILE LOADERS
# ═══════════════════════════════════════════════════════════

# ── Cloud-sync placeholder detection (OneDrive/SharePoint "Files On-Demand") ──
# Found 2026-08-22: a folder can be fully "synced" (present in the folder
# listing, correct name/size/mtime) while its content is still a cloud-only
# placeholder on disk — Windows downloads it transparently on the FIRST real
# read, but that read now costs a live network round-trip instead of a local
# disk seek. Indexing a large un-hydrated OneDrive tree can look "stuck" or
# silently "not working" simply because it's crawling through hundreds of
# per-file downloads (matches the existing team learning that a full OneDrive
# root index took ~6 hours). Detecting this lets AI-Prowler say so explicitly
# instead of leaving the user to guess.
FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS = 0x00400000
_INVALID_FILE_ATTRIBUTES = 0xFFFFFFFF

def is_cloud_only_placeholder(filepath: str) -> bool:
    """True if filepath is a OneDrive/SharePoint Files-On-Demand placeholder
    that has not been downloaded to disk yet. Windows-only; returns False on
    any error or on non-Windows platforms (fail-closed to "just try to read
    it normally" rather than false-flagging ordinary files)."""
    if os.name != 'nt':
        return False
    try:
        import ctypes
        attrs = ctypes.windll.kernel32.GetFileAttributesW(str(filepath))
        if attrs == _INVALID_FILE_ATTRIBUTES:
            return False
        return bool(attrs & FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS)
    except Exception:
        return False


def load_text_file(filepath: str) -> str:
    """Load plain text files with various encodings"""
    encodings = ['utf-8', 'latin-1', 'cp1252', 'iso-8859-1']
    
    for encoding in encodings:
        try:
            with open(filepath, 'r', encoding=encoding) as f:
                return f.read()
        except UnicodeDecodeError:
            continue
        except Exception as e:
            print(f"⚠️  Error reading {filepath} with {encoding}: {e}")
            continue
    
    print(f"⚠️  Could not decode {filepath} with any encoding")
    return ""

def load_md(filepath: str) -> str:
    """Load a Markdown file, stripping syntax for cleaner RAG indexing."""
    raw = load_text_file(filepath)
    if not raw:
        return ""
    import re
    t = raw
    t = re.sub('```[^`]*```', ' ', t, flags=re.DOTALL)
    t = re.sub('`[^`]+`', ' ', t)
    t = re.sub(r'!\[([^\]]*)\]\([^)]*\)', r'\1', t)
    t = re.sub(r'\[([^\]]*)\]\([^)]*\)', r'\1', t)
    t = re.sub(r'^#{1,6}\s+', '', t, flags=re.MULTILINE)
    t = re.sub(r'\*{1,2}([^*]+)\*{1,2}', r'\1', t)
    t = re.sub(r'_{1,2}([^_]+)_{1,2}', r'\1', t)
    t = re.sub(r'^>\s+', '', t, flags=re.MULTILINE)
    t = re.sub(r'^[-*_]{3,}\s*$', '', t, flags=re.MULTILINE)
    t = re.sub(r'<[^>]+>', ' ', t)
    t = re.sub(r'\n{3,}', '\n\n', t)
    return t.strip()


def _pdf_page_to_pil(pdf_doc, page_index: int, dpi: int = 300) -> '_PILImage.Image':
    """Render a single PDF page to a PIL Image using pypdfium2."""
    page   = pdf_doc[page_index]
    scale  = dpi / 72          # pypdfium2 native resolution is 72 dpi
    bitmap = page.render(scale=scale, rotation=0)
    return bitmap.to_pil()


def _ocr_pdf(filepath: str, _pdf_bytes: bytes = None) -> str:
    """
    OCR an image-only (scanned) PDF using pypdfium2 + Tesseract.

    pypdfium2 renders each page to a PIL Image at 300 DPI — no poppler needed.
    Tesseract then extracts text from each image.

    _pdf_bytes: optional pre-read bytes — passed by load_pdf() when it has
    already read the file into memory (OneDrive / Files-On-Demand support),
    avoiding a second open() call on a potentially slow virtual filesystem.
    """
    global _last_ocr_text, _last_ocr_source
    try:
        import io as _io
        if _pdf_bytes is not None:
            pdf_doc = pdfium.PdfDocument(_pdf_bytes)
        else:
            pdf_doc = pdfium.PdfDocument(filepath)
        parts   = []
        n_pages = len(pdf_doc)
        for i in range(n_pages):
            page_img  = _pdf_page_to_pil(pdf_doc, i, dpi=300)
            page_text = pytesseract.image_to_string(page_img, lang='eng+spa')
            if page_text.strip():
                parts.append(f"--- Page {i + 1} ---\n{page_text.strip()}")
                if OCR_DEBUG and GUI_MODE:
                    print(f"   [OCR page {i + 1}/{n_pages}]:\n{page_text.strip()}\n")
        pdf_doc.close()
        result = "\n\n".join(parts)
        # Store for "View Last OCR Output" dialog in Settings
        _last_ocr_text   = result
        _last_ocr_source = os.path.basename(filepath)
        return result
    except Exception as e:
        print(f"⚠️  OCR failed for {filepath}: {e}")
        return ""


def load_image_ocr(filepath: str) -> str:
    """
    Extract text from a standalone image file (.jpg, .jpeg, .png, .webp,
    .heic, .heif, .tiff, etc.) using Tesseract OCR.

    .heic / .heif support requires pillow-heif (pip install pillow-heif).
    If it is not installed, a warning is printed and an empty string returned
    rather than crashing — the rest of the index run continues normally.
    """
    global _last_ocr_text, _last_ocr_source
    ext = os.path.splitext(filepath)[1].lower()
    if ext in ('.heic', '.heif') and not _HEIF_AVAILABLE:
        print(f"⚠️  Skipping {os.path.basename(filepath)} — pillow-heif not installed.")
        print("   Run: pip install pillow-heif")
        return ""
    import io as _io
    try:
        with open(filepath, "rb") as _fh:
            _img_bytes = _fh.read()
        img = _PILImage.open(_io.BytesIO(_img_bytes))
        # HEIC images may arrive in a non-RGB mode (e.g. RGBA, P).
        # Convert to RGB before handing to Tesseract so colour-space errors
        # don't abort the OCR.
        if img.mode not in ('RGB', 'L'):
            img = img.convert('RGB')
        text = pytesseract.image_to_string(img, lang='eng+spa')
        result = text.strip()
        # Store for "View Last OCR Output" dialog in Settings
        _last_ocr_text   = result
        _last_ocr_source = os.path.basename(filepath)
        if OCR_DEBUG and GUI_MODE:
            print(f"   [OCR image: {os.path.basename(filepath)}]:\n{result}\n")
        return result
    except Exception as e:
        print(f"⚠️  OCR failed for image {filepath}: {e}")
        return ""


def load_pdf(filepath: str) -> str:
    """Extract text and structured tables from a PDF file with automatic OCR
    for scanned documents.

    Strategy
    --------
    1. pdfplumber — fast; perfect for PDFs that have a real text layer.
       Also extracts tables structurally using extract_tables(), rendered as
       [PDF Table: page N, table M] [Row R]\nColumn: Value blocks so that
       Claude, Muse, or Grok can answer "what is column X for row Y?" reliably.
    2. If the total extracted text is under OCR_MIN_CHARS the file is an
       image-only PDF (living trust, court docs, old contracts, scanned pages).
       pypdfium2 renders each page at 300 DPI and Tesseract reads the image.
       (Scanned PDFs have no text layer, so table extraction is skipped.)

    Both paths always run — no user toggle required.

    OneDrive / Files-On-Demand: bytes are read once via Python's own I/O
    (which triggers the OneDrive download if the file is a cloud placeholder)
    and reused for both pdfplumber and OCR, avoiding repeated opens on a
    potentially slow or locked virtual filesystem.
    """
    import io as _io
    try:
        with open(filepath, "rb") as _fh:
            _pdf_bytes = _fh.read()
    except Exception as e:
        print(f"⚠️  Error reading PDF {filepath}: {e}")
        return ""

    text = ""
    table_parts = []
    try:
        with pdfplumber.open(_io.BytesIO(_pdf_bytes)) as pdf:
            for page_num, page in enumerate(pdf.pages, 1):
                page_text = page.extract_text()
                if page_text:
                    text += page_text + "\n"

                # Structural table extraction — mirrors the xlsx/xls approach.
                # Each row becomes a self-contained "Column: Value" block so
                # every chunk carries full column context after splitting.
                try:
                    tables = page.extract_tables()
                except Exception:
                    tables = []
                for table_idx, table in enumerate(tables, 1):
                    if not table or len(table) < 2:
                        continue
                    headers = [str(h).strip() if h else f"Col{i+1}"
                               for i, h in enumerate(table[0])]
                    for row_idx, row in enumerate(table[1:], 1):
                        cells = [str(c).strip() if c is not None else "" for c in row]
                        if not any(cells):
                            continue
                        block = [f"[PDF Table: page {page_num}, table {table_idx}] [Row {row_idx}]"]
                        for header, value in zip(headers, cells):
                            if value:
                                block.append(f"{header}: {value}")
                        table_parts.append("\n".join(block))
    except Exception as e:
        print(f"⚠️  Error reading PDF {filepath}: {e}")

    # Append structured table blocks after the prose text.
    if table_parts:
        text += "\n\n--- Extracted Tables ---\n\n" + "\n\n".join(table_parts)

    # Text layer has sufficient content — OCR not needed.
    if len(text.strip()) >= OCR_MIN_CHARS:
        return text

    # Scanned PDF detected — run OCR automatically.
    # (Scanned PDFs have no text layer so table_parts will always be empty here.)
    fname = os.path.basename(filepath)
    print(f"   🔍 Scanned PDF detected: '{fname}' — running Tesseract OCR…")
    ocr_text = _ocr_pdf(filepath, _pdf_bytes=_pdf_bytes)
    if ocr_text.strip():
        print(f"   ✅ OCR complete: extracted {len(ocr_text.split()):,} words from '{fname}'")
        return ocr_text
    else:
        print(f"   ⚠️  OCR found no readable text in '{fname}'")
        return text   # return whatever pdfplumber got (may be empty)

def load_docx(filepath: str) -> str:
    """Extract text from Word document including table contents.

    The original implementation only read doc.paragraphs, silently dropping
    all table content (financial tables, schedules, data grids, etc.).
    This version reads paragraphs first, then appends all table rows as
    pipe-separated lines so no content is missed.

    OneDrive / Files-On-Demand: passing the path string directly to
    DocxDocument (which opens the file as a ZIP internally) fails on
    OneDrive placeholder files with "Package not found" because the stub
    file on disk isn't a valid ZIP until OneDrive downloads it — and even
    fully-synced files can be held by OneDrive's sync lock. Reading raw
    bytes first via Python's own I/O triggers the OneDrive download if
    needed and bypasses the sync-lock window, then we hand python-docx a
    BytesIO stream which it handles identically to a real file path.
    """
    import io as _io
    try:
        with open(filepath, "rb") as _fh:
            _data = _fh.read()
        doc = DocxDocument(_io.BytesIO(_data))
        parts = []
        # Body paragraphs
        for para in doc.paragraphs:
            if para.text.strip():
                parts.append(para.text)
        # Tables — previously silently dropped; now extracted as pipe-separated rows
        for table in doc.tables:
            for row in table.rows:
                cells = [cell.text.strip() for cell in row.cells if cell.text.strip()]
                if cells:
                    parts.append(" | ".join(cells))
        return "\n".join(parts)
    except Exception as e:
        print(f"⚠️  Error reading DOCX {filepath}: {e}")
        return ""

def load_pptx(filepath: str) -> str:
    """
    Extract text from modern PowerPoint (.pptx) files using python-pptx.

    Each slide is rendered as a labelled section so chunk boundaries never
    lose slide context.  Text frames (titles, body text, text boxes) are all
    included; charts and SmartArt text is included where accessible.
    Returns empty string with a warning if python-pptx is not installed.
    """
    if not _PPTX_AVAILABLE:
        print(f"⚠️  python-pptx missing — skipping .pptx: {filepath}")
        return ""
    import io as _io
    try:
        with open(filepath, "rb") as _fh:
            _data = _fh.read()
        prs = _PptxPresentation(_io.BytesIO(_data))
        parts = []
        for slide_num, slide in enumerate(prs.slides, 1):
            slide_texts = []
            for shape in slide.shapes:
                if shape.has_text_frame:
                    for para in shape.text_frame.paragraphs:
                        text = para.text.strip()
                        if text:
                            slide_texts.append(text)
            if slide_texts:
                parts.append(f"[Slide {slide_num}]")
                parts.extend(slide_texts)
        return "\n".join(parts)
    except Exception as e:
        print(f"⚠️  Error reading PPTX {filepath}: {e}")
        return ""


def load_csv_tsv(filepath: str) -> str:
    """
    Extract text from CSV and TSV files using key=value per-row format.

    Uses the same approach as load_xlsx/load_xls — the header row is glued to
    every data row so that every chunk is self-contained and Claude, Muse, or Grok can always
    tell which column a value belongs to, regardless of where the word-based
    splitter cuts the file.

    No new package required — uses Python's built-in csv module.
    Auto-detects encoding (utf-8, latin-1, cp1252).
    """
    import csv as _csv
    ext = Path(filepath).suffix.lower()
    delimiter = '\t' if ext == '.tsv' else ','
    encodings = ['utf-8', 'latin-1', 'cp1252', 'iso-8859-1']
    for encoding in encodings:
        try:
            with open(filepath, 'r', encoding=encoding, newline='') as f:
                reader = _csv.reader(f, delimiter=delimiter)
                rows = list(reader)
            if not rows:
                return ""
            headers = [h.strip() or f"Col{i+1}" for i, h in enumerate(rows[0])]
            parts = []
            for row_idx, row in enumerate(rows[1:], 1):
                cells = [c.strip() for c in row]
                if not any(cells):
                    continue
                block = [f"[Row {row_idx}]"]
                for header, value in zip(headers, cells):
                    if value:
                        block.append(f"{header}: {value}")
                parts.append("\n".join(block))
            return "\n\n".join(parts)
        except UnicodeDecodeError:
            continue
        except Exception as e:
            print(f"⚠️  Error reading CSV/TSV {filepath}: {e}")
            return ""
    print(f"⚠️  Could not decode {filepath} with any encoding")
    return ""


def load_html(filepath: str) -> str:
    """
    Extract readable text from HTML/HTM/XHTML files using BeautifulSoup.

    Strips all tags, <script>, <style>, and <head> blocks — returns only the
    human-readable text content.  Without this, every chunk is flooded with
    HTML tag noise that degrades embedding quality.
    Falls back to load_text_file() with a warning if beautifulsoup4 is missing
    (raw-tag fallback is noisy but better than nothing).
    """
    if not _BS4_AVAILABLE:
        print(f"⚠️  beautifulsoup4 missing — indexing {filepath} as raw HTML (tags included).")
        return load_text_file(filepath)
    try:
        raw = load_text_file(filepath)
        if not raw:
            return ""
        soup = _BeautifulSoup(raw, 'html.parser')
        for tag in soup(['script', 'style', 'noscript', 'head']):
            tag.decompose()
        text = soup.get_text(separator='\n')
        text = re.sub(r'\n{3,}', '\n\n', text)
        return text.strip()
    except Exception as e:
        print(f"⚠️  Error reading HTML {filepath}: {e}")
        return load_text_file(filepath)


def load_rtf(filepath: str) -> str:
    """
    Extract plain text from RTF files using striprtf.

    Without this loader, RTF files are indexed with their raw control codes
    (\\rtf1\\ansi\\deff0{\\fonttbl...}) which pollute every chunk with noise
    and make the content unsearchable.
    Falls back to load_text_file() with a warning if striprtf is missing.
    """
    if not _STRIPRTF_AVAILABLE:
        print(f"⚠️  striprtf missing — indexing {filepath} as raw RTF (control codes included).")
        return load_text_file(filepath)
    try:
        raw = load_text_file(filepath)
        if not raw:
            return ""
        text = _rtf_to_text(raw)
        return text.strip()
    except Exception as e:
        print(f"⚠️  Error reading RTF {filepath}: {e}")
        return load_text_file(filepath)


def load_odt(filepath: str) -> str:
    """
    Extract text from OpenDocument Text (.odt) files using odfpy.

    .odt is a ZIP of XML — without a dedicated loader it produces binary
    garbage identical to the original .xls problem.  odfpy unpacks and
    parses the XML, extracting all paragraph text in reading order.
    Returns empty string with a warning if odfpy is not installed.
    """
    if not _ODFPY_AVAILABLE:
        print(f"⚠️  odfpy missing — skipping .odt file: {filepath}")
        return ""
    import io as _io
    try:
        with open(filepath, "rb") as _fh:
            _data = _fh.read()
        doc = _odf_load(_io.BytesIO(_data))
        parts = []
        for para in doc.getElementsByType(_OdfP):
            text = ''.join(
                node.data for node in para.childNodes
                if hasattr(node, 'data')
            ).strip()
            if text:
                parts.append(text)
        return "\n".join(parts)
    except Exception as e:
        print(f"⚠️  Error reading ODT {filepath}: {e}")
        return ""


def load_xlsx(filepath: str) -> str:
    """
    Extract text from a modern Excel workbook (.xlsx) using openpyxl.

    Each data row is rendered as a self-contained block of "Column: Value" pairs
    so that every chunk — regardless of where the word-based splitter cuts —
    carries full column context for every value it contains.  This lets the
    embedding model (and Claude, Muse, or Grok) answer "what is column X for row Y?" reliably
    even across very large spreadsheets.

    Format:
        [Sheet: Sheet1] [Row 2]
        User ID: 5687710
        Invoice Text: Windows are clean and pressure washing completed
        ...

    Rows where every cell is blank/None are skipped.
    Sheets with no data rows (after the header) are skipped.
    Falls back to load_text_file() with a warning if openpyxl is not installed.
    """
    if not _OPENPYXL_AVAILABLE:
        print(f"⚠️  openpyxl missing — skipping proper .xlsx extraction for {filepath}")
        return load_text_file(filepath)
    import io as _io
    try:
        with open(filepath, "rb") as _fh:
            _data = _fh.read()
        wb = openpyxl.load_workbook(_io.BytesIO(_data), read_only=True, data_only=True)
        parts = []
        for sheet_name in wb.sheetnames:
            ws = wb[sheet_name]
            rows = list(ws.iter_rows(values_only=True))
            if not rows:
                continue

            # First non-empty row is treated as the header row
            headers = [str(c).strip() if c is not None else f"Col{i+1}"
                       for i, c in enumerate(rows[0])]

            row_number = 1   # human-readable row counter (1 = first data row)
            for raw_row in rows[1:]:
                # openpyxl returns Python datetime/date objects for date cells.
                # Format those as YYYY-MM-DD; leave all other values (including
                # floats such as 5.30 or 426.00) as-is so financial data is
                # never silently altered.
                import datetime as _dt
                def _fmt_xlsx(c):
                    if c is None:
                        return ""
                    if isinstance(c, (_dt.datetime, _dt.date)):
                        return c.strftime('%Y-%m-%d')
                    return str(c).strip()
                cells = [_fmt_xlsx(c) for c in raw_row]
                # Skip fully blank rows
                if not any(cells):
                    continue
                block = [f"[Sheet: {sheet_name}] [Row {row_number}]"]
                for header, value in zip(headers, cells):
                    if value:   # omit empty cells to keep chunks concise
                        block.append(f"{header}: {value}")
                parts.append("\n".join(block))
                row_number += 1

        wb.close()
        return "\n\n".join(parts)
    except Exception as e:
        print(f"⚠️  Error reading XLSX {filepath}: {e}")
        return ""


def load_xls(filepath: str) -> str:
    """
    Extract text from a legacy Excel workbook (.xls / BIFF8) using xlrd.

    Uses the same key=value per-row format as load_xlsx() so that every chunk
    is self-contained and carries full column context regardless of where the
    word-based splitter cuts the text.

    Format:
        [Sheet: Sheet1] [Row 2]
        User ID: 5687710
        Invoice Text: Windows are clean and pressure washing completed
        ...

    The first row of each sheet is assumed to be the header row.
    Rows where every cell is blank are skipped.
    Falls back to empty string with a warning if xlrd is not installed.
    """
    if not _XLRD_AVAILABLE:
        print(f"⚠️  xlrd missing — skipping proper .xls extraction for {filepath}")
        return ""
    import io as _io
    try:
        with open(filepath, "rb") as _fh:
            _data = _fh.read()
        wb = xlrd.open_workbook(file_contents=_data)
        parts = []
        for sheet_name in wb.sheet_names():
            ws = wb.sheet_by_name(sheet_name)
            if ws.nrows < 2:   # need at least a header + one data row
                continue

            # Row 0 = headers
            headers = [str(ws.cell_value(0, col)).strip() or f"Col{col+1}"
                       for col in range(ws.ncols)]

            for row_idx in range(1, ws.nrows):
                # xlrd stores dates as serial float numbers internally.
                # Use cell_type() to detect XL_CELL_DATE and convert with
                # xlrd.xldate_as_datetime() so dates read as YYYY-MM-DD.
                # All other numeric values (floats, currency, hours) are left
                # exactly as xlrd returns them so financial data is preserved.
                import datetime as _dt
                def _fmt_xls(col):
                    ctype = ws.cell_type(row_idx, col)
                    cval  = ws.cell_value(row_idx, col)
                    if ctype == xlrd.XL_CELL_DATE:
                        try:
                            return xlrd.xldate_as_datetime(cval, wb.datemode).strftime('%Y-%m-%d')
                        except Exception:
                            return str(cval).strip()
                    return str(cval).strip()
                cells = [_fmt_xls(col) for col in range(ws.ncols)]
                # Skip fully blank rows
                if not any(cells):
                    continue
                block = [f"[Sheet: {sheet_name}] [Row {row_idx}]"]
                for header, value in zip(headers, cells):
                    if value:   # omit empty cells to keep chunks concise
                        block.append(f"{header}: {value}")
                parts.append("\n".join(block))

        return "\n\n".join(parts)
    except Exception as e:
        print(f"⚠️  Error reading XLS {filepath}: {e}")
        return ""


def clean_email_text(text: str) -> str:
    """Clean up email text by removing excessive whitespace"""
    if not text:
        return ""
    # Remove multiple newlines
    text = re.sub(r'\n\s*\n\s*\n', '\n\n', text)
    # Remove excessive spaces
    text = re.sub(r' +', ' ', text)
    return text.strip()

def load_eml(filepath: str) -> str:
    """Load .eml email file (Gmail, Outlook, Yahoo exports)"""
    try:
        with open(filepath, 'rb') as f:
            msg = BytesParser(policy=policy.default).parse(f)
        
        content_parts = []
        content_parts.append(f"Subject: {msg.get('Subject', '[No Subject]')}")
        content_parts.append(f"From: {msg.get('From', '[Unknown Sender]')}")
        content_parts.append(f"To: {msg.get('To', '[Unknown Recipient]')}")
        content_parts.append(f"Date: {msg.get('Date', '[Unknown Date]')}")
        
        cc = msg.get('Cc', '')
        if cc:
            content_parts.append(f"Cc: {cc}")
        
        content_parts.append("")  # Blank line before body
        
        # Extract body text
        body_text = ""
        if msg.is_multipart():
            for part in msg.walk():
                content_type = part.get_content_type()
                content_disposition = str(part.get("Content-Disposition", ""))
                
                # Skip attachments
                if "attachment" in content_disposition:
                    filename = part.get_filename()
                    if filename:
                        content_parts.append(f"[Attachment: {filename}]")
                    continue
                
                # Get plain text
                if content_type == "text/plain":
                    try:
                        payload = part.get_payload(decode=True)
                        if payload:
                            body_text = payload.decode('utf-8', errors='ignore')
                            break
                    except:
                        continue
                
                # Fall back to HTML if no plain text
                elif content_type == "text/html" and not body_text:
                    try:
                        payload = part.get_payload(decode=True)
                        if payload:
                            html_text = payload.decode('utf-8', errors='ignore')
                            # Simple HTML stripping
                            body_text = re.sub(r'<[^>]+>', '', html_text)
                    except:
                        continue
        else:
            try:
                payload = msg.get_payload(decode=True)
                if payload:
                    body_text = payload.decode('utf-8', errors='ignore')
            except:
                body_text = str(msg.get_payload())
        
        if body_text:
            content_parts.append("Body:")
            content_parts.append(clean_email_text(body_text))
        
        return "\n".join(content_parts)
        
    except Exception as e:
        print(f"⚠️  Error reading EML {filepath}: {e}")
        return ""

def load_msg(filepath: str) -> str:
    """Load .msg Outlook email file"""
    import io as _io
    try:
        import extract_msg
        with open(filepath, "rb") as _fh:
            _data = _fh.read()
        msg = extract_msg.Message(_io.BytesIO(_data))
        
        content_parts = []
        content_parts.append(f"Subject: {msg.subject or '[No Subject]'}")
        content_parts.append(f"From: {msg.sender or '[Unknown Sender]'}")
        content_parts.append(f"To: {msg.to or '[Unknown Recipient]'}")
        content_parts.append(f"Date: {msg.date or '[Unknown Date]'}")
        
        if msg.cc:
            content_parts.append(f"Cc: {msg.cc}")
        
        content_parts.append("")
        
        if msg.body:
            content_parts.append("Body:")
            content_parts.append(clean_email_text(msg.body))
        
        # Note attachments
        if msg.attachments:
            for attachment in msg.attachments:
                filename = attachment.longFilename or attachment.shortFilename
                content_parts.append(f"[Attachment: {filename}]")
        
        msg.close()
        return "\n".join(content_parts)
        
    except ImportError:
        print(f"⚠️  extract-msg not installed. Run: pip install extract-msg")
        print(f"    Skipping {filepath}")
        return ""
    except Exception as e:
        print(f"⚠️  Error reading MSG {filepath}: {e}")
        return ""

def _extract_body_from_message(message) -> str:
    """
    Extract the best plain-text body from any email.message.Message object.
    Prefers text/plain, falls back to HTML-stripped text/html.
    Returns an empty string if nothing usable is found.
    """
    body_text = ""
    if message.is_multipart():
        for part in message.walk():
            content_type = part.get_content_type()
            disposition   = str(part.get("Content-Disposition", ""))
            if "attachment" in disposition:
                continue
            if content_type == "text/plain":
                try:
                    payload = part.get_payload(decode=True)
                    if payload:
                        body_text = payload.decode("utf-8", errors="ignore")
                        break
                except Exception:
                    continue
            elif content_type == "text/html" and not body_text:
                try:
                    payload = part.get_payload(decode=True)
                    if payload:
                        body_text = re.sub(r"<[^>]+>", "",
                                           payload.decode("utf-8", errors="ignore"))
                except Exception:
                    continue
    else:
        try:
            payload = message.get_payload(decode=True)
            if payload:
                body_text = payload.decode("utf-8", errors="ignore")
        except Exception:
            body_text = str(message.get_payload() or "")
    return body_text


def _format_email_record(index: int, subject: str, from_: str,
                         to: str, date: str, cc: str,
                         body_text: str, attachments: list) -> str:
    """Build the human-readable text block stored in ChromaDB for one email."""
    parts = [
        f"[Email {index}]",
        f"Subject: {subject}",
        f"From:    {from_}",
        f"To:      {to}",
        f"Date:    {date}",
    ]
    if cc:
        parts.append(f"Cc:      {cc}")
    parts.append("")
    if body_text:
        parts.append("Body:")
        parts.append(clean_email_text(body_text))
    for att in attachments:
        parts.append(f"[Attachment: {att}]")
    return "\n".join(parts)


def iter_mbox_emails(filepath: str):
    """
    Generator: yield one dict per email in an .mbox archive.

    Each dict has keys:
      uid        – stable md5 string (from Message-ID or from+date+subject)
      index      – 1-based position in archive (for display only)
      text       – formatted text block ready for ChromaDB
      subject / from_ / date  – raw header strings (for progress display)
    """
    try:
        mbox  = mailbox.mbox(filepath)
        total = sum(1 for _ in mbox)          # count first (fast, reads keys only)
        mbox  = mailbox.mbox(filepath)        # re-open to iterate from start

        for i, message in enumerate(mbox, 1):
            subject = message.get("Subject", "[No Subject]")
            from_   = message.get("From",    "[Unknown Sender]")
            to_     = message.get("To",      "[Unknown Recipient]")
            date_   = message.get("Date",    "[Unknown Date]")
            cc_     = message.get("Cc",      "")
            msg_id  = message.get("Message-ID", "")

            uid = _make_message_uid(msg_id, (from_, date_, subject))
            body = _extract_body_from_message(message)

            attachments = []
            if message.is_multipart():
                for part in message.walk():
                    if "attachment" in str(part.get("Content-Disposition", "")):
                        fn = part.get_filename()
                        if fn:
                            attachments.append(fn)

            text = _format_email_record(i, subject, from_, to_, date_,
                                        cc_, body, attachments)
            yield {
                "uid":     uid,
                "index":   i,
                "total":   total,
                "text":    text,
                "subject": subject,
                "from_":   from_,
                "date":    date_,
            }
    except Exception as e:
        print(f"⚠️  Error reading MBOX {filepath}: {e}")


def _iter_mailbox_generic(mbox_obj, filepath: str, label: str):
    """
    Shared generator core for any mailbox.Mailbox subclass.
    Yields the same record dict as iter_mbox_emails().
    """
    try:
        keys  = list(mbox_obj.keys())
        total = len(keys)
        for i, key in enumerate(keys, 1):
            try:
                message = mbox_obj[key]
            except Exception:
                continue
            subject = message.get("Subject", "[No Subject]")
            from_   = message.get("From",    "[Unknown Sender]")
            to_     = message.get("To",      "[Unknown Recipient]")
            date_   = message.get("Date",    "[Unknown Date]")
            cc_     = message.get("Cc",      "")
            msg_id  = message.get("Message-ID", "")

            uid  = _make_message_uid(msg_id, (from_, date_, subject))
            body = _extract_body_from_message(message)

            attachments = []
            if message.is_multipart():
                for part in message.walk():
                    if "attachment" in str(part.get("Content-Disposition", "")):
                        fn = part.get_filename()
                        if fn:
                            attachments.append(fn)

            text = _format_email_record(i, subject, from_, to_, date_,
                                        cc_, body, attachments)
            yield {
                "uid":     uid,
                "index":   i,
                "total":   total,
                "text":    text,
                "subject": subject,
                "from_":   from_,
                "date":    date_,
            }
    except Exception as e:
        print(f"⚠️  Error reading {label} {filepath}: {e}")


def iter_maildir_emails(filepath: str):
    """
    Generator for Maildir format directories.

    Used by:
      • Thunderbird (optionally via Maildir plugin)
      • Postfix / Dovecot mail servers
      • Some Linux desktop mail clients (Evolution, KMail)

    A Maildir is a *directory* (not a file) containing three sub-folders:
    cur/, new/, tmp/.  Each email is an individual file inside those folders.
    """
    try:
        mdir = mailbox.Maildir(filepath, factory=None, create=False)
        yield from _iter_mailbox_generic(mdir, filepath, "Maildir")
    except Exception as e:
        print(f"⚠️  Error opening Maildir {filepath}: {e}")


def iter_babyl_emails(filepath: str):
    """
    Generator for GNU Babyl / RMAIL format (.rmail, .babyl).

    Used by:
      • GNU Emacs RMAIL
      • Very old Unix mail readers

    Rare today but still encountered in long-term archive exports.
    """
    try:
        bbl = mailbox.Babyl(filepath)
        yield from _iter_mailbox_generic(bbl, filepath, "Babyl")
    except Exception as e:
        print(f"⚠️  Error reading Babyl {filepath}: {e}")


def iter_mmdf_emails(filepath: str):
    """
    Generator for MMDF format (.mmdf).

    Used by:
      • SCO Unix / older SCO OpenServer systems
      • Some legacy corporate mail server exports
    """
    try:
        mmdf = mailbox.MMDF(filepath)
        yield from _iter_mailbox_generic(mmdf, filepath, "MMDF")
    except Exception as e:
        print(f"⚠️  Error reading MMDF {filepath}: {e}")


def iter_eml_folder_emails(filepath: str):
    """
    Generator for a *folder* full of individual .eml files.

    When filepath points to a directory containing .eml files (e.g. a Yahoo
    Mail or Outlook export folder, or an Apple Mail mailbox folder before
    conversion), this generator yields one record per .eml file found
    recursively, enabling the same incremental per-message deduplication used
    for .mbox archives.

    Supported export sources that produce folders of .eml files:
      • Yahoo Mail (exported via third-party tools like MailStore, ImapSync)
      • Outlook Web Access / Exchange (drag-export or 3rd-party tool export)
      • Windows Live Mail / Windows Mail
      • Postbox
    """
    import glob as _glob
    eml_files = sorted(_glob.glob(os.path.join(filepath, "**", "*.eml"),
                                  recursive=True))
    total = len(eml_files)
    if total == 0:
        print(f"   ℹ️  No .eml files found in folder: {filepath}")
        return

    for i, eml_path in enumerate(eml_files, 1):
        try:
            with open(eml_path, "rb") as f:
                from email.parser import BytesParser
                from email import policy as _policy
                msg = BytesParser(policy=_policy.default).parse(f)

            subject = str(msg.get("Subject", "[No Subject]"))
            from_   = str(msg.get("From",    "[Unknown Sender]"))
            to_     = str(msg.get("To",      "[Unknown Recipient]"))
            date_   = str(msg.get("Date",    "[Unknown Date]"))
            cc_     = str(msg.get("Cc",      ""))
            msg_id  = str(msg.get("Message-ID", ""))

            uid  = _make_message_uid(msg_id, (from_, date_, subject))
            body = _extract_body_from_message(msg)

            attachments = []
            if msg.is_multipart():
                for part in msg.walk():
                    if "attachment" in str(part.get("Content-Disposition", "")):
                        fn = part.get_filename()
                        if fn:
                            attachments.append(fn)

            text = _format_email_record(i, subject, from_, to_, date_,
                                        cc_, body, attachments)
            yield {
                "uid":     uid,
                "index":   i,
                "total":   total,
                "text":    text,
                "subject": subject,
                "from_":   from_,
                "date":    date_,
            }
        except Exception as e:
            print(f"   ⚠️  Skipping {os.path.basename(eml_path)}: {e}")


def load_mbox(filepath: str) -> str:
    """
    Legacy single-blob loader kept for backwards compatibility.
    Only used when index_file_list() calls load_file() on a .mbox directly
    (i.e. non-smart-scan / index_directory path).
    For the normal GUI path, index_email_archive() is used instead.
    """
    try:
        all_emails = []
        for rec in iter_mbox_emails(filepath):
            all_emails.append(rec["text"])
        return ("\n\n" + "=" * 60 + "\n\n").join(all_emails) if all_emails else ""
    except Exception as e:
        print(f"⚠️  Error reading MBOX {filepath}: {e}")
        return ""

def _load_archive_as_blob(filepath: str) -> str:
    """
    Legacy single-blob fallback for all archive types.
    Routes to the correct iterator based on extension.
    Used by load_file() (non-smart-scan / CLI path only).
    The GUI smart-scan path always uses index_email_archive() instead.
    """
    ext = Path(filepath).suffix.lower()
    gen_map = {
        '.mbox':  iter_mbox_emails,
        '.rmail': iter_babyl_emails,
        '.babyl': iter_babyl_emails,
        '.mmdf':  iter_mmdf_emails,
    }
    gen_fn = gen_map.get(ext)
    if gen_fn is None:
        return ""
    try:
        texts = [rec["text"] for rec in gen_fn(filepath)]
        return ("\n\n" + "=" * 60 + "\n\n").join(texts) if texts else ""
    except Exception as e:
        print(f"⚠️  Error reading archive {filepath}: {e}")
        return ""
    """
    Load .emlx Apple Mail native format
    
    Format:
    - Line 1: Message size in bytes
    - Line 2+: Standard email message
    - May include Apple plist XML at end
    """
    try:
        with open(filepath, 'rb') as f:
            content = f.read()
        
        # First line is byte count - split on first newline
        parts = content.split(b'\n', 1)
        
        if len(parts) < 2:
            print(f"⚠️  Invalid .emlx format: {filepath}")
            return ""
        
        # Skip byte count line, get email content
        email_content = parts[1]
        
        # Some .emlx files have plist XML at end - remove it
        if b'<?xml' in email_content:
            xml_start = email_content.find(b'<?xml')
            email_content = email_content[:xml_start]
        
        # Parse as standard email message
        msg = BytesParser(policy=policy.default).parsebytes(email_content)
        
        # Extract content (same as .eml)
        content_parts = []
        content_parts.append(f"Subject: {msg.get('Subject', '[No Subject]')}")
        content_parts.append(f"From: {msg.get('From', '[Unknown Sender]')}")
        content_parts.append(f"To: {msg.get('To', '[Unknown Recipient]')}")
        content_parts.append(f"Date: {msg.get('Date', '[Unknown Date]')}")
        
        cc = msg.get('Cc', '')
        if cc:
            content_parts.append(f"Cc: {cc}")
        
        content_parts.append("")
        
        # Extract body text
        body_text = ""
        if msg.is_multipart():
            for part in msg.walk():
                content_type = part.get_content_type()
                content_disposition = str(part.get("Content-Disposition", ""))
                
                # Skip attachments
                if "attachment" in content_disposition:
                    filename = part.get_filename()
                    if filename:
                        content_parts.append(f"[Attachment: {filename}]")
                    continue
                
                # Get plain text
                if content_type == "text/plain":
                    try:
                        payload = part.get_payload(decode=True)
                        if payload:
                            body_text = payload.decode('utf-8', errors='ignore')
                            break
                    except:
                        continue
                
                # Fall back to HTML
                elif content_type == "text/html" and not body_text:
                    try:
                        payload = part.get_payload(decode=True)
                        if payload:
                            html_text = payload.decode('utf-8', errors='ignore')
                            # Simple HTML stripping
                            body_text = re.sub(r'<[^>]+>', '', html_text)
                    except:
                        continue
        else:
            try:
                payload = msg.get_payload(decode=True)
                if payload:
                    body_text = payload.decode('utf-8', errors='ignore')
            except:
                body_text = str(msg.get_payload())
        
        if body_text:
            content_parts.append("Body:")
            content_parts.append(clean_email_text(body_text))
        
        return "\n".join(content_parts)
        
    except Exception as e:
        print(f"⚠️  Error reading EMLX {filepath}: {e}")
        return ""

def load_file(filepath: str) -> Optional[Dict[str, str]]:
    """Load any supported file type"""
    filepath = normalise_path(filepath)   # ensure consistent path separators
    ext = Path(filepath).suffix.lower()

    if ext not in SUPPORTED_EXTENSIONS:
        return None

    # OneDrive/SharePoint Files-On-Demand: this file is present in the
    # folder listing but not actually downloaded yet. A normal read below
    # will trigger Windows to hydrate it transparently, but that costs a
    # live network round-trip instead of a disk seek — call it out so a
    # slow or failing indexing run over a large un-synced OneDrive tree is
    # explainable instead of looking silently broken.
    if is_cloud_only_placeholder(filepath):
        print(f"   ☁️  Downloading from OneDrive (not yet on disk): "
              f"{os.path.basename(filepath)}")

    # Determine loader
    if ext == '.pdf':
        content = load_pdf(filepath)
    elif ext == '.docx':
        content = load_docx(filepath)
    elif ext == '.xlsx':
        content = load_xlsx(filepath)
    elif ext == '.xls':
        content = load_xls(filepath)
    elif ext == '.pptx':
        content = load_pptx(filepath)
    elif ext == '.odt':
        content = load_odt(filepath)
    elif ext == '.rtf':
        content = load_rtf(filepath)
    elif ext in ('.csv', '.tsv'):
        content = load_csv_tsv(filepath)
    elif ext in ('.html', '.htm', '.xhtml'):
        content = load_html(filepath)
    elif ext == '.eml':
        content = load_eml(filepath)
    elif ext == '.msg':
        content = load_msg(filepath)
    elif ext in ('.md', '.rst', '.markdown'):
        content = load_md(filepath)
        print(f"   [load_md] {os.path.basename(filepath)} → {len(content) if content else 0} chars")
    elif ext in ('.jpg', '.jpeg', '.png', '.bmp', '.tiff', '.tif', '.gif',
               '.webp', '.heic', '.heif'):
        content = load_image_ocr(filepath)
    elif ext in ('.mbox', '.rmail', '.babyl', '.mmdf'):
        # Legacy blob fallback — normal GUI path uses index_email_archive() instead
        content = _load_archive_as_blob(filepath)
    elif ext == '.emlx':
        content = load_emlx(filepath)
    elif ext in CODE_SCAN_EXTENSIONS:
        # Security scan: read first CODE_SCAN_LINES lines only — stored as one chunk.
        try:
            with open(filepath, 'r', encoding='utf-8', errors='replace') as _f:
                _lines = []
                for _i, _line in enumerate(_f):
                    if _i >= CODE_SCAN_LINES:
                        break
                    _lines.append(_line)
            _total_lines = sum(1 for _ in open(
                filepath, 'r', encoding='utf-8', errors='replace'))
            _truncated = _total_lines > CODE_SCAN_LINES
            _header = (
                f"[SECURITY SCAN ONLY — first {CODE_SCAN_LINES} of "
                f"{_total_lines} lines]\n"
                if _truncated else
                f"[SECURITY SCAN ONLY — {_total_lines} lines]\n"
            )
            content = _header + "".join(_lines)
        except Exception as _e:
            print(f"⚠️  Error reading code file {filepath}: {_e}")
            content = ""
    else:
        content = load_text_file(filepath)
    
    if not content or not content.strip():
        return None
    
    return {
        'filepath': filepath,
        'filename': Path(filepath).name,
        'content': content,
        'extension': ext,
        'size_bytes': len(content),
        'word_count': len(content.split())
    }

# ═══════════════════════════════════════════════════════════
# TEXT CHUNKING
# ═══════════════════════════════════════════════════════════

def chunk_text(text: str, chunk_size: int = CHUNK_SIZE, 
               overlap: int = CHUNK_OVERLAP) -> List[str]:
    """
    Split text into overlapping chunks
    
    Args:
        text: Input text to chunk
        chunk_size: Number of words per chunk
        overlap: Number of words to overlap between chunks
    
    Returns:
        List of text chunks
    """
    words = text.split()
    chunks = []
    
    if len(words) == 0:
        return chunks
    
    # Guard against zero or negative step (e.g. overlap >= chunk_size)
    step = chunk_size - overlap
    if step <= 0:
        step = chunk_size  # fallback: no overlap
    
    for i in range(0, len(words), step):
        chunk = ' '.join(words[i:i + chunk_size])
        if len(chunk.strip()) > 0:
            chunks.append(chunk)
        
        # Prevent infinite loop
        if i + chunk_size >= len(words):
            break
    
    return chunks


_block_tokenizer = None
_block_tokenizer_lock = threading.Lock()


def use_tokenizer_of(embedding_func) -> None:
    """Measure blocks with this search model's own tokenizer. A private copy: the
    model changes settings on its own one while it is reading."""
    global _block_tokenizer
    tok = getattr(getattr(embedding_func, '_model', None), 'tokenizer', None)
    if tok is None or not callable(tok):
        return
    try:
        import copy as _copy
        with _block_tokenizer_lock:
            _block_tokenizer = _copy.deepcopy(tok)
    except Exception:
        pass


def _word_pieces(words: list) -> list:
    """How many word pieces the search model makes of each word."""
    if _block_tokenizer is not None:
        try:
            out = []
            with _block_tokenizer_lock:
                for a in range(0, len(words), 20000):
                    got = _block_tokenizer(words[a:a + 20000], add_special_tokens=False,
                                           truncation=False, padding=False)['input_ids']
                    out += [len(x) for x in got]
            if len(out) == len(words):
                return out
        except Exception:
            pass
    # Without the model: runs of letters or digits count one per 5, every other sign one.
    return [sum((len(r) + 4) // 5 if r[0].isalnum() else 1
                for r in re.findall(r'\w+|[^\w\s]', w[:400])) or 1 for w in words]


def chunk_spans(words: list, pieces: int = CHUNK_PIECES,
                overlap: int = CHUNK_PIECES_OVERLAP) -> list:
    """[(first word, last word + 1), ...]: blocks of whole words the search model can
    read completely, each repeating a little of the one before it."""
    size, out, i, n = _word_pieces(words), [], 0, len(words)
    while i < n:
        j, s = i, 0
        while j < n and (j == i or s + size[j] <= pieces):
            s += size[j]
            j += 1
        out.append((i, j))
        if j >= n:
            break
        k, s = j, 0
        while k > i + 1 and s + size[k - 1] <= overlap:
            k -= 1
            s += size[k]
        i = k
    return out


def chunk_document(text: str) -> List[str]:
    """Cut a document's text into the blocks that go into the index."""
    if _block_tokenizer is None and _embedding_func_cache is not None:
        use_tokenizer_of(_embedding_func_cache)
    words = text.split()
    return [' '.join(words[a:b]) for a, b in chunk_spans(words)]


_SOURCE_LINE = re.compile(r'\[SOURCE: (.*?) \| chunk \d+/\d+[^\n]*\]\n')


def text_for_search_model(text: str) -> str:
    """What the search model reads of a stored block: the long [SOURCE: ...] line
    becomes just the folder and file name, which leaves room for the text."""
    m = _SOURCE_LINE.match(text) if isinstance(text, str) else None
    if not m:
        return text
    folder, _slash, name = m.group(1).rpartition('/')
    title = re.sub(r'[_\-]+', ' ', f'{folder} {os.path.splitext(name)[0]}').split()
    return ' '.join(title[:16])[:120] + '\n' + text[m.end():]

# ═══════════════════════════════════════════════════════════
# DOCUMENT PROVENANCE — Rich Metadata for Agentic RAG
# ═══════════════════════════════════════════════════════════
#
# These functions build provenance metadata that is stored with every chunk
# in ChromaDB.  The goal is to give Claude, Muse, or Grok (or any MCP client) enough
# structural context to NEVER confuse content from one document/case/project
# with another, even when filenames are identical across directories.
#
# Four helpers:
#   build_chunk_header()       — one-line identity stamp prepended to chunk text
#   extract_document_title()   — pull embedded title from PDF / DOCX / PPTX
#   compute_document_id()      — SHA-256 content fingerprint (first 16 hex chars)
#   build_directory_chain()    — human-readable breadcrumb from root to file
#
# Plus one utility for building the full rich metadata dict:
#   build_rich_metadata()      — assembles all provenance fields in one call

import hashlib as _hashlib_mod   # module-level import for provenance helpers


def build_chunk_header(filepath: str, filename: str,
                       chunk_idx: int, total_chunks: int,
                       file_modified: str = '') -> str:
    """Build a one-line provenance header that is prepended to chunk text.

    The header is embedded IN the stored chunk content so Claude, Muse, or Grok always sees
    it, even if it ignores metadata fields.  Format:

        [SOURCE: ParentDir/filename.pdf | chunk 3/12 | modified 2024-06-15]

    Args:
        filepath:      Full normalised path of the source file.
        filename:      Basename of the source file.
        chunk_idx:     Zero-based chunk index.
        total_chunks:  Total number of chunks for this file.
        file_modified: ISO timestamp string of file's last modification
                       (only the date portion is shown).

    Returns:
        Single-line header string (no trailing newline).
    """
    parent = Path(filepath).parent.name or 'root'
    mod_str = ''
    if file_modified:
        # Show only the date portion (YYYY-MM-DD)
        mod_str = f' | modified {file_modified[:10]}'
    return (f"[SOURCE: {parent}/{filename} | "
            f"chunk {chunk_idx + 1}/{total_chunks}{mod_str}]")


def extract_document_title(filepath: str) -> str:
    """Extract an embedded document title from PDF, DOCX, or PPTX metadata.

    Falls back to the filename (without extension) if no title is found or
    if the file type doesn't support embedded titles.

    Args:
        filepath: Full path to the source file.

    Returns:
        Title string — either extracted metadata or the filename stem.
    """
    ext = Path(filepath).suffix.lower()
    fallback = Path(filepath).stem

    try:
        if ext == '.pdf':
            import pdfplumber
            with pdfplumber.open(filepath) as pdf:
                info = pdf.metadata or {}
                title = (info.get('Title') or info.get('title') or '').strip()
                if title and title.lower() not in ('untitled', 'microsoft word', ''):
                    return title

        elif ext == '.docx':
            from docx import Document as _DocxDoc
            doc = _DocxDoc(filepath)
            title = (doc.core_properties.title or '').strip()
            if title:
                return title

        elif ext == '.pptx':
            from pptx import Presentation as _PptxPres
            prs = _PptxPres(filepath)
            title = (prs.core_properties.title or '').strip()
            if title:
                return title

    except Exception:
        pass  # Any failure → fall back to filename

    return fallback


def compute_document_id(filepath: str) -> str:
    """Compute a unique document fingerprint from file content.

    Uses SHA-256 of the first 1 MB of the file, truncated to 16 hex chars.
    This is fast enough for large files while still being unique in practice.

    Args:
        filepath: Full path to the source file.

    Returns:
        String like 'sha256:a3f8c1d2e4b5f6a7' or 'sha256:unknown' on error.
    """
    try:
        h = _hashlib_mod.sha256()
        with open(filepath, 'rb') as f:
            # Read first 1 MB — enough for uniqueness, fast for large files
            data = f.read(1024 * 1024)
            h.update(data)
        return f"sha256:{h.hexdigest()[:16]}"
    except Exception:
        return "sha256:unknown"


def build_directory_chain(filepath: str, root_directory: str = '') -> str:
    """Build a human-readable breadcrumb from the root directory to the file.

    Example:
        filepath:       'C:/Cases/2024/Smith_v_Jones/complaint.pdf'
        root_directory: 'C:/Cases'
        result:         'Cases > 2024 > Smith_v_Jones'

    If root_directory is empty or doesn't match, the chain is built from the
    last 3 directory levels above the file.

    Args:
        filepath:       Full normalised path of the source file.
        root_directory: The top-level directory that was originally indexed.

    Returns:
        Breadcrumb string like 'Cases > 2024 > Smith_v_Jones'.
    """
    fp = Path(filepath)
    parent_dir = fp.parent

    if root_directory:
        root = Path(root_directory)
        try:
            # Get the relative path from root to the file's parent
            rel = parent_dir.relative_to(root)
            parts = [root.name] + list(rel.parts)
            # Filter out empty parts
            parts = [p for p in parts if p and p != '.']
            if parts:
                return ' > '.join(parts)
        except ValueError:
            pass  # filepath is not under root_directory — fall through

    # Fallback: last 3 directory levels
    parts = list(parent_dir.parts)
    if len(parts) > 3:
        parts = parts[-3:]
    return ' > '.join(parts) if parts else 'root'


def build_rich_metadata(filepath: str, filename: str, chunk_idx: int,
                        total_chunks: int, extension: str,
                        root_directory: str = '',
                        doc_title: str = '',
                        document_id: str = '',
                        file_modified: str = '',
                        file_size_bytes: int = 0,
                        scope: str = '',
                        extra: dict = None) -> dict:
    """Assemble the full rich metadata dict for a single chunk.

    This is called by every indexing path to ensure consistent metadata.

    Args:
        filepath:       Normalised full path.
        filename:       Basename of the file.
        chunk_idx:      Zero-based chunk index.
        total_chunks:   Total chunks for this file.
        extension:      File extension (e.g. '.pdf').
        root_directory: Top-level indexed directory (for directory_chain).
        doc_title:      Extracted or fallback document title.
        document_id:    SHA-256 content hash string.
        file_modified:  ISO timestamp of file's last modification.
        file_size_bytes: File size in bytes.
        scope:          Server-mode scope tag (e.g. 'sales', 'shared',
                        'private:<id>') from scope_lookup.resolve_scope_
                        for_path(), via build_scope_resolver(). Empty
                        string in personal mode -- see
                        SCOPE_SIMPLIFICATION_SPEC.md section 3.3b. Added
                        2026-07-16, additive: does not change which
                        physical ChromaDB collection a chunk lands in
                        yet, only tags it for the eventual single-
                        collection query-side switch.
        extra:          Optional dict of additional fields (e.g. email_uid).

    Returns:
        Dict ready to pass as a ChromaDB metadata entry.
    """
    parent_dir = Path(filepath).parent.name or 'root'
    chain = build_directory_chain(filepath, root_directory)

    meta = {
        # ── Identity (original fields) ──
        'filepath':         filepath,
        'filename':         filename,
        'chunk_index':      chunk_idx,
        'total_chunks':     total_chunks,
        'extension':        extension,
        'indexed_date':     datetime.now().isoformat(),
        # ── Provenance (new) ──
        'parent_directory': parent_dir,
        'directory_chain':  chain,
        'root_directory':   root_directory or Path(filepath).parts[0] if Path(filepath).parts else '',
        # ── Document identity (new) ──
        'document_id':      document_id,
        'file_size_bytes':  file_size_bytes,
        'file_modified':    file_modified,
        # ── Content context (new) ──
        'doc_title':        doc_title,
        'chunk_header':     build_chunk_header(filepath, filename, chunk_idx,
                                               total_chunks, file_modified),
        # ── Server-mode scope tag (new, 2026-07-16) ──
        'scope':            scope,
        # ── How the text was cut (see CHUNK_FORMAT) ──
        'chunk_format':     CHUNK_FORMAT,
    }

    if extra:
        meta.update(extra)

    return meta


def prepend_source_headers(chunks: list, filepath: str, filename: str,
                           file_modified: str = '') -> list:
    """Prepend a [SOURCE: ...] header line to each chunk's text.

    The header is added AFTER chunking (so chunk boundaries are unaffected)
    but BEFORE storage in ChromaDB (so it becomes part of the searchable and
    retrievable text).

    Args:
        chunks:        List of chunk text strings from chunk_text().
        filepath:      Full normalised path.
        filename:      Basename of the file.
        file_modified: ISO timestamp of file modification.

    Returns:
        New list of chunk strings, each with a header prepended.
    """
    total = len(chunks)
    result = []
    for j, chunk in enumerate(chunks):
        header = build_chunk_header(filepath, filename, j, total, file_modified)
        result.append(f"{header}\n{chunk}")
    return result


def get_file_provenance(filepath: str, root_directory: str = '') -> dict:
    """Gather all per-file provenance info in one call.

    This is called once per file (not per chunk) and the results are reused
    for every chunk of that file.  Avoids repeated disk reads for the hash,
    title extraction, and stat() calls.

    Args:
        filepath:       Full normalised path.
        root_directory: The top-level indexed directory.

    Returns:
        Dict with keys: doc_title, document_id, file_modified, file_size_bytes.
    """
    doc_title = extract_document_title(filepath)
    document_id = compute_document_id(filepath)

    try:
        stat = os.stat(filepath)
        file_modified = datetime.fromtimestamp(stat.st_mtime).isoformat()
        file_size_bytes = stat.st_size
    except OSError:
        file_modified = ''
        file_size_bytes = 0

    return {
        'doc_title':        doc_title,
        'document_id':      document_id,
        'file_modified':    file_modified,
        'file_size_bytes':  file_size_bytes,
    }


# ═══════════════════════════════════════════════════════════
# GPU DETECTION
# ═══════════════════════════════════════════════════════════

def detect_gpu():
    """
    Detect available GPU hardware and return a diagnostic dict with:
      - 'embedding_device': best device for sentence-transformers ('cuda','mps','cpu')
      - 'cuda_available': bool
      - 'cuda_device_name': GPU name string or None
      - 'cuda_vram_gb': total VRAM in GB or None
      - 'mps_available': bool (Apple Silicon)
      - 'ollama_gpu_note': human-readable note about what Ollama is currently using
    """
    result = {
        'embedding_device': 'cpu',
        'cuda_available': False,
        'cuda_device_name': None,
        'cuda_vram_gb': None,
        'mps_available': False,
        'ollama_gpu_note': '',
    }

    try:
        import torch
        if torch.cuda.is_available():
            result['cuda_available'] = True
            result['embedding_device'] = 'cuda'
            try:
                result['cuda_device_name'] = torch.cuda.get_device_name(0)
                vram = torch.cuda.get_device_properties(0).total_memory
                result['cuda_vram_gb'] = round(vram / (1024 ** 3), 1)
            except Exception:
                pass
        elif hasattr(torch.backends, 'mps') and torch.backends.mps.is_available():
            result['mps_available'] = True
            result['embedding_device'] = 'mps'
    except ImportError:
        pass  # torch not installed — embedding model will use CPU

    # Check what Ollama is actually using right now via /api/ps
    try:
        resp = requests.get(f"{OLLAMA_URL}/api/ps", timeout=5)
        if resp.status_code == 200:
            data = resp.json()
            models = data.get('models', [])
            if models:
                size_vram = models[0].get('size_vram', 0)
                size_total = models[0].get('size', 0)
                if size_vram and size_total:
                    pct = round(size_vram / size_total * 100)
                    result['ollama_gpu_note'] = (
                        f"{pct}% of model in VRAM "
                        f"({round(size_vram / 1024**3, 1)} GB / "
                        f"{round(size_total / 1024**3, 1)} GB total)"
                    )
                elif size_vram == 0 and size_total > 0:
                    result['ollama_gpu_note'] = "Running on CPU only (0 bytes in VRAM)"
                else:
                    result['ollama_gpu_note'] = "Model not currently loaded"
            else:
                result['ollama_gpu_note'] = "No model currently loaded in Ollama"
    except Exception:
        result['ollama_gpu_note'] = "Could not connect to Ollama"

    return result


def get_best_embedding_device() -> str:
    """Return the best available torch device string for the embedding model.

    v9.0.0: always returns 'cpu'.

    The sentence-transformers embedding model runs on CPU only on this
    codebase. Blackwell GPUs (RTX 50xx, SM 12.0+) are incompatible with
    PyTorch stable cu128 which lacks SM 12.0 compute kernels, so CUDA
    would be forced to CPU anyway.

    More critically: torch.cuda.is_available() hangs indefinitely when
    called inside any thread running within a stdio MCP server subprocess
    (both Claude Desktop and the headless task runner). This is because
    CUDA device enumeration in a non-interactive subprocess context
    blocks on Blackwell hardware. While hanging it holds the Python GIL,
    freezing FastMCP's asyncio event loop and making all tool calls
    unresponsive. Confirmed by debug tracing — the hang occurs at the
    torch.cuda.is_available() call itself.

    Ollama uses the GPU independently for LLM inference — that is
    unaffected by this function returning 'cpu'.
    """
    return 'cpu'


# ═══════════════════════════════════════════════════════════
# VECTOR DATABASE
# ═══════════════════════════════════════════════════════════


class _SentenceTransformerEmbedding:
    """
    GPU-aware drop-in replacement for ChromaDB's SentenceTransformerEmbeddingFunction.

    ChromaDB's own wrapper (v0.6.x) accepts a 'device' argument but does not
    expose 'batch_size', so large GPUs receive the sentence-transformers default
    of 32 documents per forward pass and show near-zero utilisation in Task Manager.

    This class calls SentenceTransformer directly, setting:
      - batch_size = 128 on CUDA / MPS  (fills GPU memory efficiently)
      - batch_size = 32  on CPU          (matches library default)
      - normalize_embeddings = True      (cosine similarity without extra math)
      - no_grad context                  (skips autograd tape, saves VRAM)

    Compatible with ChromaDB's EmbeddingFunction protocol: __call__ receives a
    list of strings and returns a list of lists of floats.
    """

    def __init__(self, model_name: str, device: str = 'cpu'):
        import warnings
        import shutil
        import time
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            from sentence_transformers import SentenceTransformer

            def _load():
                """Load the SentenceTransformer model, offline-first.

                v9.2.x fix: SentenceTransformer/huggingface_hub makes a live
                network round-trip (HEAD/GET calls to huggingface.co) on
                EVERY load by default, to verify file hashes/etags — even
                when the model is already fully cached locally, which it
                normally is after first run. That network call has no
                bounded timeout on some networks; when it hangs, whichever
                thread is loading the model freezes with it. This was
                confirmed to hang the entire MCP HTTP server (2026-09-14
                incident — mcp_server.log shows the process dying mid-load,
                right after "Load pretrained SentenceTransformer", with no
                exception and no clean shutdown — while a check_ai_prowler_
                status call was waiting on it, though any first ChromaDB-
                touching tool call in a session could equally have been the
                one holding the bag).

                Fix: try a fully offline load first (HF_HUB_OFFLINE=1 for
                just this call, restored after) — this skips every network
                call and loads straight from the local cache. Only fall
                back to a normal, network-permitted load if that fails,
                which covers the genuine first-run case where the model
                isn't cached yet (fresh install, cache was cleared, etc.).
                The env var is restored in a finally so this never leaks
                into any other code that happens to run afterward.
                """
                _prior_offline = os.environ.get('HF_HUB_OFFLINE')
                os.environ['HF_HUB_OFFLINE'] = '1'
                try:
                    return SentenceTransformer(model_name, device=device)
                except Exception:
                    pass
                finally:
                    if _prior_offline is None:
                        os.environ.pop('HF_HUB_OFFLINE', None)
                    else:
                        os.environ['HF_HUB_OFFLINE'] = _prior_offline
                # Offline load failed — not cached locally yet (e.g. first
                # run). Fall back to a normal load that's allowed to hit
                # the network; the retry/Errno-22-repair logic below still
                # applies to this call exactly as it did before this fix.
                return SentenceTransformer(model_name, device=device)

            try:
                self._model = _load()
            except OSError as e:
                if e.errno != 22:
                    # v9.1.x: retry with backoff instead of an immediate
                    # raise for anything that isn't the known Errno-22
                    # cache-corruption case. transformers.utils.hub.cached_file
                    # wraps ALL download failures — including a transient
                    # HuggingFace CDN "429 Too Many Requests" — in a plain
                    # EnvironmentError (== OSError), so a genuine rate-limit
                    # was falling into this same branch and crashing startup
                    # immediately with zero retry. Confirmed on a real
                    # install (Vicki, 2026-08-26): install_log.txt showed the
                    # install-time embedding warm-up hit exactly this 429; the
                    # installer correctly treated that as non-fatal and moved
                    # on (the app's own retry at first launch is the designed
                    # fallback for precisely this), but startup.log showed
                    # the app dying at "importing rag_preprocessor" — the
                    # app-level retry hit the same still-active rate limit
                    # and had no backoff to wait it out, since this retry
                    # path didn't exist yet. HF rate limits are normally
                    # short-lived, so a few short waits are usually enough;
                    # if they aren't, the original exception is still raised
                    # after the last attempt — nothing is silently swallowed.
                    last_err = e
                    for attempt, wait_s in enumerate((2, 4, 8), start=1):
                        print(f'⚠️  Embedding model load failed ({last_err}); '
                              f'retrying in {wait_s}s (attempt {attempt}/3)...')
                        time.sleep(wait_s)
                        try:
                            self._model = _load()
                            break
                        except Exception as retry_err:
                            last_err = retry_err
                    else:
                        raise last_err
                else:
                    # ── Errno 22: corrupted HuggingFace model cache ───────────────
                    # The cache folder was written by an old huggingface_hub version
                    # that produced a double-backslash path on Windows 10. Even after
                    # upgrading the library, the stale metadata on disk reproduces the
                    # bad path. Fix: delete just the model subfolder and retry once —
                    # SentenceTransformer will re-download a clean copy automatically.
                    hf_cache = os.environ.get(
                        'HF_HUB_CACHE',
                        os.path.join(os.path.expanduser('~'), '.cache', 'huggingface', 'hub')
                    )
                    # Convert model name "all-MiniLM-L6-v2" ->
                    #   "models--sentence-transformers--all-MiniLM-L6-v2"
                    cache_subfolder = 'models--sentence-transformers--' + model_name
                    corrupt_path = os.path.join(hf_cache, cache_subfolder)
                    print(f'⚠️  Errno 22 detected — corrupted model cache at:')
                    print(f'   {corrupt_path}')
                    if os.path.isdir(corrupt_path):
                        print(f'🗑️  Deleting corrupted cache — model will re-download...')
                        shutil.rmtree(corrupt_path, ignore_errors=True)
                        print(f'✅ Cache cleared. Re-downloading model (one-time, ~90 MB)...')
                    else:
                        print(f'⚠️  Cache folder not found — retrying load anyway...')
                    # Retry — SentenceTransformer downloads fresh on cache miss
                    self._model = _load()
        self._device     = device
        self._batch_size = 128 if device in ('cuda', 'mps') else 32
        print(f'\u2705 Embedding model loaded on {device.upper()} '
              f'(batch_size={self._batch_size})')

    # ChromaDB 1.0.x requires embedding functions to expose a name() method
    # and a build_from_config() classmethod for collection persistence.
    # Without name(), ChromaDB raises:
    #   '_SentenceTransformerEmbedding' object has no attribute 'name'
    # on ANY collection access (get, create, query, index).
    @staticmethod
    def name() -> str:
        return "ai-prowler-sentence-transformer"

    def get_config(self):
        return {"model_name": self._model.device.type}

    @classmethod
    def build_from_config(cls, config):
        return cls(config.get("model_name", "all-MiniLM-L6-v2"))

    def _encode(self, input):
        """Internal encode — shared by __call__, embed_documents, embed_query."""
        import torch
        input = [text_for_search_model(t) for t in input] if isinstance(input, (list, tuple)) else input
        try:
            with torch.no_grad():
                vecs = self._model.encode(
                    input,
                    batch_size=self._batch_size,
                    show_progress_bar=False,
                    normalize_embeddings=True,
                    convert_to_numpy=True,
                )
            return vecs.tolist()
        except Exception as _enc_err:
            # If CUDA fails mid-encode (e.g. unsupported compute capability),
            # automatically retry on CPU so the query still completes.
            if self._device != 'cpu':
                print(f'\u26a0\ufe0f  Embedding encode failed on {self._device.upper()}: {_enc_err}')
                print('    Retrying on CPU...')
                self._device = 'cpu'
                self._batch_size = 32
                self._model.to('cpu')
                with torch.no_grad():
                    vecs = self._model.encode(
                        input,
                        batch_size=self._batch_size,
                        show_progress_bar=False,
                        normalize_embeddings=True,
                        convert_to_numpy=True,
                    )
                return vecs.tolist()
            raise

    def __call__(self, input):          # ChromaDB 1.0.x protocol
        return self._encode(input)

    def embed_documents(self, input):   # ChromaDB 1.5.x protocol (index time)
        return self._encode(input)

    def embed_query(self, input):       # ChromaDB 1.5.x protocol (query time)
        # embed_query receives a single string; wrap in list, return first result
        if isinstance(input, str):
            return self._encode([input])[0]
        return self._encode(input)

def chroma_collection_name(logical: str) -> str:
    """Convert a logical collection name to a safe ChromaDB physical collection name.

    Logical names like 'user:david' or 'role:sales' contain colons which
    ChromaDB does not allow. This sanitizes them to safe physical names.

    Examples:
        'documents'  -> 'documents'         (default personal collection, unchanged)
        'user:david' -> 'scope-user-david'
        'role:sales' -> 'scope-role-sales'  (legacy bucket spelling)
        'scope:sales'-> 'scope-role-sales'  (current bucket spelling; same collection)

    ChromaDB physical name rules: 3-63 chars, alphanumeric + hyphens/underscores,
    must start and end with alphanumeric.
    """
    import re
    if ':' in logical:
        prefix, _, rest = logical.partition(':')
        # v7.0.1 vocabulary change: 'scope:<name>' is the user-facing name for the
        # data-bucket namespace that is PHYSICALLY stored as 'scope-role-<name>'.
        # (The word "role" for buckets was confusing next to the owner/manager/
        # staff/field_crew JOB roles, so the LOGICAL name moved to 'scope:'.)
        # Map 'scope:' onto the SAME physical prefix as legacy 'role:' so existing
        # data stays addressable and NO ChromaDB migration / reindex is needed.
        if prefix == 'scope':
            prefix = 'role'
        physical = f"scope-{prefix}-{rest}"
    else:
        physical = logical
    # Sanitize: replace any disallowed chars with hyphens
    physical = re.sub(r'[^a-zA-Z0-9_-]', '-', physical)
    # Enforce 63-char ChromaDB limit
    return physical[:63]


# ── Collection-map resolver (v7.0.0 server-mode scoped indexing) ──────────────
# These helpers live here so both rag_gui.py and ai_prowler_mcp.py can import
# them without circular dependencies. The logic is PURE (no ChromaDB calls).

def _normalize_path_for_match(p: str) -> str:
    """Lowercased, forward-slashed, trailing-slash-free path for prefix matching."""
    s = (p or "").replace("\\", "/").strip().rstrip("/")
    return s.lower()


def resolve_collection_for_path(filepath: str, mapping: dict,
                                 indexer_user: dict = None) -> str:
    """Return the target logical collection name for filepath.

    Resolution order:
      1. Longest matching prefix rule in mapping['rules'] wins.
      2. mapping['default_collection'] if set.
      3. 'user:<indexer_user[id]>' if indexer_user is supplied.
      4. 'documents' (personal/Home single-collection fallback).

    Args:
        filepath:     Absolute path of the file being indexed.
        mapping:      {'rules': [{'prefix': ..., 'collection': ...}...],
                       'default_collection': ...}  May be None or {}.
        indexer_user: Optional user dict with at least an 'id' key.
    """
    fp = _normalize_path_for_match(filepath)
    best_collection = None
    best_len = -1
    for rule in ((mapping or {}).get("rules") or []):
        if not isinstance(rule, dict):
            continue
        prefix = _normalize_path_for_match(rule.get("prefix", ""))
        coll   = str(rule.get("collection", "")).strip()
        if not prefix or not coll:
            continue
        if fp == prefix or fp.startswith(prefix + "/"):
            if len(prefix) > best_len:
                best_len   = len(prefix)
                best_collection = coll
    if best_collection:
        return best_collection
    default_coll = str((mapping or {}).get("default_collection", "")).strip()
    if default_coll:
        return default_coll
    if indexer_user and indexer_user.get("id"):
        return f"user:{indexer_user['id']}"
    return COLLECTION_NAME   # personal/Home fallback


# SCOPE_SIMPLIFICATION_SPEC.md section 3.7 (Phase 7 cleanup, 2026-07-17):
# build_collection_resolver() (the collection_map-based WHERE router
# rag_gui.py's Update Selected/Update All buttons and command_update()'s
# unattended path used before the single-collection cutover) has been
# removed -- zero remaining callers. There is only one physical collection
# now; scope is carried entirely by build_scope_resolver() below, which
# tags chunk metadata directly instead of proposing a collection target.


def build_scope_resolver(users_json_path: str = None) -> "callable | None":
    """Build and return a scope_resolver(filepath)->scope_name callable by
    reading scope_map from users.json, for tagging each indexed chunk's
    metadata with a "scope" field (SCOPE_SIMPLIFICATION_SPEC.md section
    3.3b -- the sole write-side scope-tagging mechanism now that
    build_collection_resolver has been removed; see section 3.7).

    Returns None if users.json does not exist or is unreadable/malformed
    -- callers should treat None as "personal mode, scope tagging not
    applicable" and simply omit the scope field (build_rich_metadata's
    scope='' default already handles that).

    IMPORTANT: an EMPTY
    scope_map (server mode, but the admin hasn't assigned any scopes yet)
    is NOT treated as "not applicable" here -- it still returns a working
    resolver, because scope_lookup.resolve_scope_for_path() has its own
    safe default: an unmatched path resolves to "shared", never None
    (direct product decision, section 3.4 -- unscoped tracked content is
    indexed and shared-visible immediately, never skipped). Bailing out
    on an empty scope_map the way the collection resolver does would
    incorrectly disable ALL scope tagging -- including private-folder-by-
    convention resolution -- for every server-mode install until the
    admin has assigned at least one explicit scope, which is exactly the
    kind of silent gap this whole redesign exists to eliminate.

    Test sandbox: honors the AIPROWLER_TEST_STATE_DIR env var the same way
    ai_prowler_mcp.py's _state_dir() (the AUTHENTICATION layer's users.json
    resolver) and this module's own CHROMA_DB_PATH redirect already do --
    found and fixed 2026-07-17 after e2e test failures traced scope=''
    tags on every chunk back to this function silently reading the
    operator's real ~/.ai-prowler/users.json (unrelated to the sandbox)
    instead of the sandboxed one, since AIPROWLER_TEST_STATE_DIR only
    redirected ChromaDB, not this. Without this, indexing under the e2e
    sandbox always resolves scope tagging against whatever (if anything)
    happens to exist in the real production users.json -- not the test's
    fixture data -- and any real production scope_map entirely unrelated
    to the temp paths in play).
    """
    import json as _json
    import os as _os
    from pathlib import Path as _Path

    if users_json_path is None:
        _test_state_dir = _os.environ.get("AIPROWLER_TEST_STATE_DIR", "").strip()
        if _test_state_dir:
            _sandbox_path = _Path(_test_state_dir) / "users.json"
            if _sandbox_path.exists():
                users_json_path = str(_sandbox_path)
            else:
                # AIPROWLER_TEST_STATE_DIR is set (run_tests.bat sandbox) but
                # the test wrote users.json via monkeypatch(Path.home, ...) into
                # isolated_env.tmp_path, not into the bat-level sandbox dir.
                # Fall back to the standard home-relative path so isolated_env
                # tests that monkeypatch Path.home() still find their fixture data.
                users_json_path = str(_Path.home() / ".ai-prowler" / "users.json")
        else:
            users_json_path = str(_Path.home() / ".ai-prowler" / "users.json")

    try:
        p = _Path(users_json_path)
        if not p.exists():
            return None   # personal mode -- no users.json at all
        data = _json.loads(p.read_text(encoding="utf-8-sig"))
        if not isinstance(data, dict):
            return None

        import scope_lookup as _sl
        # {} is a legitimate server-mode state -- see docstring above.
        scope_map = _sl.get_scope_map(data)
        privates_root = str(_Path.home() / "Documents" / "AI-Prowler-Server-privates")

        def _resolver(fp, _m=scope_map, _root=privates_root):
            return _sl.resolve_scope_for_path(fp, _m, privates_root=_root)
        return _resolver
    except Exception:
        return None


# ══════════════════════════════════════════════════════════════════════════════
# R-056 (2026-10-08): index corruption protection.
#
# On 2026-10-08 David's ChromaDB index was found corrupted, which killed the
# MCP server outright. These primitives are the preventive layer:
#   • IndexCorruptError — dedicated exception for a damaged on-disk index.
#   • check_chroma_db_integrity() — read-only PRAGMA quick_check gate called
#     from get_chroma_client() once per process, right after the client is
#     constructed. Raises IndexCorruptError instead of handing out a client
#     backed by a corrupt SQLite store.
#   • reindex crash-marker helpers — reindex_directory / reindex_all record
#     {"started_at", "dirs"} in <db>/.reindex_in_progress.json while they run
#     and delete it on success, so an interrupted run is detectable later.
# ══════════════════════════════════════════════════════════════════════════════

class IndexCorruptError(Exception):
    """The ChromaDB SQLite store failed its integrity check.

    The on-disk index is damaged (the 2026-10-08 incident crashed the whole
    MCP server this way). Callers must let this propagate — never swallow it
    into a generic error — so check_ai_prowler_status can report the specific
      recovery path (reindex_all).
    """


# Explicit once-per-process guard for the integrity gate. get_chroma_client()
# is cached so the check naturally runs once, but the flag keeps that true
# even if the cache is invalidated and rebuilt later in the same process, and
# lets tests force a re-check.
_chroma_integrity_check_done = False

# ── Startup-hang fix (2026-10-19, David) ─────────────────────────────────────
# On a cold start (Windows file cache empty, Defender scanning) a quick_check
# of a large chroma.sqlite3 (1.86 GB here) can take a long time. The GUI used
# to run TWO of them at once — the Settings tab's "Index healthy" check and the
# embedding prewarm's integrity gate — while the prewarm also opened ChromaDB
# on the same file. The DB uses a rollback journal, so a reader's SHARED lock
# blocks ChromaDB's startup writes; if ChromaDB's native code waits for that
# lock while holding Python's GIL, the reader can never finish and release it
# -> the whole GUI froze on "Preparing embedding model…" and the 6 s HTTP-server
# auto-start never ran. Now: one quick_check at a time per process, its result
# is remembered (the Settings button reuses it instead of re-scanning), and
# get_chroma_client() runs the check BEFORE opening ChromaDB.
_QUICK_CHECK_LOCK = threading.Lock()
_last_quick_check = {}      # normalised sqlite path -> (ok, finished_at, seconds)
_INIT_STEP_HOOK = None      # rag_gui sets this to startup_log.step (timed init steps)
_CHROMA_INIT_LOCK = threading.Lock()   # get_chroma_client(): one cold init at a time


def _init_step(msg):
    """Report one timed ChromaDB-init step to the GUI's startup log, if wired."""
    hook = _INIT_STEP_HOOK
    if hook is not None:
        try:
            hook(msg)
        except Exception:
            pass


def _qc_key(sqlite_path):
    return os.path.normcase(os.path.abspath(str(sqlite_path)))


def last_quick_check_result(sqlite_path=None):
    """(ok, finished_at, seconds) of the last COMPLETED quick_check of this file
    in this process, or None if it hasn't been checked yet."""
    p = sqlite_path or os.path.join(CHROMA_DB_PATH, "chroma.sqlite3")
    return _last_quick_check.get(_qc_key(p))


def sqlite_quick_check_ok(sqlite_path):
    """Run PRAGMA quick_check on a SQLite file, read-only. Never raises.

    Returns True when the file is healthy — or when it doesn't exist (fresh
    install: nothing to check). Returns False on any failure.

    Only one quick_check runs at a time in this process (_QUICK_CHECK_LOCK): a
    second caller waits for the first instead of scanning the file in parallel.
    """
    with _QUICK_CHECK_LOCK:
        t0 = time.time()
        try:
            if not os.path.exists(sqlite_path):
                return True
            import sqlite3 as _sqlite3_qc
            # Forward slashes: the URI form needs them on Windows ("C:/...").
            uri = "file:" + str(sqlite_path).replace("\\", "/") + "?mode=ro"
            conn = _sqlite3_qc.connect(uri, uri=True, timeout=5.0)
            try:
                row = conn.execute("PRAGMA quick_check").fetchone()
            finally:
                conn.close()
            ok = bool(row) and str(row[0]).strip().lower() == "ok"
        except Exception:
            ok = False
        _last_quick_check[_qc_key(sqlite_path)] = (ok, time.time(), round(time.time() - t0, 2))
        return ok


def check_chroma_db_integrity(db_path=None):
    """R-056 startup integrity gate — raises IndexCorruptError on corruption.

    Opens <db_path>/chroma.sqlite3 read-only (stdlib sqlite3,
    file:<path>?mode=ro) and runs PRAGMA quick_check. Fast (<1s) and once per
    process. A missing chroma.sqlite3 (fresh install) passes silently.
    """
    global _chroma_integrity_check_done
    if _chroma_integrity_check_done:
        return
    sqlite_file = os.path.join(db_path or CHROMA_DB_PATH, "chroma.sqlite3")
    if not os.path.exists(sqlite_file):
        _chroma_integrity_check_done = True
        return
    if not sqlite_quick_check_ok(sqlite_file):
        raise IndexCorruptError(
            "ChromaDB SQLite store failed PRAGMA quick_check: "
            f"{sqlite_file}. The on-disk index is damaged. Rebuild it with "
            "reindex_all(purge_first=True).")
    _chroma_integrity_check_done = True


def reindex_marker_path(db_path=None):
    """R-056: path of the crash-marker file inside the index directory."""
    return os.path.join(db_path or CHROMA_DB_PATH, ".reindex_in_progress.json")


def read_reindex_marker(db_path=None):
    """R-056: return the crash-marker dict, or None when no marker exists."""
    try:
        with open(reindex_marker_path(db_path), "r", encoding="utf-8") as _fh:
            _data = json.load(_fh)
        return _data if isinstance(_data, dict) else None
    except Exception:
        return None


def write_reindex_marker(dirs, db_path=None):
    """R-056: record that a reindex started. Best-effort — never raises."""
    try:
        _payload = {
            "started_at": datetime.now().isoformat(timespec="seconds"),
            "dirs": list(dirs or []),
        }
        with open(reindex_marker_path(db_path), "w", encoding="utf-8") as _fh:
            json.dump(_payload, _fh)
    except Exception:
        pass


def clear_reindex_marker(db_path=None):
    """R-056: remove the crash marker after a successful reindex. Best-effort."""
    try:
        os.remove(reindex_marker_path(db_path))
    except Exception:
        pass


def _follow_index_switch():
    """Open the new index once index_upgrade has switched to it. One os.stat per
    call; the search model stays loaded. A search already running keeps the old one."""
    global CHROMA_DB_PATH, _followed_db_path, _index_pointer_seen, _chroma_client_cache
    if _index_upgrade is None or CHROMA_DB_PATH != _followed_db_path:
        return                               # a test or tool chose its own folder
    stamp = _index_upgrade.pointer_stamp(DEFAULT_CHROMA_DB_PATH)
    if stamp == _index_pointer_seen:
        return
    with _CHROMA_INIT_LOCK:
        if stamp == _index_pointer_seen or CHROMA_DB_PATH != _followed_db_path:
            return
        new = _index_upgrade.active_path(DEFAULT_CHROMA_DB_PATH)
        if new != CHROMA_DB_PATH:
            if _chroma_client_cache is not None:
                try:
                    client = chromadb.PersistentClient(path=new)
                    client.list_collections()
                except Exception as e:       # keep the old one, try again next call
                    print(f"⚠️  Could not open the new index yet: {e}")
                    return
                if _CHROMA_COLD_INIT_SETTLE_SECONDS > 0:
                    time.sleep(_CHROMA_COLD_INIT_SETTLE_SECONDS)
                _retired_chroma_clients.append(_chroma_client_cache)
                _chroma_client_cache = client
            CHROMA_DB_PATH = _followed_db_path = new
        _index_pointer_seen = stamp


def get_chroma_client():

    """
    Initialize ChromaDB client with the sentence-transformer embedding model.

    The client and embedding function are cached at module level after the
    first call so that the ~3-8 second model-load cost is only paid once per
    session regardless of how many times this function is called (queries,
    indexing, stats, updates, etc.).

    The "Loading embedding model" message is suppressed on cache hits so the
    GUI output box stays clean.

    Cold-init settle delay (v9.0.1)
    --------------------------------
    A fresh chromadb.PersistentClient's Rust-side segment manager spins up
    background HNSW compaction/bookkeeping work that is not guaranteed to be
    finished the instant the constructor returns. Writing to a collection
    (add/delete) immediately after a cold init has been observed in the wild
    to race that startup work and corrupt the on-disk HNSW vector segment —
    not a soft/recoverable error, but permanent: every subsequent read of
    that collection (even a bare .count(), no write, no embedding function)
    then crashes the whole process with a native access violation, because
    the corruption lives in the persisted HNSW binary files themselves, not
    in anything Python-side that a retry could work around. See
    COMPLETE_USER_GUIDE.md's "v9.0.1" changelog entry for the incident this
    guard was added for.

    Historically the only place in this codebase that was protected against
    this was rag_gui.py's _prewarm_embedding_model, which sidesteps the
    problem entirely by never writing to ChromaDB there. That protection
    didn't extend to the general indexing path (index_file_list /
    reindex_file / command_update), which routes through this function too
    and DOES write shortly after — that gap is what let the corruption
    happen. Since the client is cached after this call, the delay below is
    paid at most once per process lifetime, not once per index operation.

    This is a mitigation for an upstream chromadb/HNSW race, not a proven
    fix — there's no public confirmation from the chromadb project of the
    exact mechanism. If it recurs even with this guard in place, the only
    remedy is rebuilding the collection from source files (reindex_all with
    purge_first=True), since the corruption is unrepairable in place.

    Skippable for tests: _CHROMA_COLD_INIT_SETTLE_SECONDS is a module-level
    constant (not a literal here) so test code can monkeypatch it to 0 to
    avoid paying this cost on every isolated_env-backed test, or to a small
    nonzero value to assert the delay actually happens.
    """
    global _chroma_client_cache, _embedding_func_cache

    _follow_index_switch()
    if _chroma_client_cache is not None and _embedding_func_cache is not None:
        return _chroma_client_cache, _embedding_func_cache

    # 2026-10-19 startup-hang fix: one initialisation at a time per process
    # (the GUI prewarm, the reconcile and an early Update could otherwise
    # each open ChromaDB / load the model in parallel).
    with _CHROMA_INIT_LOCK:
        if _chroma_client_cache is not None and _embedding_func_cache is not None:
            return _chroma_client_cache, _embedding_func_cache

        # First call — load everything and cache it
        if not GUI_MODE:
            print(f"🔧 Initializing ChromaDB at {CHROMA_DB_PATH}...")

        # R-056: integrity gate — refuse to serve a client backed by a corrupt
        # SQLite store. Raises IndexCorruptError (never swallowed here — see
        # check_ai_prowler_status's dedicated handler). Once per process.
        # 2026-10-19: runs BEFORE ChromaDB opens the file (it used to run
        # after), so the read-only scan never holds the file while ChromaDB
        # is writing to it during its own startup.
        _t = time.time()
        _init_step("index init: integrity check (PRAGMA quick_check)...")
        check_chroma_db_integrity()
        _init_step(f"index init: integrity check OK ({time.time() - _t:.1f}s)")

        _t = time.time()
        client = chromadb.PersistentClient(path=CHROMA_DB_PATH)
        _init_step(f"index init: ChromaDB opened ({time.time() - _t:.1f}s)")

        device = get_best_embedding_device()

        if not GUI_MODE:
            print(f"🔧 Loading embedding model: {EMBEDDING_MODEL} (device: {device})")

        _t = time.time()
        embedding_func = _SentenceTransformerEmbedding(EMBEDDING_MODEL, device=device)
        _init_step(f"index init: embedding model {EMBEDDING_MODEL} loaded on {device} "
                   f"({time.time() - _t:.1f}s)")

        if _CHROMA_COLD_INIT_SETTLE_SECONDS > 0:
            time.sleep(_CHROMA_COLD_INIT_SETTLE_SECONDS)

        _chroma_client_cache = client
        _embedding_func_cache = embedding_func
        use_tokenizer_of(embedding_func)
        return client, embedding_func

def create_or_get_collection(client, embedding_func):
    """Create or retrieve the document collection.

    Uses get_or_create_collection() — the single ChromaDB 1.0.x API call that
    atomically gets an existing collection OR creates a new one. The old pattern
    (get_collection in try / create_collection in except) breaks on ChromaDB
    1.0.x because a bare except swallows the missing .name() AttributeError and
    then create_collection raises 'Collection already exists'.
    """
    collection = client.get_or_create_collection(
        name=COLLECTION_NAME,
        embedding_function=embedding_func,
        metadata={
            "description": "AI Prowler document store",
        }
    )
    count = collection.count()
    if count > 0:
        print(f"📂 Using existing collection: {COLLECTION_NAME} ({count} chunks)")
    else:
        print(f"✨ Created new collection: {COLLECTION_NAME}")
    return collection

# ═══════════════════════════════════════════════════════════
# INDEXING
# ═══════════════════════════════════════════════════════════

def scan_directory(directory: str, recursive: bool = True) -> dict:
    """
    Scan a directory tree and classify every file without indexing anything.
    Also handles the case where 'directory' is actually a single file path —
    Browse Files lets users queue individual files directly, and os.walk
    silently returns nothing when given a file path instead of a directory.

    Returns a dict:
      {
        'to_index':    [(filepath, ext), ...],  # supported, will be indexed
        'skipped_bin': [(filepath, ext), ...],  # in SKIP_EXTENSIONS
        'skipped_dir': [dirname, ...],          # directories pruned
        'unsupported': [(filepath, ext), ...],  # unknown extension
        'total_seen':  int,
      }
    """
    result = {
        'to_index':    [],
        'skipped_bin': [],
        'skipped_dir': [],
        'unsupported': [],
        'total_seen':  0,
    }

    if not os.path.exists(directory):
        return result

    # ── Single file queued directly (e.g. via Browse Files) ──────────────────
    if os.path.isfile(directory):
        fp   = normalise_path(directory)
        ext  = os.path.splitext(fp)[1].lower()
        result['total_seen'] = 1
        if ext in SKIP_EXTENSIONS or is_backup_filename(os.path.basename(fp)):
            result['skipped_bin'].append((fp, ext))
        elif ext in SUPPORTED_EXTENSIONS:
            result['to_index'].append((fp, ext))
        else:
            result['unsupported'].append((fp, ext))
        return result

    # ── Directory path ────────────────────────────────────────────────────────
    # AI-Prowler's own runtime state dir (~/.ai-prowler) has "jobs" and "logs"
    # subfolders that are pure operational artifacts (run_script job manifests,
    # rotating server logs) — not reference material anyone wants to search.
    # Found 2026-08-22: .ai-prowler/jobs accumulated 837 files including
    # multi-megabyte logs, and indexing them during Update All produced
    # minutes of embedding work that made the GUI go "Not Responding". Scoped
    # to the state dir specifically (by normalised path, not by bare folder
    # name) so a legitimately-named "jobs" or "logs" folder anywhere else in
    # a user's real document tree is never affected.
    import os as _os_sd
    _state_dir_norm = normalise_path(
        str(Path(_os_sd.environ.get("AIPROWLER_TEST_STATE_DIR", "")).resolve())
        if _os_sd.environ.get("AIPROWLER_TEST_STATE_DIR", "").strip()
        else str(Path.home() / ".ai-prowler")
    ).lower()
    _STATE_DIR_NOISE_SUBDIRS = {'jobs', 'logs'}

    if recursive:
        for root, dirs, files in os.walk(directory):
            _root_norm = normalise_path(root).lower()
            _extra_prune = _STATE_DIR_NOISE_SUBDIRS if _root_norm == _state_dir_norm else set()

            # Prune and record skipped directories
            pruned = [d for d in dirs
                      if d.startswith('.') or d in SKIP_DIRECTORIES or d in _extra_prune]
            result['skipped_dir'].extend(pruned)
            dirs[:] = [d for d in dirs
                       if not d.startswith('.') and d not in SKIP_DIRECTORIES
                       and d not in _extra_prune]

            for fname in files:
                if fname.startswith('.'):
                    continue
                result['total_seen'] += 1
                fp  = os.path.join(root, fname)
                ext = os.path.splitext(fname)[1].lower()

                if ext in SKIP_EXTENSIONS or is_backup_filename(fname):
                    result['skipped_bin'].append((fp, ext))
                elif ext in SUPPORTED_EXTENSIONS:
                    result['to_index'].append((fp, ext))
                else:
                    result['unsupported'].append((fp, ext))
    else:
        for fname in os.listdir(directory):
            fp = os.path.join(directory, fname)
            if not os.path.isfile(fp) or fname.startswith('.'):
                continue
            result['total_seen'] += 1
            ext = os.path.splitext(fname)[1].lower()
            if ext in SKIP_EXTENSIONS or is_backup_filename(fname):
                result['skipped_bin'].append((fp, ext))
            elif ext in SUPPORTED_EXTENSIONS:
                result['to_index'].append((fp, ext))
            else:
                result['unsupported'].append((fp, ext))

    return result


def _get_flat_file_tracking() -> dict:
    """
    Build a flat {filepath: {modified, size}} dict from all directories in the
    tracking database.  Used by index_file_list to skip files that have not
    changed since they were last indexed.
    """
    flat = {}
    try:
        db = load_tracking_database()
        for dir_entry in db.values():
            for fp, info in dir_entry.get('files', {}).items():
                flat[normalise_path(fp)] = info
    except Exception:
        pass  # Tracking DB unreadable — treat all files as new
    return flat


def index_file_list(file_paths: list, label: str = "",
                    stop_event=None, pause_event=None,
                    start_from: int = 0,
                    root_directory: str = "",
                    collection_resolver=None, indexer_user=None, purge_gate=None,
                    force: bool = False) -> dict:
    """
    Index a specific pre-built list of file paths.

    Email archive files (.mbox) are handled specially: they are routed to
    index_email_archive() which processes them message-by-message, providing
    per-message progress, near-instant stop response, and incremental indexing
    (only new/changed messages are indexed; removed ones are cleaned up).

    Thread safety: acquires _index_write_lock before touching ChromaDB so that
    concurrent callers (MCP tool calls + file watchdog daemon) are serialised
    and cannot interleave their delete+add sequences.  RLock allows the same
    thread to re-enter (e.g. email archive expansion calling back into this
    function) without deadlocking.

    Args:
        file_paths:          List of absolute file paths to index
        label:               Optional label for progress messages (e.g. directory name)
        stop_event:          threading.Event — if set, stop after current file/message
        pause_event:         threading.Event — if set, block until cleared
        start_from:          File index to resume from (skip already-indexed files)
        root_directory:      Top-level directory being indexed (used for provenance
                             metadata — directory_chain breadcrumbs).  If empty, the
                             parent directory of each file is used as a fallback.
        collection_resolver: Optional callable(filepath)->logical_collection_name
                             for v7.0.0 multi-user scoped indexing. None = personal
                             mode (all files go into the default 'documents' collection).
        indexer_user:        Optional user dict for ownership stamping (v7.0.0).
        purge_gate:          Optional callable(existing_metas)->bool to gate chunk
                             purges by ownership (v7.0.0). None = purge freely.
        force:               If True, bypass the mtime+size unchanged-skip guard and
                             always re-index every file in file_paths. Used by
                             reindex_file() so that an explicit "force re-index" call
                             can never silently produce 0 chunks because the file
                             hasn't changed on disk since the last index run.

    Returns dict with keys: processed, skipped, chunks, words, stopped_at
      stopped_at = 1-based index of next unprocessed file (0 if completed)
    """
    with _index_write_lock:
        return _index_file_list_impl(
            file_paths, label=label, stop_event=stop_event,
            pause_event=pause_event, start_from=start_from,
            root_directory=root_directory,
            collection_resolver=collection_resolver,
            indexer_user=indexer_user, purge_gate=purge_gate,
            force=force,
        )


def _index_file_list_impl(file_paths: list, label: str = "",
                          stop_event=None, pause_event=None,
                          start_from: int = 0,
                          root_directory: str = "",
                          collection_resolver=None, indexer_user=None,
                          purge_gate=None, force: bool = False) -> dict:
    """Internal implementation — called under _index_write_lock."""
    import time as _time
    client, embedding_func = get_chroma_client()

    # ── Collection helper (v7.0.0 scoped indexing) ────────────────────────────
    # When a collection_resolver is supplied (server/Business mode), each file
    # is routed to the collection the resolver returns for its path.  The
    # physical collection is created on first use and cached for the run.
    # When collection_resolver is None (personal/Home mode), every file lands
    # in the single default 'documents' collection — identical to v6 behaviour.
    _col_cache: dict = {}

    def _get_col_for_file(fp: str):
        """Return the ChromaDB collection object for fp, creating if needed."""
        if collection_resolver is None:
            # Personal mode: always the same default collection.
            if '__default__' not in _col_cache:
                _col_cache['__default__'] = create_or_get_collection(
                    client, embedding_func)
            return _col_cache['__default__']
        logical = collection_resolver(fp)
        phys    = chroma_collection_name(logical)
        if phys not in _col_cache:
            try:
                _col_cache[phys] = client.get_or_create_collection(
                    name=phys, embedding_function=embedding_func)
                print(f"   📂 Collection: {logical} → {phys}")
            except Exception as _ce:
                print(f"   ⚠️  Could not get/create collection {phys}: {_ce}"
                      f" — falling back to default")
                if '__default__' not in _col_cache:
                    _col_cache['__default__'] = create_or_get_collection(
                        client, embedding_func)
                return _col_cache['__default__']
        return _col_cache[phys]

    # ── Scope tagging (additive, SCOPE_SIMPLIFICATION_SPEC.md section 3.3b) ──
    # Tags every chunk's metadata with a "scope" field, alongside (not
    # instead of) the collection routing above. Personal mode (no
    # users.json) resolves to None and every chunk's scope is simply ''.
    _scope_resolver = build_scope_resolver()

    def _scope_for_file(fp: str) -> str:
        if _scope_resolver is None:
            return ''
        try:
            return _scope_resolver(fp)
        except Exception:
            return ''

    # Pre-warm the default collection in personal mode so the variable exists
    # for the stale-chunk delete below (which used the old module-level
    # `collection` variable).  In server mode each file resolves its own.
    collection = _get_col_for_file(file_paths[0]) if file_paths else create_or_get_collection(client, embedding_func)

    total     = len(file_paths)
    processed = skipped = total_chunks = total_words = 0
    stopped_at = 0

    # Track which files were successfully indexed in this run, so we can
    # write a tracking-DB baseline at the end.  Without this, individually
    # tracked files (added one-at-a-time, not via index_directory) would
    # never get an mtime baseline, and every Update would re-index them
    # even when unchanged.
    indexed_records = {}   # normalised_path -> {modified, modified_human, size}

    # Build flat tracking lookup once — used to skip unchanged files below
    _flat_tracking = _get_flat_file_tracking()

    prefix = f"[{label}] " if label else ""

    for i, filepath in enumerate(file_paths, 1):
        # Skip files already processed before a resume point
        if i <= start_from:
            continue

        # Pause: block here until unpaused
        if pause_event and pause_event.is_set():
            print(f"         ⏸  Paused…")
            while pause_event.is_set():
                _time.sleep(0.2)
                if stop_event and stop_event.is_set():
                    break
            if not (stop_event and stop_event.is_set()):
                print(f"         ▶  Resumed")

        # Stop: record position and exit cleanly
        if stop_event and stop_event.is_set():
            stopped_at = i
            print(f"\n⏹  Stopped at file {i}/{total} — "
                  f"run Resume to continue from here.")
            break

        filepath = normalise_path(filepath)
        ext      = Path(filepath).suffix.lower()
        progress = f"[{i}/{total}]"

        # ── Skip unchanged files (mtime + size match tracking DB) ───────────────
        # Bypassed when force=True — reindex_file() sets this so an explicit
        # "force re-index" call never silently produces 0 chunks just because
        # the file hasn't changed on disk since it was last indexed.
        if not force:
            try:
                _stat    = os.stat(filepath)
                _tracked = _flat_tracking.get(filepath)
                if (_tracked is not None
                        and abs(_tracked.get('modified', 0) - _stat.st_mtime) < 1.0
                        and _tracked.get('size') == _stat.st_size):
                    _rel = os.path.join(
                        os.path.basename(os.path.dirname(filepath)),
                        os.path.basename(filepath))
                    print(f"{prefix}{progress} ✓ {_rel}  (unchanged — skipping)")
                    skipped += 1
                    continue
            except OSError:
                pass  # File vanished between scan and index — let load_file handle it

        # ── Email archive — use per-message incremental indexer ────────────────
        if ext in EMAIL_ARCHIVE_EXTENSIONS:
            print(f"{prefix}{progress} 📬 {os.path.basename(filepath)}  "
                  f"[email archive — incremental]")
            arc_stats = index_email_archive(
                filepath,
                stop_event=stop_event,
                pause_event=pause_event,
                root_directory=root_directory,
            )
            processed    += arc_stats["processed"]
            skipped      += arc_stats["skipped"]
            total_chunks += arc_stats["chunks"]
            total_words  += arc_stats["words"]

            if arc_stats["stopped_at"]:
                # Archive was stopped mid-way — propagate stop to outer loop
                stopped_at = i
                break
            continue

        # ── All other file types — normal single-file loader ───────────────────
        file_data = load_file(filepath)
        if not file_data:
            _rel = os.path.join(
                os.path.basename(os.path.dirname(filepath)),
                os.path.basename(filepath))
            if is_cloud_only_placeholder(filepath):
                # Read was attempted (see load_file's "Downloading from
                # OneDrive" line above) but the file is STILL a cloud-only
                # placeholder afterward — hydration didn't complete. Distinct
                # from "empty, unreadable, or format not supported" so this
                # doesn't look like file corruption: check that OneDrive is
                # running, online, and not paused, or right-click the file/
                # folder in Explorer → "Always keep on this device".
                print(f"{prefix}{progress} WARNING: SKIPPED "
                      f"{_rel}"
                      f" (OneDrive/SharePoint file could not be downloaded — "
                      f"check OneDrive is running and online, or mark "
                      f"'Always keep on this device')")
            else:
                print(f"{prefix}{progress} WARNING: SKIPPED "
                      f"{_rel}"
                      f" (empty, unreadable, or format not supported)")
            # Even though we can't index this file, purge any stale chunks so
            # an empty overwrite doesn't leave old content in ChromaDB.
            try:
                _get_col_for_file(filepath).delete(where={"filepath": normalise_path(filepath)})
            except Exception:
                pass
            skipped += 1
            continue

        _rel = os.path.join(
            os.path.basename(os.path.dirname(filepath)),
            os.path.basename(filepath))
        print(f"{prefix}{progress} {_rel}  "
              f"({file_data['word_count']} words)")

        # Code/script files: store as ONE security-scan chunk — no splitting.
        # grep is the right tool for code; semantic chunking produces noise.
        _file_ext = file_data.get('extension', '')
        if _file_ext in CODE_SCAN_EXTENSIONS:
            chunks = [file_data['content']]
        else:
            chunks = chunk_document(file_data['content'])
        if not chunks:
            print(f"         ⚠️  Empty — skipping")
            # Purge stale chunks for the same reason as above.
            try:
                _get_col_for_file(filepath).delete(where={"filepath": normalise_path(filepath)})
            except Exception:
                pass
            skipped += 1
            continue

        # ── Rich provenance metadata ──────────────────────────────────────────
        prov = get_file_provenance(filepath, root_directory)
        chunks = prepend_source_headers(chunks, filepath,
                                        file_data['filename'],
                                        prov['file_modified'])

        ids = [f"{filepath}__chunk_{j}" for j in range(len(chunks))]
        metadatas = [build_rich_metadata(
            filepath=filepath,
            filename=file_data['filename'],
            chunk_idx=j,
            total_chunks=len(chunks),
            extension=file_data['extension'],
            root_directory=root_directory,
            doc_title=prov['doc_title'],
            document_id=prov['document_id'],
            file_modified=prov['file_modified'],
            file_size_bytes=prov['file_size_bytes'],
            scope=_scope_for_file(filepath),
        ) for j in range(len(chunks))]

        _file_col = _get_col_for_file(filepath)
        try:
            _file_col.delete(where={"filepath": filepath})
        except Exception:
            pass

        try:
            # Batch add — ChromaDB fails silently on >166 docs per call.
            _CHROMA_BATCH = 166
            _chunks_added = 0
            for _b_start in range(0, len(chunks), _CHROMA_BATCH):
                _b_ids  = ids[_b_start:_b_start + _CHROMA_BATCH]
                _b_docs = chunks[_b_start:_b_start + _CHROMA_BATCH]
                _b_meta = metadatas[_b_start:_b_start + _CHROMA_BATCH]
                _file_col.add(ids=_b_ids, documents=_b_docs, metadatas=_b_meta)
                _chunks_added += len(_b_ids)
            processed    += 1
            total_chunks += _chunks_added
            total_words  += file_data['word_count']
            print(f"         ✅ {_chunks_added} chunks added")

            # Capture mtime/size for tracking-DB baseline (written at end of run)
            try:
                _stat_after = os.stat(filepath)
                indexed_records[filepath] = {
                    'modified':       _stat_after.st_mtime,
                    'modified_human': datetime.fromtimestamp(
                        _stat_after.st_mtime).strftime('%Y-%m-%d %H:%M:%S'),
                    'size':           _stat_after.st_size,
                }
            except OSError:
                pass  # File vanished during indexing — skip baseline write
        except Exception as e:
            print(f"         ❌ Error: {e}")
            skipped += 1

    # ── Write tracking-DB baseline for newly indexed files ─────────────────
    # Group by parent directory to match the convention used by
    # index_directory and scan_directory_for_changes.  This ensures that
    # individually tracked files (e.g. a single Markdown user guide) get a
    # proper mtime baseline so future Update runs correctly skip them.
    if indexed_records:
        try:
            tracking_db = load_tracking_database()
            now_iso = datetime.now().isoformat()
            for fp, rec in indexed_records.items():
                dir_key = normalise_path(str(Path(fp).parent))
                if dir_key not in tracking_db:
                    tracking_db[dir_key] = {
                        'first_scan': now_iso,
                        'last_scan':  now_iso,
                        'files':      {},
                    }
                tracking_db[dir_key].setdefault('files', {})
                tracking_db[dir_key]['files'][fp] = rec
                tracking_db[dir_key]['last_scan'] = now_iso
            save_tracking_database(tracking_db)
        except Exception as _te:
            # Don't let a tracking-DB write failure break indexing — the
            # chunks are already in ChromaDB.  Just warn the user.
            print(f"   ⚠️  Tracking-DB baseline not written: {_te}")

    return {
        'processed':     processed,
        'skipped':       skipped,
        'chunks':        total_chunks,
        'chunks_added':  total_chunks,   # alias — GUI reads this name
        'words':         total_words,
        'stopped_at':    stopped_at,
    }


def index_email_archive(filepath: str,
                        stop_event=None,
                        pause_event=None,
                        root_directory: str = "") -> dict:
    """
    Incrementally index a multi-message email archive file.

    Supported archive types (routed here via index_file_list):
      .mbox   — Unix mbox format: Gmail Takeout, Thunderbird, Apple Mail
                export, iCloud Mail (via Apple Mail), Yahoo Mail (via tools)
      .rmail  — GNU Emacs RMAIL / Babyl format
      .babyl  — GNU Babyl (alternate extension for the same format)
      .mmdf   — MMDF format (legacy Unix / SCO mail servers)

    For folders of .eml files (Yahoo, Outlook drag-export, Windows Live Mail)
    use index_eml_folder() which wraps iter_eml_folder_emails() — these are
    handled separately because the "file" is a directory, not a single file.

    How incremental indexing works
    ───────────────────────────────
    Each message is identified by a stable UID derived from its Message-ID
    header (an RFC 5322 globally-unique string).  When a fallback is needed
    (message has no Message-ID) we hash From + Date + Subject instead.

    On every run we compare the set of UIDs in the archive against the set of
    UIDs already stored in ~/.rag_email_index.json for this file path:

      • NEW uid (in archive, not in index)    → index the message
      • REMOVED uid (in index, not in archive) → delete its chunks from ChromaDB
      • UNCHANGED uid (in both)               → skip entirely

    This means a 100,000-email archive that gains 50 new messages this week
    only processes those 50 — not the entire archive.

    Stop / pause
    ────────────
    The stop_event is checked after EVERY message so response is near-instant
    even for giant archives.  Pause works the same way.

    Returns dict with: processed, skipped, removed, chunks, words, stopped_at
      stopped_at = 1-based email index of next unprocessed message (0 = done)
    """
    import time as _time

    filepath_norm = normalise_path(filepath)
    ext           = Path(filepath).suffix.lower()
    fname         = Path(filepath).name

    client, embedding_func = get_chroma_client()
    collection             = create_or_get_collection(client, embedding_func)

    # ── Scope tagging (additive, SCOPE_SIMPLIFICATION_SPEC.md section 3.3b) ──
    _scope_resolver = build_scope_resolver()

    def _scope_for_file(fp: str) -> str:
        if _scope_resolver is None:
            return ''
        try:
            return _scope_resolver(fp)
        except Exception:
            return ''

    # ── Load existing email index for this file ────────────────────────────────
    email_db     = load_email_index()
    file_key     = filepath_norm
    known_uids   = set(email_db.get(file_key, {}).get("uids", []))
    new_uids     = set()      # UIDs seen in *this* run of the archive

    processed = skipped = removed = total_chunks = total_words = 0
    stopped_at = 0

    # ── Determine generator based on file type ─────────────────────────────────
    gen_map = {
        '.mbox':  iter_mbox_emails,    # Gmail Takeout, Thunderbird, Apple Mail, Yahoo
        '.rmail': iter_babyl_emails,   # GNU Emacs RMAIL
        '.babyl': iter_babyl_emails,   # GNU Babyl (alternate extension)
        '.mmdf':  iter_mmdf_emails,    # Legacy Unix MMDF
    }
    gen_fn = gen_map.get(ext)
    if gen_fn is None:
        print(f"⚠️  Unsupported archive type for incremental indexing: {ext}")
        return {"processed": 0, "skipped": 0, "removed": 0,
                "chunks": 0, "words": 0, "stopped_at": 0}
    email_gen = gen_fn(filepath)

    # ── Pass 1: iterate archive, index new messages, collect seen UIDs ─────────
    print(f"📬 Incremental email indexing: {fname}")

    for rec in email_gen:
        i     = rec["index"]
        total = rec["total"]
        uid   = rec["uid"]

        new_uids.add(uid)

        # ── Pause ──────────────────────────────────────────────────────────────
        if pause_event and pause_event.is_set():
            print(f"         ⏸  Paused…")
            while pause_event.is_set():
                _time.sleep(0.2)
                if stop_event and stop_event.is_set():
                    break
            if not (stop_event and stop_event.is_set()):
                print(f"         ▶  Resumed")

        # ── Stop ───────────────────────────────────────────────────────────────
        if stop_event and stop_event.is_set():
            stopped_at = i
            print(f"\n⏹  Stopped at email {i}/{total} — "
                  f"run Resume to continue from here.")
            break

        # ── Already indexed? ───────────────────────────────────────────────────
        if uid in known_uids:
            skipped += 1
            continue

        # ── New message — index it ─────────────────────────────────────────────
        text  = rec["text"]
        words = len(text.split())

        print(f"   [{i}/{total}] NEW  {rec['subject'][:60]}  ({words} words)")

        chunks = chunk_document(text)
        if not chunks:
            skipped += 1
            continue

        # ── Rich provenance metadata (email) ──────────────────────────────────
        # For emails the "file_modified" is the archive mtime and document_id
        # is per-archive (not per-message), but parent_directory and
        # directory_chain still provide useful scoping.
        prov = get_file_provenance(filepath_norm, root_directory)
        chunks = prepend_source_headers(chunks, filepath_norm, fname,
                                        prov['file_modified'])

        # Use uid-based chunk IDs so they are stable across re-runs
        ids       = [f"{filepath_norm}__email_{uid}__chunk_{j}"
                     for j in range(len(chunks))]
        metadatas = [build_rich_metadata(
            filepath=filepath_norm,
            filename=fname,
            chunk_idx=j,
            total_chunks=len(chunks),
            extension=ext,
            root_directory=root_directory,
            doc_title=prov['doc_title'],
            document_id=prov['document_id'],
            file_modified=prov['file_modified'],
            file_size_bytes=prov['file_size_bytes'],
            scope=_scope_for_file(filepath_norm),
            extra={"email_uid": uid},
        ) for j in range(len(chunks))]

        try:
            collection.add(ids=ids, documents=chunks, metadatas=metadatas)
            processed    += 1
            total_chunks += len(chunks)
            total_words  += words
            print(f"         ✅ {len(chunks)} chunks added")
        except Exception as e:
            print(f"         ❌ Error: {e}")
            skipped += 1

    # ── Pass 2: remove deleted messages (only when not stopped mid-way) ────────
    if not stopped_at:
        deleted_uids = known_uids - new_uids
        if deleted_uids:
            print(f"\n🗑  Removing {len(deleted_uids)} deleted email(s) from index…")
            for uid in deleted_uids:
                try:
                    collection.delete(where={"email_uid": uid})
                    removed += 1
                except Exception as e:
                    print(f"   ⚠️  Could not remove uid {uid[:8]}…: {e}")

        # ── Persist updated email index ────────────────────────────────────────
        merged_uids = (known_uids | new_uids) - (known_uids - new_uids)
        email_db[file_key] = {
            "uids":       list(merged_uids),
            "last_indexed": datetime.now().isoformat(),
            "message_count": len(merged_uids),
        }
        save_email_index(email_db)

        print(f"\n   📬 Email index: {len(merged_uids):,} messages tracked, "
              f"{processed} new, {removed} removed, {skipped} unchanged")
    else:
        # Partial run — persist only the UIDs we successfully processed so far
        merged_uids = known_uids | new_uids
        email_db[file_key] = {
            "uids":       list(merged_uids),
            "last_indexed": datetime.now().isoformat(),
            "message_count": len(merged_uids),
        }
        save_email_index(email_db)

    return {
        "processed":  processed,
        "skipped":    skipped,
        "removed":    removed,
        "chunks":     total_chunks,
        "words":      total_words,
        "stopped_at": stopped_at,
    }


def index_directory(directory: str, recursive: bool = True, quiet: bool = False,
                    collection_resolver=None, indexer_user=None, purge_gate=None,
                    track: bool = True, stop_event=None, progress_callback=None):
    """
    Index all files in a directory

    Args:
        directory: Path to directory to index
        recursive: Whether to search subdirectories
        quiet: Whether to suppress verbose output
        collection_resolver: Optional callable(filepath)->logical_collection_name
            for v7.0.0 multi-user scoped indexing. None = personal mode (default
            'documents' collection).
        indexer_user: Optional user dict for ownership stamping (v7.0.0).
        purge_gate: Optional callable(existing_metas)->bool to gate chunk purges
            by ownership (v7.0.0). None = purge all stale chunks freely.
        stop_event: Optional threading.Event — when set, finish the current
            file, then stop (checked at the top of the per-file loop and
            inside the per-file batch-add loop). R-069.
        progress_callback: Optional callable(i, total, filepath) invoked per
            file before it is processed (lets callers surface live progress).
            R-069.
    """
    if not quiet:
        print(f"\n{'='*60}")
        print(f"🔍 INDEXING DIRECTORY")
        print(f"{'='*60}")
        print(f"📁 Path: {directory}")
        print(f"🔄 Recursive: {recursive}")
        print(f"{'='*60}\n")
    
    if not os.path.exists(directory):
        print(f"❌ Directory not found: {directory}")
        return

    # Initialize database
    client, embedding_func = get_chroma_client()

    # ── Collection helper (v7.0.0 scoped indexing) ────────────────────────────
    # When collection_resolver is supplied route each file to its scope;
    # otherwise fall back to the single default 'documents' collection.
    _col_cache_d: dict = {}

    def _get_col_d(fp: str):
        if collection_resolver is None:
            if '__default__' not in _col_cache_d:
                _col_cache_d['__default__'] = create_or_get_collection(
                    client, embedding_func)
            return _col_cache_d['__default__']
        logical = collection_resolver(fp)
        phys    = chroma_collection_name(logical)
        if phys not in _col_cache_d:
            try:
                _col_cache_d[phys] = client.get_or_create_collection(
                    name=phys, embedding_function=embedding_func)
                print(f"   📂 Collection: {logical} → {phys}")
            except Exception as _ce:
                print(f"   ⚠️  Could not get/create collection {phys}: {_ce}"
                      f" — falling back to default")
                if '__default__' not in _col_cache_d:
                    _col_cache_d['__default__'] = create_or_get_collection(
                        client, embedding_func)
                return _col_cache_d['__default__']
        return _col_cache_d[phys]

    # Convenience alias used below — same as before for personal mode.
    collection = _get_col_d

    # ── Scope tagging (additive, SCOPE_SIMPLIFICATION_SPEC.md section 3.3b) ──
    _scope_resolver_d = build_scope_resolver()

    def _scope_for_file_d(fp: str) -> str:
        if _scope_resolver_d is None:
            return ''
        try:
            return _scope_resolver_d(fp)
        except Exception:
            return ''

    # Find all files — skip binaries, executables and known-useless dirs
    all_files = []
    if recursive:
        for root, dirs, files in os.walk(directory):
            dirs[:] = [d for d in dirs
                       if not d.startswith('.')
                       and d not in SKIP_DIRECTORIES]
            for file in files:
                if not file.startswith('.'):
                    ext = os.path.splitext(file)[1].lower()
                    if ext not in SKIP_EXTENSIONS and not is_backup_filename(file):
                        all_files.append(normalise_path(os.path.join(root, file)))
    else:
        for f in os.listdir(directory):
            if not f.startswith('.'):
                ext = os.path.splitext(f)[1].lower()
                if ext not in SKIP_EXTENSIONS and not is_backup_filename(f):
                    fp = normalise_path(os.path.join(directory, f))
                    if os.path.isfile(fp):
                        all_files.append(fp)
    
    print(f"📊 Found {len(all_files)} files\n")
    
    # Process each file
    total_chunks = 0
    processed_files = 0
    skipped_files = 0
    total_words = 0
    
    _stopped_d = False
    for i, filepath in enumerate(all_files, 1):
        # R-069: cooperative stop — finish the current file, then stop.
        # Checked at the top of the per-file loop so the in-progress file
        # always completes.
        if stop_event and stop_event.is_set():
            _stopped_d = True
            print(f"\n⏹  Stopped by user at file {i}/{len(all_files)} — "
                  f"{processed_files} file(s) indexed, "
                  f"{skipped_files} skipped.\n")
            break
        if progress_callback:
            try:
                progress_callback(i, len(all_files), filepath)
            except Exception:
                pass
        # Progress indicator
        progress = f"[{i}/{len(all_files)}]"
        
        # Load file
        file_data = load_file(filepath)
        if not file_data:
            skipped_files += 1
            continue
        
        print(f"{progress} Processing: {filepath}")
        print(f"         Size: {file_data['word_count']} words")
        
        # Code/script files: store as ONE security-scan chunk — no splitting.
        # grep is the right tool for code; semantic chunking produces noise.
        # (Mirrors the same fix applied to index_file_list() — index_directory()
        # is a separate code path used by some GUI workflows and had not
        # received the fix, causing code files to still be word-chunked even
        # though load_file() already capped them to 500 lines.)
        _file_ext_d = file_data.get('extension', '')
        if _file_ext_d in CODE_SCAN_EXTENSIONS:
            chunks = [file_data['content']]
        else:
            chunks = chunk_document(file_data['content'])
        
        if len(chunks) == 0:
            print(f"         ⚠️  Empty file, skipping\n")
            skipped_files += 1
            continue
        
        # ── Rich provenance metadata ──────────────────────────────────────────
        prov = get_file_provenance(filepath, directory)
        chunks = prepend_source_headers(chunks, filepath,
                                        file_data['filename'],
                                        prov['file_modified'])

        # Prepare for database
        ids = [f"{filepath}__chunk_{j}" for j in range(len(chunks))]
        metadatas = [build_rich_metadata(
            filepath=filepath,
            filename=file_data['filename'],
            chunk_idx=j,
            total_chunks=len(chunks),
            extension=file_data['extension'],
            root_directory=directory,
            doc_title=prov['doc_title'],
            document_id=prov['document_id'],
            file_modified=prov['file_modified'],
            file_size_bytes=prov['file_size_bytes'],
            scope=_scope_for_file_d(filepath),
        ) for j in range(len(chunks))]
        
        # Remove any existing chunks for this file before re-adding
        # This prevents ghost chunks from shorter re-processed files and
        # duplicate accumulation from repeated indexing of the same directory
        _file_col_d = _get_col_d(filepath)
        try:
            _file_col_d.delete(where={"filepath": filepath})
        except Exception:
            pass  # Collection may not have this file yet — that's fine

        # Add to database
        try:
            # Batch add — ChromaDB silently fails on >166 docs per call.
            # (Mirrors the same fix applied to index_file_list().)
            _CHROMA_BATCH_D = 166
            _chunks_added_d = 0
            for _bd_start in range(0, len(chunks), _CHROMA_BATCH_D):
                # R-069: also check inside the batch-add loop so a huge
                # file stops adding batches promptly; the file is then
                # treated as finished and the per-file loop exits.
                if stop_event and stop_event.is_set():
                    _stopped_d = True
                    print(f"         \u23f9  Stop requested \u2014 finishing current file, then stopping")
                    break
                _bd_ids  = ids[_bd_start:_bd_start + _CHROMA_BATCH_D]
                _bd_docs = chunks[_bd_start:_bd_start + _CHROMA_BATCH_D]
                _bd_meta = metadatas[_bd_start:_bd_start + _CHROMA_BATCH_D]
                _file_col_d.add(ids=_bd_ids, documents=_bd_docs, metadatas=_bd_meta)
                _chunks_added_d += len(_bd_ids)

            processed_files += 1
            total_chunks += _chunks_added_d
            total_words += file_data['word_count']
            if not quiet:
                print(f"         ✅ Added {_chunks_added_d} chunks\n")
            
        except Exception as e:
            print(f"         ❌ Error adding to database: {e}\n")
            skipped_files += 1

        # R-069: batch-add loop asked to stop -- the current file is
        # finished; don't start the next one.
        if _stopped_d:
            break

    # Summary
    if not quiet:
        print(f"\n{'='*60}")
        print(f"✨ INDEXING COMPLETE")
        print(f"{'='*60}")
        print(f"📊 Files processed: {processed_files}")
        print(f"📊 Files skipped: {skipped_files}")
        print(f"📊 Total chunks: {total_chunks}")
        print(f"📊 Total words: {total_words:,}")
        print(f"💾 Database: {CHROMA_DB_PATH}")
        print(f"{'='*60}\n")
    
    # Automatically scan after indexing to establish tracking baseline
    if not quiet:
        print("🔍 Setting up file tracking...\n")
    
    try:
        result = scan_directory_for_changes(directory, recursive)
        if result:
            results_scan, tracking_db, dir_key = result

            # Populate the file-timestamp baseline so Update All correctly
            # treats all just-indexed files as UNCHANGED on the next run,
            # and only re-indexes genuinely new or modified files.
            tracking_db[dir_key]['files'] = {}
            for file_info in results_scan['all_files']:
                tracking_db[dir_key]['files'][normalise_path(file_info['path'])] = {
                    'modified':       file_info['modified'],
                    'modified_human': file_info['modified_human'],
                    'size':           file_info['size'],
                }
            tracking_db[dir_key]['last_scan'] = results_scan['scan_time']

            if save_tracking_database(tracking_db):
                if not quiet:
                    print(f"✅ File tracking enabled for this directory")
                    print(f"   Use 'rag update {directory}' to keep index current\n")

                # Add to auto-update list (only if tracking is enabled)
                is_new = False
                if track:
                    is_new = add_to_auto_update_list(directory)

                # R-086 (2026-10-09): a str is a WARNING (R-070 overlap or a
                # case-variant replaced) — it used to be treated as plain
                # success and the text was never shown.
                if isinstance(is_new, str):
                    print(f"⚠️  {is_new}")
                if is_new and not quiet:
                    print(f"✅ Added to auto-update list")

                    # Show script location
                    if sys.platform == 'win32':
                        script_path = Path.home() / 'AI-Prowler' / 'rag_auto_update.bat'
                    else:
                        script_path = Path.home() / 'AI-Prowler' / 'rag_auto_update.sh'

                    if script_path.exists():
                        print(f"📝 Auto-update script regenerated: {script_path}")
                    print()
            else:
                if not quiet:
                    print(f"⚠️  Could not enable file tracking\n")
    except Exception as e:
        if not quiet:
            print(f"⚠️  File tracking setup failed: {e}\n")

# ═══════════════════════════════════════════════════════════
# RETRIEVAL
# ═══════════════════════════════════════════════════════════

def search_documents(query: str, n_results: int = 3,
                     collection_names: "list | None" = None) -> List[Dict]:
    """
    Search for relevant document chunks.

    Args:
        query:            Search query string.
        n_results:        Number of results to return (per collection in
                          multi-collection mode; deduplicated and re-ranked
                          before returning).
        collection_names: Optional list of LOGICAL collection names to search
                          (v7.0.0 server-mode scoping). Each name is converted
                          to a physical ChromaDB name via chroma_collection_name().
                          None / empty list = personal mode: search the single
                          default 'documents' collection (original behaviour).

    Returns:
        List of matching chunks with metadata, sorted by similarity descending.
    """
    client, embedding_func = get_chroma_client()

    # ── Resolve the list of collections to query ──────────────────────────────
    if collection_names:
        # Server mode: query each allowed collection and merge results.
        collections = []
        for logical in collection_names:
            phys = chroma_collection_name(logical)
            try:
                col = client.get_collection(
                    name=phys, embedding_function=embedding_func)
                if col.count() > 0:
                    collections.append(col)
            except Exception:
                pass  # Collection doesn't exist yet — skip silently
        if not collections:
            return []
    else:
        # Personal mode: single 'documents' collection — original behaviour.
        try:
            col = client.get_or_create_collection(
                name=COLLECTION_NAME, embedding_function=embedding_func)
        except Exception:
            print("❌ No indexed documents found. Run 'index' command first.")
            return []
        if col.count() == 0:
            print("❌ No indexed documents found. Run 'index' command first.")
            return []
        collections = [col]

    # ── Query each collection and merge ───────────────────────────────────────
    all_chunks = []
    seen_ids   = set()   # deduplicate by chunk id across collections

    for col in collections:
        try:
            # Cap n_results to what's actually in this collection to avoid
            # ChromaDB raising "n_results > collection size" errors.
            safe_n = min(n_results, col.count())
            if safe_n == 0:
                continue
            results = col.query(
                query_texts=[query],
                n_results=safe_n,
            )
        except Exception:
            continue

        for i in range(len(results['documents'][0])):
            chunk_id = (results.get('ids') or [[]])[0][i] if results.get('ids') else None
            if chunk_id and chunk_id in seen_ids:
                continue
            if chunk_id:
                seen_ids.add(chunk_id)
            dist = results['distances'][0][i]
            all_chunks.append({
                'content':    results['documents'][0][i],
                'metadata':   results['metadatas'][0][i],
                'distance':   dist,
                'similarity': 1.0 - dist,
            })

    # Sort by similarity descending and return the top n_results overall.
    all_chunks.sort(key=lambda c: c['similarity'], reverse=True)
    return all_chunks[:n_results]

# ═══════════════════════════════════════════════════════════
# LLM QUERY
# ═══════════════════════════════════════════════════════════

def check_ollama_available() -> bool:
    """Check if Ollama is running"""
    try:
        response = requests.get(f"{OLLAMA_URL}/api/tags", timeout=20)
        return response.status_code == 200
    except:
        return False


def is_model_loaded(num_ctx: int = None) -> bool:
    """
    Check /api/ps to see if the model is already loaded in Ollama RAM at the
    correct num_ctx.  If it is, prewarm_ollama() can skip entirely — sending
    a prewarm request when Ollama is already busy (e.g. the user clicked Ask
    Question right after changing chunks) blocks the real query for minutes.

    Returns True if model is loaded AND (num_ctx matches or num_ctx is None).
    """
    try:
        ctx    = num_ctx if num_ctx is not None else get_model_num_ctx(OLLAMA_MODEL)
        resp   = requests.get(f"{OLLAMA_URL}/api/ps", timeout=5)
        if resp.status_code != 200:
            return False
        models = resp.json().get('models', [])
        for m in models:
            name = m.get('name', '') or m.get('model', '')
            # Strip tag for fuzzy match (llama3.2:1b == llama3.2:1b)
            if OLLAMA_MODEL.split(':')[0] in name:
                loaded_ctx = (m.get('model_info', {})
                              .get('llama.context_length')
                              or m.get('details', {}).get('context_length')
                              or ctx)   # fallback: assume match
                if int(loaded_ctx) >= ctx:
                    print(f"✅ is_model_loaded: {name} already in RAM "
                          f"(ctx={loaded_ctx} >= needed={ctx}) — skipping prewarm")
                    return True
        return False
    except Exception as e:
        print(f"⚠️  is_model_loaded check failed: {e}")
        return False

def prewarm_ollama(num_ctx: int = None) -> bool:
    """
    Load the current model into Ollama's memory without generating any output.

    Sends an empty prompt with num_predict=0 so Ollama loads model weights into
    RAM/VRAM immediately and holds them for 30 minutes (keep_alive=30m).

    CRITICAL: num_ctx here MUST match every subsequent query_ollama() call.
    If they differ Ollama silently reloads the model, adding 5-8 min latency.

    Args:
        num_ctx: Context window size to load the model with.  Pass the value
                 returned by safe_num_ctx_for_prompt() when the user has chosen
                 a large chunk count (10, 15, 20) so the model is pre-loaded
                 at the right size.  If None, uses the model's default.

    Returns True if loaded successfully, False otherwise.
    """
    if not check_ollama_available():
        return False
    try:
        ctx = num_ctx if num_ctx is not None else get_model_num_ctx(OLLAMA_MODEL)
        # Skip the blocking /api/generate call if model is already in RAM at
        # the right ctx.  This prevents the prewarm from queueing ahead of a
        # real query in Ollama and causing a multi-minute wait.
        if is_model_loaded(ctx):
            return True
        print(f"⚡ prewarm_ollama: loading {OLLAMA_MODEL}  num_ctx={ctx}  gpu={GPU_LAYERS}")
        resp = requests.post(
            f"{OLLAMA_URL}/api/generate",
            json={
                'model':      OLLAMA_MODEL,
                'prompt':     '',
                'stream':     False,
                'keep_alive': '30m',
                'options': {
                    'num_predict': 0,
                    'num_ctx':     ctx,   # ← must match every query call
                    'num_gpu':     GPU_LAYERS,
                }
            },
            timeout=120
        )
        if resp.status_code == 200:
            print(f"✅ prewarm_ollama: ready  (model={OLLAMA_MODEL}  num_ctx={ctx})")
            # Check whether Ollama actually loaded onto GPU or silently fell
            # back to CPU (e.g. old Ollama build on a new GPU architecture).
            try:
                ps = requests.get(f"{OLLAMA_URL}/api/ps", timeout=5).json()
                models = ps.get('models', [])
                if models:
                    size_vram  = models[0].get('size_vram', 0)
                    size_total = models[0].get('size', 1)
                    if size_vram == 0:
                        print(f"⚠️  prewarm_ollama: model loaded but running on CPU only")
                        print(f"   → Check GPU layers setting or update Ollama if GPU is new")
                    else:
                        pct     = round(size_vram / size_total * 100)
                        vram_gb = round(size_vram / 1024**3, 1)
                        print(f"⚡ prewarm_ollama: {pct}% of model in VRAM ({vram_gb} GB)")
            except Exception:
                pass  # /api/ps check is informational only
            return True
        print(f"⚠️  prewarm_ollama: HTTP {resp.status_code}")
        return False
    except Exception as e:
        print(f"⚠️  prewarm_ollama failed: {e}")
        return False


def prewarm_embeddings() -> bool:
    """
    Load the sentence-transformer embedding model into memory.

    Calls get_chroma_client() which triggers the one-time load of
    all-MiniLM-L6-v2 and caches the result. After this returns, all
    subsequent calls to get_chroma_client() (searches, indexing, stats)
    return instantly from cache with no model loading overhead.

    Returns True on success, False if loading failed.
    Safe to call from a background thread at any time.
    """
    try:
        get_chroma_client()
        return True
    except Exception:
        return False


def invalidate_chroma_cache():
    """
    Clear the cached ChromaDB client and embedding model.

    Call this when EMBEDDING_MODEL changes so the next get_chroma_client()
    call reloads with the new model instead of using the stale cached one.

    File-handle safety (ChromaDB 1.5.x Rust core):
    ------------------------------------------------
    PersistentClient holds SQLite WAL and HNSW index file handles inside its
    Rust segment manager. Simply setting the Python variable to None is not
    enough — the Rust runtime only releases those handles when the object is
    garbage-collected, which under heavy test load (1,400+ tests, each with
    their own client) can lag far behind object creation and exhaust the OS
    file-handle limit (Errno 24 "Too many open files").

    To release handles promptly we:
      1. Call client.clear_system_cache() if available (ChromaDB 1.0+) — this
         flushes and closes the Rust-side segment manager.
      2. Explicitly delete the Python reference and run gc.collect() to
         trigger immediate Rust-side finalisation rather than waiting for the
         cyclic GC to get around to it.
    """
    import gc as _gc
    global _chroma_client_cache, _embedding_func_cache
    client = _chroma_client_cache
    _chroma_client_cache = None
    _embedding_func_cache = None
    if client is not None:
        # Flush and close the Rust segment manager's file handles.
        # clear_system_cache() is the supported hook in ChromaDB 1.x for
        # releasing in-process state without destroying on-disk data.
        # Fall back silently if the method is absent (older SDK builds).
        try:
            if hasattr(client, "clear_system_cache"):
                client.clear_system_cache()
        except Exception:
            pass
        # Drop the reference and force GC to reclaim the Rust object now
        # rather than waiting for the next GC cycle.
        del client
        _gc.collect()

def query_ollama(prompt: str, max_tokens: int = 2000, images_b64: list = None) -> str:
    """
    Send prompt to Ollama and stream tokens back in real time.

    Key design points
    -----------------
    * stream=True  — tokens appear word-by-word in the GUI instead of waiting
                     for the full response (eliminates the "frozen" feeling).
    * num_ctx      — calculated by safe_num_ctx_for_prompt() so the context
                     window is always large enough for the assembled prompt.
                     When the value equals get_model_num_ctx() the model was
                     already loaded at this size by prewarm_ollama() and Ollama
                     serves the query instantly from RAM.  When it is larger
                     (high chunk count), rag_query() re-prewarmed the model
                     first, so again no surprise reload mid-query.
    """
    import json as _json
    start_time    = time.time()
    QUERY_TIMEOUT = 300   # 5-minute hard cap

    num_ctx      = safe_num_ctx_for_prompt(prompt, max_tokens, OLLAMA_MODEL)
    prompt_words = len(prompt.split())
    prompt_toks  = int(prompt_words * 2.0)  # calibrated: actual ~1.94 t/w
    headroom     = num_ctx - prompt_toks - max_tokens

    if DEBUG_OUTPUT:
        print(f"\n🔬 DEBUG — query_ollama()")
        print(f"   Model    : {OLLAMA_MODEL}")
        print(f"   num_ctx  : {num_ctx}  (headroom ~{headroom} tokens)")
        print(f"   Prompt   : ~{prompt_words} words / ~{prompt_toks} tokens")
        print(f"   Response : up to {max_tokens} tokens")
        print(f"   Stream   : True")

    payload = {
        'model':      OLLAMA_MODEL,
        'prompt':     prompt,
        'stream':     True,
        'keep_alive': '30m',
        'options': {
            'num_predict': max_tokens,
            'num_ctx':     num_ctx,
            'temperature': 0.3,
            'num_gpu':     GPU_LAYERS,
        }
    }
    # Vision: attach base64 images if provided (requires a vision model like llava)
    if images_b64:
        payload['images'] = images_b64

    if DEBUG_OUTPUT:
        # ── Print exact DOS test command with full real payload ─────────────
        import json as _json_debug, os as _os_debug, tempfile as _tmp_debug
        _debug_payload = {
            'model':      OLLAMA_MODEL,
            'prompt':     prompt,
            'stream':     False,
            'keep_alive': '30m',
            'options': {
                'num_predict': max_tokens,
                'num_ctx':     num_ctx,
                'temperature': 0.3,
                'num_gpu':     GPU_LAYERS,
            }
        }
        _debug_file = _os_debug.path.join(_tmp_debug.gettempdir(), 'ai_prowler_query.json')
        with open(_debug_file, 'w', encoding='utf-8') as _f:
            _json_debug.dump(_debug_payload, _f, ensure_ascii=False, indent=2)
        print(f"\n{'='*60}")
        print(f"🖥️  EXACT DOS TEST COMMAND (full real prompt + options):")
        print(f"   Payload saved to: {_debug_file}")
        print(f"   Paste these 2 lines into a CMD window:")
        print(f"   ─────────────────────────────────────────────────────")
        print(f"   set OLLAMA_FILE={_debug_file}")
        print(f"   curl -s -X POST {OLLAMA_URL}/api/generate -H \"Content-Type: application/json\" --data-binary @%OLLAMA_FILE%")
        print(f"   ─────────────────────────────────────────────────────")
        print(f"   (stream:false so curl prints the complete answer at once)")
        print(f"{'='*60}\n")

    if GUI_MODE:
        # Stream tokens straight to ScrolledText via TextRedirector (sys.stdout)
        result = {'error': None, 'text': '', 'stopped': False}
        
        # Capture the current stdout (which should be TextRedirector)
        # BEFORE starting the thread, so the thread uses the correct stdout
        current_stdout = sys.stdout

        def _stream():
            try:
                t_conn = time.time()
                with requests.post(
                    f"{OLLAMA_URL}/api/generate",
                    json=payload, stream=True, timeout=QUERY_TIMEOUT
                ) as resp:
                    conn_ms   = int((time.time() - t_conn) * 1000)
                    first_tok = True
                    for raw in resp.iter_lines():
                        if not raw:
                            continue
                        try:
                            chunk = _json.loads(raw)
                        except Exception:
                            continue
                        tok = chunk.get('response', '')
                        # Stop button pressed — exit stream immediately
                        if QUERY_STOP:
                            result['stopped'] = True
                            break
                        if tok:
                            if first_tok:
                                ttft = int((time.time() - start_time) * 1000)
                                if DEBUG_OUTPUT:
                                    current_stdout.write(f"\n🔬 DEBUG — HTTP connected {conn_ms}ms  "
                                          f"first-token {ttft}ms\n")
                                    current_stdout.flush()
                                first_tok = False
                            result['text'] += tok
                            # Use the captured stdout explicitly
                            current_stdout.write(tok)
                            current_stdout.flush()
                        if chunk.get('done', False):
                            break
            except Exception as exc:
                result['error'] = exc

        t = threading.Thread(target=_stream, daemon=True)
        t.start()
        t.join(timeout=QUERY_TIMEOUT + 10)

        elapsed = time.time() - start_time
        m, s    = divmod(int(elapsed), 60)
        ts      = f"{m}m {s:02d}s" if m else f"{elapsed:.1f}s"

        if result['error']:
            exc = result['error']
            if DEBUG_OUTPUT:
                print(f"\n🔬 DEBUG — FAILED after {ts}: {exc}")
            if isinstance(exc, requests.exceptions.Timeout):
                return (f"\n\n❌ Timed out after {ts}.\n"
                        f"Try fewer Context Chunks in the GUI (current: high count).")
            if isinstance(exc, requests.exceptions.ConnectionError):
                return "\n\n❌ Cannot connect to Ollama. Is it running? (Try: ollama serve)"
            return f"\n\n❌ Error: {exc}"

        if DEBUG_OUTPUT:
            print(f"\n\n🔬 DEBUG — total query_ollama: {ts}")
        return result['text']

    elif _MCP_MODE:
        # MCP / headless mode — no spinner, no token printing.
        # Just accumulate the response and return it cleanly so
        # _capture_stdout() in the MCP query tool gets a clean string.
        full = ''
        try:
            with requests.post(
                f"{OLLAMA_URL}/api/generate",
                json=payload, stream=True, timeout=QUERY_TIMEOUT
            ) as resp:
                for raw in resp.iter_lines():
                    if not raw:
                        continue
                    try:
                        chunk = _json.loads(raw)
                    except Exception:
                        continue
                    tok = chunk.get('response', '')
                    if QUERY_STOP:
                        break
                    if tok:
                        full += tok
                    if chunk.get('done', False):
                        break
            return full
        except requests.exceptions.Timeout:
            return (f"\n\n❌ Timed out after {int(time.time()-start_time)}s.\n"
                    f"Try fewer Context Chunks in Settings.")
        except requests.exceptions.ConnectionError:
            return "\n\n❌ Cannot connect to Ollama. Is it running? (Try: ollama serve)"
        except Exception as e:
            return f"\n\n❌ Error: {e}"

    else:
        # Terminal: spinner until first token, then print tokens live
        stop_spin = threading.Event()
        chars     = ['⠋','⠙','⠹','⠸','⠼','⠴','⠦','⠧','⠇','⠏']

        def _spin():
            i, t0 = 0, time.time()
            while not stop_spin.is_set():
                e = time.time() - t0
                m, s = divmod(int(e), 60)
                ts = f"{m}m {s:02d}s" if m else f"{s}s"
                print(f"\r   {chars[i%len(chars)]} Waiting… ({ts})",
                      end='', flush=True)
                i += 1
                time.sleep(0.1)

        spin = threading.Thread(target=_spin, daemon=True)
        spin.start()
        full = ''
        try:
            with requests.post(
                f"{OLLAMA_URL}/api/generate",
                json=payload, stream=True, timeout=QUERY_TIMEOUT
            ) as resp:
                first = True
                for raw in resp.iter_lines():
                    if not raw:
                        continue
                    try:
                        chunk = _json.loads(raw)
                    except Exception:
                        continue
                    tok = chunk.get('response', '')
                    if QUERY_STOP:
                        break
                    if tok:
                        if first:
                            stop_spin.set(); spin.join(timeout=0.5)
                            ttft = int((time.time() - start_time) * 1000)
                            print(f"\r   ✅ First token in {ttft}ms:\n")
                            first = False
                        full += tok
                        print(tok, end='', flush=True)
                    if chunk.get('done', False):
                        break
            stop_spin.set()
            elapsed = time.time() - start_time
            m, s = divmod(int(elapsed), 60)
            if DEBUG_OUTPUT:
                print(f"\n\n🔬 DEBUG — total: {f'{m}m {s:02d}s' if m else f'{elapsed:.1f}s'}")
            return full
        except requests.exceptions.Timeout:
            stop_spin.set()
            print(f"\r   ❌ Timeout after {int(time.time()-start_time)}s")
            return "Error: Timed out."
        except requests.exceptions.ConnectionError:
            stop_spin.set()
            print("\r   ❌ Connection failed")
            return "Error: Cannot connect to Ollama. (Try: ollama serve)"
        except Exception as e:
            stop_spin.set()
            print(f"\r   ❌ {e}")
            return f"Error: {e}"


def rag_query(question: str, n_contexts: int = None, verbose: bool = True, images_b64: list = None):
    """
    Perform RAG query: search + LLM

    Output is controlled by the SHOW_SOURCES global (saved in config):
      SHOW_SOURCES=False  — prints only the AI answer (default, clean GUI mode)
      SHOW_SOURCES=True   — prints full details: headers, chunk list, source
                            citations, timing (useful for CLI / debugging)

    Args:
        question: Question to ask
        n_contexts: Number of context chunks to retrieve (None = auto-calculate)
        verbose: Whether to print chunk previews (only used when SHOW_SOURCES=True)
    """
    total_start = time.time()

    # Auto-calculate optimal chunks if not specified
    if n_contexts is None:
        n_contexts = calculate_optimal_chunks(OLLAMA_MODEL)

    # ── Phase timing header ────────────────────────────────────────────────
    default_ctx = get_model_num_ctx(OLLAMA_MODEL)
    if DEBUG_OUTPUT:
        print(f"\n{'='*55}")
        print(f"⏱  RAG QUERY TIMING DEBUG")
        print(f"   Model       : {OLLAMA_MODEL}")
        print(f"   Chunks      : {n_contexts}  (~{n_contexts*750} tokens of context)")
        print(f"   Default ctx : {default_ctx} tokens")
        print(f"{'='*55}")

    if SHOW_SOURCES:
        print(f"\n{'='*60}")
        print(f"🔍 AI PROWLER QUERY")
        print(f"{'='*60}")
        print(f"❓ Question: {question}")
        print(f"🤖 Model: {OLLAMA_MODEL}")
        print(f"📚 Context chunks: {n_contexts}")
        print(f"{'='*60}\n")

    # Check Ollama
    if not check_ollama_available():
        print("⚠️  WARNING: Cannot connect to Ollama")
        print("   Make sure Ollama is running: ollama serve")
        print("   Or check if model is loaded: ollama list\n")

    # Phase 1: Vector search
    if SHOW_SOURCES:
        print(f"🔍 Searching for relevant context...")
    search_start = time.time()
    chunks = search_documents(question, n_results=n_contexts)
    search_time = time.time() - search_start
    if DEBUG_OUTPUT:
        print(f"⏱  [Phase 1] Vector search  : {search_time:.2f}s  ({len(chunks)} chunks found)")

    if not chunks:
        print("❌ No documents found. Index some documents first.")
        print("   Run: python rag_preprocessor.py index <directory>")
        return

    if SHOW_SOURCES:
        print(f"   ✅ Search complete! (took {search_time:.2f}s)\n")
        print(f"✅ Found {len(chunks)} relevant chunks:\n")
        for i, chunk in enumerate(chunks, 1):
            print(f"📄 [{i}] {chunk['metadata']['filename']}")
            print(f"    Path: {chunk['metadata']['filepath']}")
            print(f"    Chunk: {chunk['metadata']['chunk_index'] + 1}/"
                  f"{chunk['metadata']['total_chunks']}")
            print(f"    Similarity: {chunk['similarity']:.2%}")
            if verbose:
                preview = chunk['content'][:200].replace('\n', ' ')
                print(f"    Preview: {preview}...")
            print()

    # Phase 2: Build context
    ctx_start = time.time()
    context_parts = []
    for i, chunk in enumerate(chunks, 1):
        context_parts.append(
            f"[Source {i}: {chunk['metadata']['filename']}]\n{chunk['content']}"
        )
    context    = "\n\n---\n\n".join(context_parts)
    ctx_words  = len(context.split())
    ctx_tokens = int(ctx_words * 2.0)  # calibrated: actual ~1.94 t/w
    ctx_time   = time.time() - ctx_start
    if DEBUG_OUTPUT:
        print(f"⏱  [Phase 2] Build context  : {ctx_time:.2f}s  (~{ctx_words} words / ~{ctx_tokens} tokens)")

    # Build prompt
    if SHOW_SOURCES:
        prompt = f"""You are a helpful AI assistant with broad knowledge. Use the provided context as reference material when it is relevant to the question. For tasks like writing code, scripts, creative writing, analysis, or general knowledge questions, use your own expertise freely — you are not restricted to the context alone. When the context is relevant, cite which source number you are using.

Context:
{context}

Question: {question}

Answer (cite sources as [Source 1], [Source 2], etc. only when directly relevant):"""
    else:
        prompt = f"""You are a helpful AI assistant with broad knowledge. Use the provided context as reference material when it is relevant to the question. For tasks like writing code, scripts, creative writing, analysis, or general knowledge questions, use your own expertise freely — you are not restricted to the context alone. Be concise and clear.

Context:
{context}

Question: {question}

Answer:"""

    prompt_words  = len(prompt.split())
    prompt_tokens = int(prompt_words * 2.0)  # calibrated: actual ~1.94 t/w
    needed_ctx    = safe_num_ctx_for_prompt(prompt, 500, OLLAMA_MODEL)
    if DEBUG_OUTPUT:
        print(f"⏱  [Phase 3] Prompt size    : ~{prompt_words} words / ~{prompt_tokens} tokens")
        print(f"⏱  [Phase 3] num_ctx needed : {needed_ctx}  "
              f"(headroom ~{needed_ctx - prompt_tokens - 500} tokens)")

    # ── Query LLM directly (Ollama handles context size intelligently) ────
    # Since we prewarm at 8192 with keep_alive=0, Ollama keeps the model
    # loaded at that size. Any request with num_ctx ≤ 8192 is instant.
    # Ollama will automatically handle larger contexts if needed.
    
    # Phase 3: Query LLM — route to active provider
    llm_start = time.time()
    if SHOW_SOURCES:
        prov_name = EXTERNAL_PROVIDERS.get(ACTIVE_PROVIDER, {}).get('name', OLLAMA_MODEL)
        print(f"🤖 Querying {prov_name}…")
    else:
        if DEBUG_OUTPUT:
            prov_name = EXTERNAL_PROVIDERS.get(ACTIVE_PROVIDER, {}).get('name', OLLAMA_MODEL)
            print(f"⏱  [Phase 3] Querying {prov_name}…")

    if ACTIVE_PROVIDER == 'local':
        answer = query_ollama(prompt, images_b64=images_b64)
    else:
        status = get_provider_status(ACTIVE_PROVIDER)
        if status == 'timeout':
            until_str = get_provider_timeout_str(ACTIVE_PROVIDER)
            prov_name = EXTERNAL_PROVIDERS[ACTIVE_PROVIDER]['name']
            if FALLBACK_TO_LOCAL:
                print(f"⚠️ {prov_name} is rate-limited ({until_str}) — falling back to local Ollama.\n\n")
                answer = query_ollama(prompt, images_b64=images_b64)
            else:
                answer = (f"\n\n⚠️ {prov_name} is rate-limited {until_str}.\n"
                          f"Switch to a different provider or wait until the quota resets.")
        elif status == 'no_key':
            prov_name = EXTERNAL_PROVIDERS[ACTIVE_PROVIDER]['name']
            answer = (f"\n\n❌ No API key for {prov_name}.\n"
                      f"Add your key in Settings → External AI APIs.")
        else:
            answer = query_external_llm(ACTIVE_PROVIDER, prompt, images_b64=images_b64)
            # If external call returned an error/warning and fallback is on, use local
            if FALLBACK_TO_LOCAL and (answer.startswith('\n\n❌') or answer.startswith('\n\n⚠️')):
                prov_name = EXTERNAL_PROVIDERS[ACTIVE_PROVIDER]['name']
                # Print the actual error so user knows WHY it fell back
                print(f"⚠️ {prov_name} failed — falling back to local Ollama.\n"
                      f"Error detail: {answer.strip()}\n\n")
                answer = query_ollama(prompt, images_b64=images_b64)
            elif GUI_MODE:
                # External succeeded — print answer for GUI
                import sys as _sys
                _sys.stdout.write(answer)
                _sys.stdout.flush()
    llm_time   = time.time() - llm_start
    total_time = time.time() - total_start
    if DEBUG_OUTPUT:
        print(f"⏱  [Phase 3] LLM time       : {llm_time:.1f}s")
        print(f"⏱  [TOTAL]   End-to-end     : {total_time:.1f}s")
        print(f"{'='*55}")

    # Phase 4: Display result
    if SHOW_SOURCES:
        print()
        print(f"{'='*60}")
        print(f"💡 ANSWER")
        print(f"{'='*60}")
        print(answer)
        print(f"{'='*60}\n")

        print(f"📚 Sources cited:")
        for i, chunk in enumerate(chunks, 1):
            print(f"  [{i}] {chunk['metadata']['filename']}")
            print(f"      {chunk['metadata']['filepath']}")

        mins, secs = divmod(int(total_time), 60)
        time_str = f"{mins}m {secs:02d}s" if mins > 0 else f"{total_time:.1f}s"
        if DEBUG_OUTPUT:
            print(f"\n⏱️  Total query time: {time_str}")
        print()
    else:
        # Clean mode — in MCP mode the answer comes back via return value;
        # in GUI mode it was already streamed token-by-token above.
        if _MCP_MODE:
            return answer

# ═══════════════════════════════════════════════════════════
# UTILITIES
# ═══════════════════════════════════════════════════════════

def list_indexed_files():
    """List all indexed files with statistics"""
    client, embedding_func = get_chroma_client()
    
    try:
        collection = client.get_or_create_collection(
            name=COLLECTION_NAME,
            embedding_function=embedding_func
        )
    except Exception:
        print("❌ No indexed documents found.")
        print("   Run: python rag_preprocessor.py index <directory>")
        return

    if collection.count() == 0:
        print("❌ No indexed documents found.")
        print("   Run: python rag_preprocessor.py index <directory>")
        return
    
    # Get all items
    results = collection.get()
    
    if len(results['ids']) == 0:
        print("📭 Database is empty. No documents indexed yet.")
        return
    
    # Extract unique files
    files = {}
    for metadata in results['metadatas']:
        filepath = metadata['filepath']
        if filepath not in files:
            files[filepath] = {
                'chunks': 0,
                'filename': metadata['filename'],
                'extension': metadata.get('extension', ''),
                'indexed_date': metadata.get('indexed_date', 'Unknown')
            }
        files[filepath]['chunks'] += 1
    
    # Display
    print(f"\n{'='*60}")
    print(f"📚 INDEXED DOCUMENTS")
    print(f"{'='*60}")
    print(f"Total files: {len(files)}")
    print(f"Total chunks: {len(results['ids'])}")
    print(f"{'='*60}\n")
    
    for filepath, info in sorted(files.items()):
        print(f"📄 {info['filename']}")
        print(f"   Path: {filepath}")
        print(f"   Type: {info['extension']}")
        print(f"   Chunks: {info['chunks']}")
        print(f"   Indexed: {info['indexed_date'][:10]}")
        print()

def show_stats():
    """Show database statistics for ALL ChromaDB collections.

    v7.0.1: Previously only showed the personal 'documents' collection.
    Now enumerates every collection so server-mode scoped collections
    (scope-role-*, scope-user-*, shared) are visible and flagged.
    """
    client, embedding_func = get_chroma_client()

    try:
        all_cols = client.list_collections()
    except Exception as e:
        print(f"❌ Could not list collections: {e}")
        return

    if not all_cols:
        print("📭 Database is empty.")
        return

    # ── Internal collections that are not document data ──────────────────────
    _SYSTEM = {"ai_prowler_learnings"}

    print(f"\n{'='*60}")
    print(f"📊 DATABASE STATISTICS")
    print(f"{'='*60}")
    print(f"Database path: {CHROMA_DB_PATH}")
    print(f"Collections  : {len(all_cols)}")
    print()

    grand_total = 0
    scoped_cols = []   # non-system, non-documents collections

    for cm in sorted(all_cols, key=lambda c: c.name):
        try:
            col   = client.get_collection(name=cm.name,
                                          embedding_function=embedding_func)
            count = col.count()
        except Exception:
            count = -1
        grand_total += max(count, 0)

        n = cm.name
        if n in _SYSTEM:
            label = f"  🔧 Learnings KB  : {n}  ← your recorded learnings (never cleared)"
        elif n == COLLECTION_NAME:                    # "documents"
            label = f"  📄 Personal docs  : {n}"
        elif n.startswith("scope-role-"):
            label = f"  📁 Scoped bucket  : {n}  (bucket: {n[len('scope-role-'):]})"
            scoped_cols.append(n)
        elif n.startswith("scope-user-"):
            label = f"  👤 Scoped private : {n}  (user: {n[len('scope-user-'):]})"
            scoped_cols.append(n)
        elif n in ("shared", "scope-shared"):
            label = f"  🌐 Scoped shared  : {n}"
            scoped_cols.append(n)
        else:
            label = f"  ❓ Other          : {n}"

        print(label)
        if count >= 0:
            print(f"     Chunks : {count:,}")
        else:
            print(f"     Chunks : (error reading collection)")

        if count and count > 0 and n not in _SYSTEM:
            try:
                sample   = col.get(limit=min(500, count))
                u_files  = {m.get('filepath', '?') for m in sample['metadatas']}
                exts     = {}
                for m in sample['metadatas']:
                    e = m.get('extension', '?')
                    exts[e] = exts.get(e, 0) + 1
                print(f"     Files  : {len(u_files):,} unique")
                top = sorted(exts.items(), key=lambda x: x[1], reverse=True)[:5]
                print(f"     Types  : {', '.join(f'{e}({c})' for e, c in top)}")
            except Exception:
                pass
        print()

    print(f"Grand total chunks : {grand_total:,}")
    print()
    has_docs = any(cm.name == COLLECTION_NAME for cm in all_cols)
    if scoped_cols:
        print(f"ℹ️  {len(scoped_cols)} scoped collection(s) found "
              f"({', '.join(scoped_cols)}).")
    if has_docs:
        print("✅ Personal documents collection present.")
    else:
        print("ℹ️  No personal documents indexed yet.")
        print("   Go to Update Index tab → click 'Update All' to re-index your files.")
    print(f"{'='*60}\n")

def clear_database(confirm: bool = False):
    """Clear ALL ChromaDB collections AND every piece of state:
      • All ChromaDB collections (documents, scope-role-*, scope-user-*, shared)
      • TRACKING_DB           (~/.rag_file_tracking.json)
      • EMAIL_INDEX_DB        (~/.rag_email_index.json)
      • AUTO_UPDATE_LIST      (~/.rag_auto_update_dirs.json)  ← tracked dirs LOST

    v7.0.1: Previously only deleted the 'documents' collection. Now deletes ALL
    collections so server-mode scoped collections are also removed.
    The learnings collection (ai_prowler_learnings) is preserved.

    Use clear_database_only() instead if you want to keep your tracked-directories
    list (i.e. after switching from server → personal mode).
    """
    if not confirm:
        response = input("⚠️  This will delete ALL indexed documents AND your tracked-directories list. Continue? (yes/NO): ")
        if response.lower() != 'yes':
            print("Cancelled.")
            return

    # 1. All ChromaDB collections (except the learnings system)
    _KEEP = {"ai_prowler_learnings"}
    client, _ = get_chroma_client()
    try:
        all_cols = client.list_collections()
    except Exception:
        all_cols = []
    _deleted = 0
    for _cm in all_cols:
        if _cm.name in _KEEP:
            continue
        try:
            client.delete_collection(name=_cm.name)
            _deleted += 1
        except Exception as _e:
            print(f"⚠️  Could not delete {_cm.name}: {_e}")
    if _deleted > 0:
        print(f"✅ Deleted {_deleted} collection(s) from ChromaDB.")
    else:
        print("ℹ️  No collections to delete (database was already empty).")

    # 2. File-tracking DB
    try:
        save_tracking_database({})
    except Exception as e:
        print(f"⚠️  Could not clear tracking DB: {e}")

    # 3. Per-email incremental index — must be wiped or re-indexed mboxes
    #    skip every message (UIDs still 'known' but chunks gone).
    try:
        save_email_index({})
    except Exception as e:
        print(f"⚠️  Could not clear email index: {e}")

    # 4. Auto-update list — leaving stale entries means the Tracked listbox
    #    keeps showing folders that have zero chunks behind them, and the
    #    scheduled batch script keeps trying to update them.
    try:
        save_auto_update_list([])
        # Regenerate the script so it no longer references removed paths
        try:
            generate_auto_update_script()
        except Exception:
            pass   # script regen is a nicety, not required
    except Exception as e:
        print(f"⚠️  Could not clear auto-update list: {e}")

    # 5. Invalidate the cached ChromaDB client so the next operation creates a
    #    fresh PersistentClient against the now-empty database directory.
    #
    #    CRITICAL — ChromaDB 1.5.x (Rust core): the PersistentClient keeps an
    #    in-memory segment manager that caches HNSW index state. After
    #    delete_collection() the on-disk HNSW files are gone but the Rust
    #    segment manager still references them. If the same client instance is
    #    reused for the next index operation the Rust core tries to open the
    #    missing HNSW files and throws:
    #      "Error loading hnsw index"
    #    Forcing a new PersistentClient gives the Rust core a clean slate.
    invalidate_chroma_cache()
    print("🔄 ChromaDB client cache cleared — ready for fresh indexing.")

def clear_database_only(confirm: bool = False):
    """Clear ALL ChromaDB collections + file-tracking + email-index, but
    preserve the tracked-directories list (~/.rag_auto_update_dirs.json).

    v7.0.1 — the right tool after switching from server → personal mode:
    removes server-mode scoped collections (scope-role-*, scope-user-*, shared)
    AND the personal 'documents' collection, then resets file-tracking timestamps
    so every file re-indexes cleanly on the next scan. Your tracked folders are
    kept so you don't have to re-add them manually.

    Preserves:
      • AUTO_UPDATE_LIST  (~/.rag_auto_update_dirs.json)  — tracked dirs kept
      • ai_prowler_learnings collection                   — learnings kept
    """
    if not confirm:
        response = input(
            "⚠️  This will delete ALL indexed documents (all collections) and "
            "reset file-tracking timestamps.\n"
            "Your tracked-directories list will be KEPT.\nContinue? (yes/NO): ")
        if response.lower() != 'yes':
            print("Cancelled.")
            return

    # 1. All ChromaDB collections (except the learnings system)
    _KEEP = {"ai_prowler_learnings"}
    client, _ = get_chroma_client()
    try:
        all_cols = client.list_collections()
    except Exception:
        all_cols = []
    _deleted = 0
    for _cm in all_cols:
        if _cm.name in _KEEP:
            continue
        try:
            client.delete_collection(name=_cm.name)
            _deleted += 1
        except Exception as _e:
            print(f"⚠️  Could not delete {_cm.name}: {_e}")
    if _deleted > 0:
        print(f"✅ Deleted {_deleted} collection(s) from ChromaDB.")
    else:
        print("ℹ️  No collections to delete (database was already empty).")

    # 2. File-tracking timestamps
    try:
        save_tracking_database({})
    except Exception as e:
        print(f"⚠️  Could not clear tracking DB: {e}")

    # 3. Per-email incremental index
    try:
        save_email_index({})
    except Exception as e:
        print(f"⚠️  Could not clear email index: {e}")

    # AUTO_UPDATE_LIST is intentionally NOT cleared here.
    print("✅ Database cleared. Tracked-directories list preserved.")
    print("   Run 'Update All' from the Update Index tab to re-index your files.")

    # Invalidate the cached ChromaDB client — same reason as clear_database().
    # Without this the stale PersistentClient's Rust segment manager references
    # deleted HNSW files and the next index operation throws "Error loading
    # hnsw index". See clear_database() comment for full explanation.
    invalidate_chroma_cache()
    print("🔄 ChromaDB client cache cleared — ready for fresh indexing.")


# ═══════════════════════════════════════════════════════════
# CLI INTERFACE
# ═══════════════════════════════════════════════════════════

# ═══════════════════════════════════════════════════════════
# FILE TRACKING AND CHANGE DETECTION
# ═══════════════════════════════════════════════════════════

TRACKING_DB  = Path.home() / '.rag_file_tracking.json'

# ── Per-email incremental index tracking ─────────────────────────────────────
# Stores a set of message-ID hashes for each indexed archive file so that on
# re-import only genuinely new messages are indexed and removed ones are cleaned
# from ChromaDB.  Covers .mbox, .eml (treated as single-message), and .emlx.
# (.msg files use a similar path via their PR_INTERNET_MESSAGE_ID property.)
EMAIL_INDEX_DB = Path.home() / '.rag_email_index.json'

def _make_message_uid(msg_id_header: str, fallback_parts: tuple) -> str:
    """
    Return a stable, compact identifier for one email message.

    Priority:
      1. Message-ID header (RFC 5322 globally unique)  →  md5(stripped value)
      2. Composite fallback  →  md5(from + date + subject)

    Using md5 (not for security — just for a fixed-length key safe to use as a
    ChromaDB metadata value and JSON key).
    """
    import hashlib
    raw = (msg_id_header or "").strip().strip("<>").strip()
    if not raw:
        raw = "|".join(str(p) for p in fallback_parts)
    return hashlib.md5(raw.encode("utf-8", errors="ignore")).hexdigest()

def load_email_index() -> dict:
    """Load the per-email incremental tracking DB.  Returns {} on missing/corrupt."""
    if EMAIL_INDEX_DB.exists():
        data = _read_json_retry(EMAIL_INDEX_DB, {})      # retries a mid-save read
        return data if isinstance(data, dict) else {}
    return {}

def save_email_index(db: dict) -> bool:
    """Persist the per-email incremental tracking DB (atomic - see safe_save.py)."""
    try:
        _atomic_write_json(EMAIL_INDEX_DB, db)
        return True
    except Exception as e:
        print(f"⚠️  Could not save email index: {e}")
        return False

# EMAIL_ARCHIVE_EXTENSIONS: multi-message archive types handled by the
# per-email incremental indexer (index_email_archive).  Adding a new format
# here requires a matching iter_*_emails() generator in index_email_archive().
#
# Provider → export format reference:
#   Gmail (Google Takeout)  → .mbox
#   Apple Mail              → .mbox (File→Export Mailbox) or .emlx (internal)
#   iCloud Mail             → .mbox (via Apple Mail export)
#   Thunderbird             → .mbox (per-folder file in profile)
#   Yahoo Mail              → .mbox (via MailStore/ImapSync) or folder of .eml
#   Outlook / Exchange      → .pst/.ost (needs conversion) or folder of .eml
#   Windows Live Mail       → folder of .eml files
#   GNU Emacs RMAIL         → .rmail / .babyl
#   Legacy Unix MMDF        → .mmdf
EMAIL_ARCHIVE_EXTENSIONS = {'.mbox', '.rmail', '.babyl', '.mmdf'}

def load_tracking_database():
    """Load file tracking database. On Windows, collapses any case-variant
    duplicate keys into one canonical entry (keeping the most recently scanned)
    so a DB corrupted by pre-fix adds is self-healed on first load."""
    import sys as _sys
    raw = {}
    if TRACKING_DB.exists():
        # The indexer / file watcher / GUI all rewrite this file; retry a read
        # that lands mid-save instead of reporting "nothing is indexed".
        raw = _read_json_retry(TRACKING_DB, {})
        if not isinstance(raw, dict):
            return {}

    if _sys.platform != 'win32' or not raw:
        return raw

    # Self-heal: collapse case-variant duplicate keys.
    # Group all keys by their lowercase form; if a group has more than one
    # entry keep the one with the most recent last_scan, then re-key it under
    # the Path.resolve() casing so it matches what Windows shows on disk.
    from collections import defaultdict
    groups = defaultdict(list)
    for k in raw:
        groups[k.lower()].append(k)

    healed = {}
    for lower_key, variants in groups.items():
        if len(variants) == 1:
            healed[variants[0]] = raw[variants[0]]
        else:
            # Pick the entry with the latest last_scan
            def _scan_ts(k):
                ts = raw[k].get('last_scan') or raw[k].get('first_scan') or ''
                return ts
            winner = max(variants, key=_scan_ts)
            healed[winner] = raw[winner]

    if len(healed) != len(raw):
        # Write the healed DB back immediately so future loads are clean
        try:
            _atomic_write_json(TRACKING_DB, healed)
        except Exception:
            pass

    return healed

def save_tracking_database(db):
    """Save file tracking database (atomic - see safe_save.py)"""
    try:
        _atomic_write_json(TRACKING_DB, db)
        return True
    except Exception as e:
        print(f"⚠️  Warning: Could not save tracking database: {e}")
        return False

def get_file_modification_info(filepath):
    """Get file modification time"""
    try:
        stat = os.stat(filepath)
        return {
            'modified': stat.st_mtime,
            'modified_human': datetime.fromtimestamp(stat.st_mtime).strftime('%Y-%m-%d %H:%M:%S'),
            'size': stat.st_size
        }
    except:
        return None

def scan_directory_for_changes(directory, recursive=True, quiet=False):
    """Scan a tracked path (directory OR individual file) and detect
    new/modified/deleted files.

    Path types supported:
      • Directory — walks the tree (respecting SKIP_DIRECTORIES) and detects
        new / modified / deleted files vs. the tracking DB.
      • Individual file — checks the single file's mtime/size against its
        tracking DB record. Smart-scan extension/directory restrictions are
        intentionally ignored because the user explicitly opted to track that
        one file (only deletions still apply if the file is missing on disk).
    """
    
    root_path = Path(directory).resolve()
    
    if not root_path.exists():
        if root_path.suffix:
            print(f"❌ Error: File not found: {directory}")
        else:
            print(f"❌ Error: Directory not found: {directory}")
        return None
    
    is_file_target = root_path.is_file()
    
    # Load tracking database
    tracking_db = load_tracking_database()
    dir_key = normalise_path(str(root_path))

    # Find any existing case-variant key (e.g. "David-Vavro-Private" when we
    # resolved to "david-vavro-private"). Reuse and rename it so we never
    # create two entries pointing at the same physical folder on Windows.
    existing_key = next((k for k in tracking_db if path_equals(k, dir_key)), None)
    if existing_key is not None and existing_key != dir_key:
        # Rename to current resolved casing, preserving all scan history
        tracking_db[dir_key] = tracking_db.pop(existing_key)
    elif existing_key is None:
        tracking_db[dir_key] = {
            'first_scan': datetime.now().isoformat(),
            'last_scan': None,
            'files': {}
        }
    
    # Results
    results = {
        'new_files': [],
        'modified_files': [],
        'unchanged_files': [],
        'deleted_files': [],
        'all_files': [],
        'total_size': 0,
        'scan_time': datetime.now().isoformat()
    }
    
    if not quiet:
        kind_icon = "📄" if is_file_target else "📁"
        kind_name = "file" if is_file_target else "directory"
        print(f"🔍 Scanning {kind_name}: {root_path}")
    if not quiet:
        if tracking_db[dir_key]['last_scan']:
            last_scan = datetime.fromisoformat(tracking_db[dir_key]['last_scan'])
            print(f"   Last scanned: {last_scan.strftime('%Y-%m-%d %H:%M:%S')}")
        else:
            kind_name = "file" if is_file_target else "directory"
            print(f"   First scan of this {kind_name}")
        print()
    
    # ── Single-file target ────────────────────────────────────────────────────
    # Smart-scan restrictions (SKIP_EXTENSIONS, SKIP_DIRECTORIES) are bypassed
    # by design — when a user explicitly tracks one file, they want THAT file
    # tracked regardless of extension filters configured for bulk scans.
    if is_file_target:
        filepath = normalise_path(str(root_path))
        file_info = get_file_modification_info(filepath)
        if file_info is None:
            # Stat failed — treat as deleted if we had a record for it
            if filepath in tracking_db[dir_key].get('files', {}):
                old_file = tracking_db[dir_key]['files'][filepath].copy()
                old_file['path']   = filepath
                old_file['name']   = root_path.name
                old_file['status'] = 'DELETED'
                results['deleted_files'].append(old_file)
            return results, tracking_db, dir_key
        
        file_info['path'] = filepath
        file_info['name'] = root_path.name
        results['all_files'].append(file_info)
        results['total_size'] = file_info['size']
        
        existing = tracking_db[dir_key].get('files', {}).get(filepath)
        if existing is None:
            results['new_files'].append(file_info)
            file_info['status'] = 'NEW'
        else:
            old_modified = existing.get('modified', 0)
            old_size     = existing.get('size', -1)
            # B-02 (companion): symmetric tolerance so a file restored from a
            # backup with an OLDER mtime is still detected as MODIFIED. Keep
            # this in lockstep with the directory-branch rule below.
            if (abs(file_info['modified'] - old_modified) > 1.0
                    or file_info['size'] != old_size):
                results['modified_files'].append(file_info)
                file_info['status'] = 'MODIFIED'
            else:
                results['unchanged_files'].append(file_info)
                file_info['status'] = 'UNCHANGED'
        
        return results, tracking_db, dir_key
    
    # Current scan
    current_files = {}
    file_count = 0
    
    # Walk directory
    for dirpath, dirnames, filenames in os.walk(root_path):
        
        # Skip directories
        dirnames_copy = dirnames.copy()
        for dirname in dirnames_copy:
            if dirname in ['node_modules', '.git', '.svn', '__pycache__', 'venv', 
                          '.venv', 'build', 'dist', '.idea', '.vscode', 'rag_database', 'rag_database_v2'] or dirname.startswith('.'):
                dirnames.remove(dirname)
        
        # Stop if not recursive
        if not recursive and dirpath != str(root_path):
            break
        
        # Process files
        for filename in filenames:
            filepath = normalise_path(os.path.join(dirpath, filename))
            ext = Path(filename).suffix.lower()

            if ext in SUPPORTED_EXTENSIONS:
                file_info = get_file_modification_info(filepath)
                
                if file_info:
                    file_count += 1
                    file_info['path'] = filepath
                    file_info['name'] = filename
                    
                    current_files[filepath] = file_info
                    results['all_files'].append(file_info)
                    results['total_size'] += file_info['size']
                    
                    # Check if new or modified
                    if filepath not in tracking_db[dir_key]['files']:
                        # New file
                        results['new_files'].append(file_info)
                        file_info['status'] = 'NEW'
                    else:
                        old_modified = tracking_db[dir_key]['files'][filepath]['modified']
                        old_size     = tracking_db[dir_key]['files'][filepath].get('size', -1)
                        # B-02 fix: match the file-branch comparison rules.
                        #   • Use abs() (symmetric tolerance) so a file restored
                        #     from a backup with an OLDER mtime is still detected.
                        #   • Compare size too, so same-second saves where mtime
                        #     barely moved but content/length changed are caught.
                        if (abs(file_info['modified'] - old_modified) > 1.0
                                or file_info['size'] != old_size):
                            # Modified file
                            results['modified_files'].append(file_info)
                            file_info['status'] = 'MODIFIED'
                        else:
                            # Unchanged
                            results['unchanged_files'].append(file_info)
                            file_info['status'] = 'UNCHANGED'
    
    # Check for deleted files
    for filepath in list(tracking_db[dir_key]['files'].keys()):
        filepath = normalise_path(filepath)
        if filepath not in current_files:
            old_file = tracking_db[dir_key]['files'][filepath].copy()
            old_file['path'] = filepath
            old_file['status'] = 'DELETED'
            results['deleted_files'].append(old_file)
    
    return results, tracking_db, dir_key

def print_scan_report(results, show_details=True):
    """Print scan report"""
    
    print("=" * 70)
    print("📊 FILE SCAN REPORT")
    print("=" * 70)
    print()
    
    # Summary
    total = len(results['all_files'])
    new = len(results['new_files'])
    modified = len(results['modified_files'])
    unchanged = len(results['unchanged_files'])
    deleted = len(results['deleted_files'])
    
    print("SUMMARY:")
    print(f"  📁 Total files: {total}")
    print(f"  🆕 New: {new}")
    print(f"  📝 Modified: {modified}")
    print(f"  ✅ Unchanged: {unchanged}")
    print(f"  🗑️  Deleted: {deleted}")
    print()
    
    changes = new + modified
    if changes == 0:
        print("✨ No changes detected - your index is up to date!")
    else:
        print(f"⚠️  {changes} file(s) need to be re-indexed")
    
    print()
    
    # Show details if requested
    if show_details and (results['new_files'] or results['modified_files']):
        
        if results['new_files']:
            print("=" * 70)
            print(f"🆕 NEW FILES ({len(results['new_files'])})")
            print("=" * 70)
            for file_info in results['new_files'][:10]:
                print(f"  {file_info['modified_human']}  {Path(file_info['path']).name}")
            if len(results['new_files']) > 10:
                print(f"  ... and {len(results['new_files']) - 10} more")
            print()
        
        if results['modified_files']:
            print("=" * 70)
            print(f"📝 MODIFIED FILES ({len(results['modified_files'])})")
            print("=" * 70)
            for file_info in results['modified_files'][:10]:
                print(f"  {file_info['modified_human']}  {Path(file_info['path']).name}")
            if len(results['modified_files']) > 10:
                print(f"  ... and {len(results['modified_files']) - 10} more")
            print()
        
        if results['deleted_files']:
            print("=" * 70)
            print(f"🗑️  DELETED FILES ({len(results['deleted_files'])})")
            print("=" * 70)
            for file_info in results['deleted_files'][:10]:
                print(f"  {Path(file_info['path']).name}")
            if len(results['deleted_files']) > 10:
                print(f"  ... and {len(results['deleted_files']) - 10} more")
            print()

def command_scan(directory, recursive=True):
    """Scan directory and show file changes"""
    
    result = scan_directory_for_changes(directory, recursive)
    
    if result is None:
        return
    
    results, tracking_db, dir_key = result
    
    # Print report
    print_scan_report(results)
    
    # Save tracking database
    if save_tracking_database(tracking_db):
        print(f"✅ Tracking database updated: {TRACKING_DB}")
    else:
        print(f"⚠️  Could not update tracking database")
    
    print()
    
    # Next steps
    changes = len(results['new_files']) + len(results['modified_files'])
    if changes > 0:
        print("=" * 70)
        print("NEXT STEPS")
        print("=" * 70)
        print()
        print(f"You have {changes} changed file(s)")
        print()
        print("To update your index:")
        print(f"  rag update {directory}")
        print()

def command_check(directory, recursive=True):
    """Quick check for changes without updating database"""
    
    result = scan_directory_for_changes(directory, recursive)
    
    if result is None:
        return
    
    results, _, _ = result
    
    # Print brief report
    print_scan_report(results, show_details=False)
    
    changes = len(results['new_files']) + len(results['modified_files'])
    if changes > 0:
        print()
        print(f"To see details: rag scan {directory}")
        print(f"To update index: rag update {directory}")
        print()

def _update_tracked_file(filepath: str, auto_confirm: bool = False) -> None:
    """Update a single individually-tracked file.

    Bypasses SKIP_EXTENSIONS (per-file tracking is explicit user opt-in).
    Uses index_file_list which writes its own tracking-DB baseline.
    Handles the DELETED case by purging from ChromaDB and the tracking DB.

    Called by command_update() when its target is a file rather than a directory.
    """
    fp_norm = normalise_path(str(Path(filepath).resolve()))
    fname   = Path(filepath).name

    print("=" * 70)
    print(f"🔍 CHECKING FOR CHANGES (file: {fname})")
    print("=" * 70)
    print()

    # ── Case A: file deleted on disk — purge from ChromaDB + tracking DB ────
    if not Path(filepath).exists():
        print(f"🗑️  File no longer exists on disk: {filepath}")
        try:
            client, embedding_func = get_chroma_client()
            try:
                collection = client.get_or_create_collection(
                    name=COLLECTION_NAME,
                    embedding_function=embedding_func
                )
                collection.delete(where={"filepath": fp_norm})
                print(f"   ✅ Chunks purged from ChromaDB")
            except Exception:
                print(f"   ℹ️  No collection / nothing to purge")
        except Exception as exc:
            print(f"   ⚠️  ChromaDB purge error: {exc}")

        # Strip from tracking DB (covers both per-file key and parent-dir key)
        try:
            tracking_db = load_tracking_database()
            parent_key  = normalise_path(str(Path(filepath).parent))
            if fp_norm in tracking_db:
                del tracking_db[fp_norm]
            if parent_key in tracking_db:
                files = tracking_db[parent_key].get('files', {})
                if fp_norm in files:
                    del files[fp_norm]
            save_tracking_database(tracking_db)
            print(f"   ✅ Tracking record removed")
        except Exception as exc:
            print(f"   ⚠️  Tracking DB cleanup error: {exc}")

        # Also strip from auto-update list so it stops being scanned
        try:
            remove_from_auto_update_list(filepath)
        except Exception:
            pass

        print()
        print("✅ File update complete (deletion handled).")
        print()
        return

    # ── Case B: file still on disk — check mtime/size, re-index if changed ─
    tracking_db   = load_tracking_database()
    parent_key    = normalise_path(str(Path(filepath).parent))

    # Look up existing record under either the file's own key or its parent
    stored = None
    for key in (fp_norm, parent_key):
        if key in tracking_db:
            files = tracking_db[key].get('files', {}) or {}
            if fp_norm in files:
                stored = files[fp_norm]
                break

    try:
        st = Path(filepath).stat()
        current_mtime = st.st_mtime
        current_size  = st.st_size
    except OSError as exc:
        print(f"❌ Could not stat file: {exc}")
        return

    unchanged = (
        stored is not None
        and abs(current_mtime - float(stored.get('modified', 0))) < 1.0
        and current_size == int(stored.get('size', -1))
    )

    if unchanged:
        print(f"📄 {fname}")
        print(f"   ✅ Unchanged — index is up to date")
        print()
        return

    if not auto_confirm:
        status = "MODIFIED" if stored else "NEW"
        print(f"📄 {fname} — {status}")
        response = input("Proceed with re-index? (y/n): ")
        if response.lower() != 'y':
            print("\nUpdate cancelled.")
            return

    print(f"🚀 Re-indexing file: {fname}")
    try:
        stats = index_file_list(
            [fp_norm],
            label="1/1",
            root_directory=str(Path(filepath).parent),
        )
        chunks = stats.get('chunks', 0) if stats else 0
        print(f"   ✅ {fname} — {chunks} chunk(s) indexed")
    except Exception as exc:
        print(f"   ❌ Error: {exc}")

    print()
    print("✅ File update complete.")
    print()


def _log_scope_skip(context: str, path: str, reason: str) -> None:
    """Append one line to a shared, persistent log of scope-resolution
    skips, reviewable regardless of which unattended path triggered it
    (file watchdog, Scheduled Task, or a GUI Update button — the last two
    both rely on print(), which is silently discarded when running under
    pythonw.exe with sys.stdout redirected to devnull; see the
    stdout-safety comment near the top of this file). Writing directly to
    a file, not relying on stdout capture, is what makes this reliable
    across all of them. Never raises — a logging failure must never block
    or crash an indexing operation.

    context: which caller — 'watchdog', 'scheduled_task', 'gui_update',
             or 'command_update' (the shared function all but watchdog
             route through).
    """
    try:
        log_dir = Path.home() / "AI-Prowler" / "logs"
        log_dir.mkdir(parents=True, exist_ok=True)
        log_path = log_dir / "index_scope_skips.log"
        ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with open(log_path, "a", encoding="utf-8") as f:
            f.write(f"[{ts}] [{context}] {path} — {reason}\n")
    except Exception:
        pass


def _load_users_data_for_unattended_resolve():
    """Load ~/.ai-prowler/users.json for command_update's unattended-caller
    fallback (see command_update's docstring). Returns None if the file
    doesn't exist / can't be parsed — the normal, expected case for a
    personal-mode install. Mirrors file_watchdog.py's _load_users_data();
    duplicated rather than imported to avoid rag_preprocessor depending on
    a GUI-adjacent module — this is the lower-level module in the stack."""
    try:
        p = Path.home() / ".ai-prowler" / "users.json"
        if not p.exists():
            return None
        return json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return None


def _resolve_unattended_directory_scope(directory: str):
    """Determine the collection scope for `directory`, for a caller with NO
    acting user/session — currently only the Scheduled Task's CLI 'update'
    command (rag_auto_update.bat), which never supplies collection_resolver
    or indexer_user at all. Mirrors file_watchdog.py's
    _resolve_unattended_collection — see that function's docstring, and
    scope_resolver.resolve_collection_for_unattended_path's, for the full
    rationale (added after the 2026-07 Christina incident).

    Returns a 3-state tuple, same convention as ai_prowler_mcp.py's
    _user_private_write_dir:
      ("personal", None)        — no users.json/collection_map at all;
                                   caller should use the single default
                                   'documents' collection, unchanged.
      ("scoped", collection)    — server mode, a rule safely matched.
      ("blocked", None)         — server mode, but nothing safely matched
                                   (unmatched path, or a rule pointing at a
                                   deleted user). Caller MUST NOT index
                                   into any collection — skip and log.
    """
    users_data = _load_users_data_for_unattended_resolve()
    if not users_data:
        return ("personal", None)

    collection_map = users_data.get("collection_map")
    if not isinstance(collection_map, dict) or not collection_map.get("rules"):
        return ("personal", None)

    try:
        import scope_resolver as _sr
    except Exception:
        return ("blocked", None)

    known_ids = _sr.known_user_ids(users_data)
    target = _sr.resolve_collection_for_unattended_path(
        directory, collection_map, known_ids=known_ids)
    if target is None:
        return ("blocked", None)
    return ("scoped", target)


def command_update(directory, recursive=True, auto_confirm=False,
                   collection_resolver=None, indexer_user=None, purge_gate=None,
                   stop_event=None):
    """Check for changes and update index with new/modified files, and
    automatically purge deleted files from ChromaDB.

    The collection_resolver, indexer_user, and purge_gate kwargs are accepted
    for forward-compatibility with the v7.0.0 multi-user/scoped-collection MCP
    layer. Callers that DO supply collection_resolver (e.g. the MCP
    update_tracked_directories tool, which has a real acting user) are
    unaffected by anything below.

    When collection_resolver is NOT supplied (personal mode, OR the
    Scheduled Task's CLI 'update' invocation, which has no session at all
    to build one from) — this now attempts to resolve server-mode scoping
    itself via _resolve_unattended_directory_scope before falling back to
    the single 'documents' collection. Added after the 2026-07 Christina
    incident: the Scheduled Task previously always indexed into 'documents'
    regardless of server mode, silently orphaning content that belonged in
    a scoped (personal or team) collection. If this install has server-mode
    collection_map rules configured but this specific directory doesn't
    safely match one, the update is SKIPPED entirely with a warning rather
    than guessed into 'documents' — see _resolve_unattended_directory_scope.

    Handles both directories and individually-tracked files.

    Handles three classes of change atomically:
      NEW      — file on disk, not in tracking DB  -> index it
      MODIFIED — file on disk, newer mtime          -> re-index it
      DELETED  — file in tracking DB, gone from disk -> purge from ChromaDB

    The purge pass runs unconditionally whenever deleted files are detected,
    even when there are no new/modified files (previously caused early-return
    before ChromaDB was ever opened, leaving stale chunks in the vector DB).

    For individually-tracked files, smart-scan extension restrictions are
    bypassed (the user explicitly opted to track that file). The scan/index
    is delegated to index_file_list which writes its own tracking baseline.

    Called by:
      • GUI  -> Update Selected button  (update_directory_worker)
      • GUI  -> Update All button       (update_all_worker)
      • MCP  -> update_tracked_directories tool
      • BAT  -> rag_auto_update.bat scheduled task
    Fixing it here covers all four entry-points simultaneously.

      stop_event: Optional threading.Event -- when set, finish the current
      file, then stop (checked at the top of the purge loop, the update
      loop, and the per-file batch-add loop). R-069.
    """
    # SCOPE_SIMPLIFICATION_SPEC.md section 3.7 (Phase 7 cutover, 2026-07-16):
    # this used to auto-build a collection_resolver from collection_map for
    # unattended callers (this function's own CLI/Scheduled-Task path, which
    # never supplies one). Removed -- there is only one physical collection
    # now, so collection_resolver stays whatever the caller passed (None,
    # unchanged behavior) and every file lands in the single default
    # collection. Scope is carried entirely by build_scope_resolver()'s
    # "scope" chunk-metadata tag (see build_rich_metadata), not by which
    # physical collection a file's chunks are routed into.

    # ── Route individually-tracked files to index_file_list ──────────────────
    # File targets bypass SKIP_EXTENSIONS (smart-scan restrictions are for
    # bulk directory scans only — explicit per-file tracking overrides them).
    target_path = Path(directory)
    if target_path.exists() and target_path.is_file():
        return _update_tracked_file(directory, auto_confirm=auto_confirm)


    print("=" * 70)
    print("🔍 CHECKING FOR CHANGES")
    print("=" * 70)
    print()

    result = scan_directory_for_changes(directory, recursive)

    if result is None:
        return

    results, tracking_db, dir_key = result

    # Print report
    print_scan_report(results)

    changes = len(results['new_files']) + len(results['modified_files'])
    deleted = len(results['deleted_files'])

    # ── True no-op: nothing changed at all ───────────────────────────────────
    # Previously returned here even when deleted > 0, leaving stale ChromaDB
    # chunks behind. Now we only skip when there is genuinely nothing to do.
    if changes == 0 and deleted == 0:
        print("✅ No changes detected - your index is up to date!")
        print()
        if save_tracking_database(tracking_db):
            print("✅ Tracking database updated")
        return

    # ── Confirmation prompt (CLI / non-auto mode only) ────────────────────────
    if not auto_confirm:
        print()
        print("=" * 70)
        parts = []
        if changes: parts.append(f"{changes} file(s) to index")
        if deleted: parts.append(f"{deleted} deleted file(s) to purge")
        response = input(f"Proceed? ({', '.join(parts)}) (y/n): ")
        if response.lower() != 'y':
            print("\nUpdate cancelled.")
            return

    # ── Open ChromaDB once for all operations ────────────────────────────────
    client, embedding_func = get_chroma_client()

    # ── Collection helper (v7.0.0 scoped indexing) ────────────────────────────
    # When collection_resolver is provided route each file to its scope;
    # otherwise use the single default 'documents' collection (personal mode).
    _cmd_col_cache: dict = {}

    def _cmd_get_col(fp: str = ""):
        if collection_resolver is None or not fp:
            if '__default__' not in _cmd_col_cache:
                _cmd_col_cache['__default__'] = create_or_get_collection(
                    client, embedding_func)
            return _cmd_col_cache['__default__']
        logical = collection_resolver(fp)
        if logical is None:
            # The resolver explicitly could not safely match this file (no
            # rule, or a rule pointing at a user who no longer exists) —
            # this is scope_resolver.resolve_collection_for_unattended_
            # path's contract: None means "skip, never guess a
            # destination". Raise rather than fall through to phys =
            # chroma_collection_name(None) — this propagates to the
            # existing per-file try/except in the purge/index passes
            # below, which correctly report it as a failed/skipped file
            # instead of silently indexing into the wrong collection.
            _reason = "no collection_map rule safely matches this file"
            _log_scope_skip("command_update", fp, _reason)
            raise RuntimeError(
                f"{_reason} (or its rule points at a deleted user) — "
                f"skipping. Add a scope rule in the Admin tab.")
        phys    = chroma_collection_name(logical)
        if phys not in _cmd_col_cache:
            try:
                _cmd_col_cache[phys] = client.get_or_create_collection(
                    name=phys, embedding_function=embedding_func)
                print(f"   📂 Collection: {logical} -> {phys}")
            except Exception as _ce:
                print(f"   ⚠️  Could not get/create collection {phys}: {_ce}"
                      f" — falling back to default")
                if '__default__' not in _cmd_col_cache:
                    _cmd_col_cache['__default__'] = create_or_get_collection(
                        client, embedding_func)
                return _cmd_col_cache['__default__']
        return _cmd_col_cache[phys]

    # Default collection (used for purge pass where we scan all collections)
    collection = _cmd_get_col()

    # ── Scope tagging (additive, SCOPE_SIMPLIFICATION_SPEC.md section 3.3b) ──
    # Deliberately independent of _cmd_get_col's strict "skip on no rule"
    # behavior above -- a file that command_update indexes (because a
    # collection_map rule matched) still gets a scope tag from the SEPARATE
    # scope_map, which has its own, more permissive default (see
    # build_scope_resolver's docstring: unmatched -> "shared", never skipped).
    _cmd_scope_resolver = build_scope_resolver()

    def _cmd_scope_for_file(fp: str) -> str:
        if _cmd_scope_resolver is None:
            return ''
        try:
            return _cmd_scope_resolver(fp)
        except Exception:
            return ''

    # ═══════════════════════════════════════════════════════════════════════════
    # PASS 1 — PURGE DELETED FILES
    # Runs first so stale chunks are gone before we (optionally) re-index.
    # collection.delete(where={"filepath": ...}) is a no-op if the file was
    # never indexed, so it is always safe to call.
    # ═══════════════════════════════════════════════════════════════════════════
    purged       = 0
    purge_errors = 0

    if deleted > 0:
        print()
        print("=" * 70)
        print(f"🗑️  PURGING DELETED FILES ({deleted} file(s))")
        print("=" * 70)
        print()

        for i, file_info in enumerate(results['deleted_files'], 1):
            # R-069: cooperative stop -- finish the current file, then stop.
            if stop_event and stop_event.is_set():
                print(f"\n\u23f9  Stopped by user during purge at file {i}/{deleted}.\n")
                break
            filepath = normalise_path(file_info['path'])
            filename = Path(filepath).name
            print(f"[{i}/{deleted}] [DELETED] {filename}")

            try:
                # In scoped mode purge from the resolved collection AND the
                # default collection (handles chunks written before scoping
                # was enabled — belt-and-suspenders cleanup).
                _purge_col = _cmd_get_col(filepath)
                _purge_col.delete(where={"filepath": filepath})
                if collection_resolver is not None and _purge_col is not collection:
                    try:
                        collection.delete(where={"filepath": filepath})
                    except Exception:
                        pass
                print(f"  ✅ Chunks purged from ChromaDB")
                purged += 1
            except Exception as exc:
                print(f"  ❌ Purge error: {exc}")
                purge_errors += 1
            print()

        print(f"{'='*70}")
        print(f"🗑️  PURGE COMPLETE: {purged} file(s) purged"
              + (f", {purge_errors} error(s)" if purge_errors else ""))
        print(f"{'='*70}")
        print()

    # ═══════════════════════════════════════════════════════════════════════════
    # PASS 2 — INDEX NEW / MODIFIED FILES
    # Unchanged from original logic — skip if nothing new to add.
    # ═══════════════════════════════════════════════════════════════════════════
    updated = 0
    failed  = 0

    if changes > 0:
        print()
        print("=" * 70)
        print(f"🚀 UPDATING INDEX ({changes} file(s))")
        print("=" * 70)
        print()

        changed_files = results['new_files'] + results['modified_files']

        _stopped_u = False
        for i, file_info in enumerate(changed_files, 1):
            # R-069: cooperative stop -- finish the current file, then stop.
            if stop_event and stop_event.is_set():
                print(f"\n\u23f9  Stopped by user at file {i}/{changes} -- "
                        f"{updated} file(s) updated.\n")
                break
            filepath = normalise_path(file_info['path'])
            filename = file_info['name']
            ext      = Path(filepath).suffix.lower()
            status   = file_info.get('status', '')

            print(f"[{i}/{changes}] [{status}] {filename}")

            # ── Email archive — incremental per-message update ─────────────
            if ext in EMAIL_ARCHIVE_EXTENSIONS:
                arc_stats = index_email_archive(filepath,
                                                stop_event=stop_event,
                                                root_directory=directory)
                if arc_stats["processed"] > 0 or arc_stats.get("removed", 0) > 0:
                    print(f"  ✅ {arc_stats['processed']} new message(s) indexed, "
                          f"{arc_stats.get('removed', 0)} removed, "
                          f"{arc_stats['skipped']} unchanged")
                    updated += 1
                else:
                    print(f"  ℹ️  No email changes (all messages already indexed)")
                print()
                continue

            # ── Normal file ────────────────────────────────────────────────
            file_data = load_file(filepath)
            if not file_data:
                print(f"  ⚠️  Could not load file — skipping")
                failed += 1
                continue

            # Code/script files: store as ONE security-scan chunk — no splitting.
            # grep is the right tool for code; semantic chunking produces noise.
            # (Third code path with this fix — see index_file_list() and
            # index_directory() for the same logic. This is the function
            # actually used by the GUI's Update Selected/Update All buttons,
            # the update_tracked_directories MCP tool, and the scheduled
            # rag_auto_update.bat task — confirmed via a live Update run that
            # still word-chunked .py files after the first two fixes landed.)
            _file_ext_u = file_data.get('extension', '')
            if _file_ext_u in CODE_SCAN_EXTENSIONS:
                chunks = [file_data['content']]
            else:
                chunks = chunk_document(file_data['content'])

            # ── Rich provenance metadata ──────────────────────────────────
            prov = get_file_provenance(filepath, directory)
            chunks = prepend_source_headers(chunks, filepath,
                                            file_data['filename'],
                                            prov['file_modified'])

            ids = [f"{filepath}__chunk_{j}" for j in range(len(chunks))]
            metadatas = [build_rich_metadata(
                filepath=filepath,
                filename=file_data['filename'],
                chunk_idx=j,
                total_chunks=len(chunks),
                extension=file_data['extension'],
                root_directory=directory,
                doc_title=prov['doc_title'],
                document_id=prov['document_id'],
                file_modified=prov['file_modified'],
                file_size_bytes=prov['file_size_bytes'],
                scope=_cmd_scope_for_file(filepath),
            ) for j in range(len(chunks))]

            try:
                # Remove stale chunks before re-adding (handles re-index of modified)
                _idx_col = _cmd_get_col(filepath)
                # Also purge from default collection in case file was previously
                # indexed before scoping was enabled.
                if collection_resolver is not None and _idx_col is not collection:
                    try:
                        collection.delete(where={"filepath": filepath})
                    except Exception:
                        pass
                _idx_col.delete(where={"filepath": filepath})
                # Batch add — ChromaDB silently fails on >166 docs per call.
                # (Mirrors the same fix applied to index_file_list() and
                # index_directory().)
                _CHROMA_BATCH_U = 166
                _chunks_added_u = 0
                for _bu_start in range(0, len(chunks), _CHROMA_BATCH_U):
                    # R-069: check inside the batch-add loop too.
                    if stop_event and stop_event.is_set():
                        _stopped_u = True
                        print(f"  \u23f9  Stop requested -- finishing current file, then stopping")
                        break
                    _bu_ids  = ids[_bu_start:_bu_start + _CHROMA_BATCH_U]
                    _bu_docs = chunks[_bu_start:_bu_start + _CHROMA_BATCH_U]
                    _bu_meta = metadatas[_bu_start:_bu_start + _CHROMA_BATCH_U]
                    _idx_col.add(ids=_bu_ids, documents=_bu_docs, metadatas=_bu_meta)
                    _chunks_added_u += len(_bu_ids)
                print(f"  ✅ Indexed {_chunks_added_u} chunk(s)")
                updated += 1
            except Exception as exc:
                print(f"  ❌ Error: {exc}")
                failed += 1
            print()
            print()
            # R-069: batch-add loop asked to stop -- current file finished.
            if _stopped_u:
                break

        print(f"{'='*70}")
        print(f"✨ UPDATE COMPLETE: {updated} file(s) indexed, {failed} skipped")
        print(f"{'='*70}")
        print()

    # ── Combined summary ──────────────────────────────────────────────────────
    summary_parts = []
    if updated:               summary_parts.append(f"{updated} indexed")
    if purged:                summary_parts.append(f"{purged} purged")
    if failed or purge_errors: summary_parts.append(f"{failed + purge_errors} error(s)")
    if summary_parts:
        print(f"📊 Session total: {', '.join(summary_parts)}")
        print()

    # ── Update tracking database ──────────────────────────────────────────────
    # Rebuild the file map, omitting DELETED entries so tracking DB stays in
    # sync with both disk state and ChromaDB.
    tracking_db[dir_key]['files'] = {}
    for file_info in results['all_files']:
        if file_info.get('status') != 'DELETED':
            tracking_db[dir_key]['files'][normalise_path(file_info['path'])] = {
                'modified':       file_info['modified'],
                'modified_human': file_info['modified_human'],
                'size':           file_info['size']
            }

    tracking_db[dir_key]['last_scan'] = results['scan_time']

    if save_tracking_database(tracking_db):
        print("✅ Tracking database updated")

    # Regenerate auto-update script with latest directory list
    generate_auto_update_script()

    print()
    print("✅ Index update complete!")
    print()

# ═══════════════════════════════════════════════════════════
# AUTO-UPDATE LIST MANAGEMENT
# ═══════════════════════════════════════════════════════════

AUTO_UPDATE_LIST = Path.home() / '.rag_auto_update_dirs.json'

# Redirect tracking file to sandbox when running under E2E tests
if _TEST_STATE_DIR:
    AUTO_UPDATE_LIST = Path(_TEST_STATE_DIR) / '.rag_auto_update_dirs.json'

def load_auto_update_list():
    """Load list of directories to auto-update.
    Returns paths normalised to Windows backslashes. On Windows, collapses
    any case-variant duplicates into one entry (keeps the first occurrence)
    so a list corrupted by pre-fix adds is self-healed on first load."""
    import sys as _sys
    if AUTO_UPDATE_LIST.exists():
        # Saves are atomic now (_atomic_write_json), but an older AI-Prowler
        # process (or a hand edit) may still be rewriting it in place, and on
        # Windows a read can collide with the moment of the swap. Retry a few
        # times before treating it as unreadable, so a passing glitch never
        # reads as "nothing is tracked".
        data = None
        for attempt in range(5):
            try:
                with open(AUTO_UPDATE_LIST, 'r', encoding='utf-8') as f:
                    data = json.load(f)
                break
            except (ValueError, OSError):
                if attempt < 4:
                    time.sleep(0.05)
            except Exception:
                break
        if not isinstance(data, dict):
            return []
        try:
            dirs = [normalise_path(d) for d in data.get('directories', [])]
        except Exception:
            return []
    else:
        return []

    if _sys.platform != 'win32':
        return dirs

    # Self-heal: deduplicate case-variant entries, preserving first occurrence.
    seen_lower = set()
    deduped = []
    for d in dirs:
        key = d.lower()
        if key not in seen_lower:
            seen_lower.add(key)
            deduped.append(d)

    if len(deduped) != len(dirs):
        # Write healed list back immediately
        try:
            data = {'directories': deduped,
                    'last_updated': datetime.now().isoformat()}
            _atomic_write_json(AUTO_UPDATE_LIST, data)
        except Exception:
            pass

    return deduped

def save_auto_update_list(directories):
    """Save list of directories to auto-update.
    Normalises all paths to Windows backslashes before writing."""
    try:
        data = {
            'directories': [normalise_path(d) for d in directories],
            'last_updated': datetime.now().isoformat()
        }
        _atomic_write_json(AUTO_UPDATE_LIST, data)
        return True
    except Exception as e:
        print(f"⚠️  Warning: Could not save auto-update list: {e}")
        return False

def tracked_path_overlap(directory, dirs=None):
    """R-070 — the overlap warning for adding `directory` to the tracked list,
    or None. Tracked directories are always scanned recursively by the
    auto-update sweep, so a path INSIDE a tracked entry, or one that CONTAINS a
    tracked entry, gets its files indexed twice. An exact (or, on Windows,
    case-variant) match is not an overlap — that's "already tracked".
    Case-insensitive on Windows via path_startswith()/path_equals().

    Pure (reads only): add_to_auto_update_list() uses it, and so does the
    index_path MCP tool BEFORE indexing (R-086, 2026-10-09 — index_directory
    adds the path itself, so the warning used to be lost by the time
    index_path asked)."""
    directory = normalise_path(str(Path(directory).resolve()))
    for existing in (load_auto_update_list() if dirs is None else dirs):
        if path_equals(existing, directory):
            continue
        if path_startswith(directory, existing):
            return (f"Warning: '{directory}' is inside already-indexed "
                    f"'{existing}' — files will be indexed twice")
        if path_startswith(existing, directory):
            return (f"Warning: '{directory}' contains already-indexed "
                    f"'{existing}' — files will be indexed twice")
    return None


def access_only_add_check(directory, access_list, tracked_list=None) -> dict:
    """The rules for ADDING an access-only folder (David 2026-10-10) — one
    check shared by the desktop's Access-Only panel, the grant_access MCP tool
    and (through it) the Remote app's Perms tab. Personal mode only.

      1. Folders only — always recursive, never an individual file.
      2. No duplicates.
      3. Not a folder already covered by an access-only folder ("already
         covered"), nor one already readable through an INDEXED folder.
      Adding a folder that CONTAINS access-only folders is allowed: those
      inner entries are now redundant and are returned in "folded" for the
      caller to drop (David's call — their write switches are left alone).

    Pure: reads the folder from disk and the two lists, writes nothing.
    Returns {"ok": bool, "path": resolved, "error": str|None, "folded": [..]}.
    """
    try:
        resolved = str(Path(str(directory).strip()).resolve())
    except Exception:
        resolved = str(directory).strip()
    out = {"ok": False, "path": resolved, "error": None, "folded": []}
    p = Path(resolved)
    if not str(directory).strip():
        out["error"] = "A folder path is required."
        return out
    if not p.exists():
        out["error"] = f"'{resolved}' does not exist."
        return out
    if not p.is_dir():
        out["error"] = (f"'{resolved}' is a file. Access-only folders are folders only "
                        f"(always including their sub-folders) — add the folder that contains it.")
        return out
    access_list = [str(a) for a in (access_list or [])]
    for a in access_list:
        if path_equals(a, resolved):
            out["error"] = f"'{resolved}' is already an access-only folder."
            return out
    for a in access_list:
        if path_startswith(resolved, a):
            out["error"] = (f"'{resolved}' is already covered by access-only folder '{normalise_path(a)}' "
                            f"(access-only folders always include their sub-folders).")
            return out
    tracked = load_auto_update_list() if tracked_list is None else tracked_list
    for t in (tracked or []):
        t = str(t)
        if Path(t).is_file():
            continue                                   # a tracked single file covers no folder
        if path_equals(t, resolved):
            out["error"] = f"'{resolved}' is already an indexed folder — Claude, Muse, or Grok can already read it."
            return out
        if path_startswith(resolved, t):
            out["error"] = (f"'{resolved}' is already readable — it's inside indexed folder "
                            f"'{normalise_path(t)}'.")
            return out
    out["folded"] = [a for a in access_list if path_startswith(a, resolved)]
    out["ok"] = True
    return out


def add_to_auto_update_list(directory):
    """Add directory to auto-update list and regenerate script.

    On Windows, if a case-variant of this path is already tracked (e.g.
    'David-Vavro-Private' exists when adding 'david-vavro-private'), the old
    entry is silently removed and replaced with the new casing. Windows is
    case-insensitive so both names point to the same physical folder — only
    one entry should ever exist in the list.

    R-070 — subdirectory/overlap detection: if the new path sits inside an
    already-tracked entry (tracked directories are always scanned
    recursively by the auto-update sweep), or contains one, the path is
    still added but a warning string is returned instead of True so the
    caller can surface it. Its files would be indexed twice. Explicit
    per-file opt-in stays legitimate, so this is a warning, never a block.

    Returns:
        True   — new directory added (no prior entry existed, no overlap)
        str    — warning message: a case-variant was replaced, OR a
                 subdirectory/parent overlap was detected (caller should
                 surface this to the user)
        False  — directory already tracked under the exact same casing (no-op)
    """
    import sys as _sys
    directory = normalise_path(str(Path(directory).resolve()))
    dirs = load_auto_update_list()

    # Exact match — already tracked, nothing to do
    if any(d == directory for d in dirs):
        return False

    # On Windows, check for a case-variant of the same physical folder
    if _sys.platform == 'win32':
        variant = next((d for d in dirs if path_equals(d, directory)), None)
        if variant is not None:
            # Replace the old casing with the new one
            dirs = [directory if path_equals(d, directory) else d for d in dirs]
            save_auto_update_list(dirs)
            generate_auto_update_script()
            return (
                f"⚠️  '{Path(variant).name}' was already tracked. "
                f"Windows treats '{Path(variant).name}' and "
                f"'{Path(directory).name}' as the same folder — "
                f"the old entry has been replaced with the new name."
            )

    # R-070 — subdirectory/parent overlap detection (see tracked_path_overlap).
    # A warning, not a block: the path is still added, but the warning
    # string is returned instead of True.
    overlap_msg = tracked_path_overlap(directory, dirs)

    # Genuinely new — add it
    dirs.append(directory)
    save_auto_update_list(dirs)
    generate_auto_update_script()
    return overlap_msg if overlap_msg is not None else True

def remove_from_auto_update_list(directory):
    """Remove directory from auto-update list"""
    directory = normalise_path(str(Path(directory).resolve()))
    dirs = [normalise_path(d) for d in load_auto_update_list()]

    matching = [d for d in dirs if path_equals(d, directory)]
    if matching:
        for m in matching:
            dirs.remove(m)
        save_auto_update_list(dirs)

        # Auto-regenerate script with updated list
        generate_auto_update_script()


def remove_directory_from_index(directory: str) -> dict:
    """
    Fully untrack a path (directory OR individually-tracked file) — removes it from:
      1. The auto-update list  (~/.rag_auto_update_dirs.json)
      2. The file-tracking DB  (~/.rag_file_tracking.json)
      3. ChromaDB — deletes ALL chunks for the file (or every file under
         the directory tree)

    Returns a dict with keys: chunks_removed, files_removed, errors
    """
    target_path  = Path(directory)
    is_file      = target_path.exists() and target_path.is_file()
    directory    = normalise_path(str(target_path.resolve()))
    chunks_removed = 0
    files_removed  = 0
    errors         = []

    # 1. Remove from auto-update list
    try:
        dirs = [normalise_path(d) for d in load_auto_update_list()]
        matching = [d for d in dirs if path_equals(d, directory)]
        if matching:
            for m in matching:
                dirs.remove(m)
            save_auto_update_list(dirs)
    except Exception as e:
        errors.append(f"Auto-update list: {e}")

    # 2. Remove from file-tracking DB
    #    For files: also strip the file's entry from its parent's 'files' map.
    #    For directories: strip the dir key and any keys nested under it.
    try:
        tracking_db = load_tracking_database()

        if is_file:
            parent_key = normalise_path(str(target_path.parent.resolve()))
            mutated = False
            # File may have been registered under its own key
            matching_keys = [k for k in tracking_db if path_equals(k, directory)]
            for k in matching_keys:
                del tracking_db[k]
                mutated = True
            # Or it may live inside its parent's 'files' map
            parent_keys = [k for k in tracking_db if path_equals(k, parent_key)]
            for pk in parent_keys:
                files_map = tracking_db[pk].get('files', {}) or {}
                file_keys = [fk for fk in files_map if path_equals(fk, directory)]
                for fk in file_keys:
                    del files_map[fk]
                    mutated = True
                tracking_db[pk]['files'] = files_map
            if mutated:
                save_tracking_database(tracking_db)
        else:
            keys_to_remove = [k for k in tracking_db
                              if path_startswith(k, directory)]
            for k in keys_to_remove:
                del tracking_db[k]
            if keys_to_remove:
                save_tracking_database(tracking_db)
    except Exception as e:
        errors.append(f"Tracking DB: {e}")

    # 3. Remove ChromaDB chunks
    #    For files: exact filepath match.
    #    For directories: every file whose normalised path starts with the dir.
    try:
        client, embedding_func = get_chroma_client()
        try:
            collection = client.get_or_create_collection(
                name=COLLECTION_NAME,
                embedding_function=embedding_func
            )
        except Exception:
            collection = None   # collection doesn't exist yet — nothing to delete

        if collection:
            if is_file:
                # Fast path: ChromaDB supports exact-match where clauses
                try:
                    matched = collection.get(
                        where={"filepath": directory},
                        include=['metadatas']
                    )
                    ids_to_delete = matched.get('ids', []) or []
                    if ids_to_delete:
                        for i in range(0, len(ids_to_delete), 100):
                            collection.delete(ids=ids_to_delete[i:i+100])
                        chunks_removed = len(ids_to_delete)
                        files_removed  = 1
                except Exception as e:
                    errors.append(f"ChromaDB file delete: {e}")
                if not chunks_removed:
                    # 2026-12-20: the stored path can differ only in letter
                    # casing (Windows) -- match case-insensitively too.
                    try:
                        ids, seen = _scan_chunk_ids(
                            collection, lambda fp: path_equals(fp, directory))
                        if ids:
                            chunks_removed = _delete_ids(collection, ids)
                            files_removed = len(seen)
                    except Exception as e:
                        errors.append(f"ChromaDB file delete (any casing): {e}")
            else:
                # Directory path: page through metadata, gather matching IDs
                #
                # B-08 fix: we ALSO collect the unique filepaths here, because
                # by the time we finish deleting we no longer have access to
                # the metadata to count distinct files. The earlier code tried
                # to do this AFTER deletion via a comprehension over an empty
                # list (`for meta in []`) and always reported 1 file removed
                # regardless of how many it actually was.
                offset    = 0
                pagesize  = 500
                ids_to_delete   = []
                files_seen      = set()

                while True:
                    batch = collection.get(
                        limit=pagesize,
                        offset=offset,
                        include=['metadatas']
                    )
                    if not batch['ids']:
                        break
                    for doc_id, meta in zip(batch['ids'], batch['metadatas']):
                        fp = normalise_path(meta.get('filepath', ''))
                        if path_startswith(fp, directory):
                            ids_to_delete.append(doc_id)
                            files_seen.add(fp)
                    offset += pagesize
                    if len(batch['ids']) < pagesize:
                        break

                if ids_to_delete:
                    for i in range(0, len(ids_to_delete), 100):
                        collection.delete(ids=ids_to_delete[i:i+100])
                    chunks_removed = len(ids_to_delete)

                # Distinct files removed = count of unique filepaths we matched
                files_removed = len(files_seen)

    except Exception as e:
        errors.append(f"ChromaDB: {e}")

    # 4. Remove any email index entries for files inside this directory
    try:
        email_db = load_email_index()
        keys_to_remove = [k for k in email_db
                          if path_startswith(k, directory)]
        for k in keys_to_remove:
            del email_db[k]
        if keys_to_remove:
            save_email_index(email_db)
    except Exception as e:
        errors.append(f"Email index: {e}")

    return {
        'chunks_removed': chunks_removed,
        'files_removed':  files_removed,   # B-03 fix — was missing, now matches the docstring
        'errors':         errors,
    }


# ══════════════════════════════════════════════════════════════════════════════
# Index hygiene (2026-12-20): no pieces left behind that nothing shows or removes
# ══════════════════════════════════════════════════════════════════════════════
# A piece ("chunk") of the index belongs to a file. Nothing in the app lists or
# removes pieces whose file is not under a tracked entry, so such pieces stayed
# searchable forever (found: an old work folder's guide, test files, files from
# a writable folder). These helpers remove a path's pieces whatever its letter
# casing, and find / remove every piece not under a tracked entry.

def _is_real_file_path(fp: str) -> bool:
    """A Windows drive path or UNC path -- the only kind the cleanup touches.
    Anything else (no path, a synthetic source name) is never deleted."""
    s = normalise_path(fp or "")
    return (len(s) > 2 and s[1] == ":" and s[0].isalpha()) or s.startswith("\\\\")


def _scan_chunk_ids(collection, keep_fn, pagesize: int = 500):
    """Page through every chunk's metadata. Returns (ids, {filepath: count})
    for chunks where keep_fn(filepath) is True."""
    ids, files = [], {}
    offset = 0
    while True:
        batch = collection.get(limit=pagesize, offset=offset, include=['metadatas'])
        got = batch.get('ids') or []
        if not got:
            break
        for doc_id, meta in zip(got, batch.get('metadatas') or []):
            fp = (meta or {}).get('filepath', '') or ''
            if keep_fn(fp):
                ids.append(doc_id)
                files[fp] = files.get(fp, 0) + 1
        offset += pagesize
        if len(got) < pagesize:
            break
    return ids, files


def _delete_ids(collection, ids) -> int:
    for i in range(0, len(ids), 100):
        collection.delete(ids=ids[i:i + 100])
    return len(ids)


def _forget_records_under(path: str, *, exact: bool) -> None:
    """Drop tracking-DB and email-index records for a file (exact) or a folder,
    case-insensitively, so a later Update Index scan doesn't report or re-add
    them. Never touches the tracked list itself."""
    match = (lambda k: path_equals(k, path)) if exact else \
            (lambda k: path_startswith(k, path))
    try:
        db = load_tracking_database()
        changed = False
        for k in list(db):
            if match(k):
                del db[k]
                changed = True
                continue
            files_map = (db[k] or {}).get('files') or {}
            for fk in [fk for fk in files_map if match(fk)]:
                del files_map[fk]
                changed = True
        if changed:
            save_tracking_database(db)
    except Exception as e:
        print(f"⚠️  Tracking DB: {e}")
    try:
        email_db = load_email_index()
        gone = [k for k in email_db if match(k)]
        for k in gone:
            del email_db[k]
        if gone:
            save_email_index(email_db)
    except Exception as e:
        print(f"⚠️  Email index: {e}")


def purge_path_chunks(path: str, *, is_dir: bool = False) -> dict:
    """Delete every piece of one file (is_dir=False) or of everything under a
    folder (is_dir=True), matching the path case-insensitively, and forget
    its tracking records. The tracked list is NOT changed. Used when a file
    or folder is deleted, moved away or renamed.
    Returns {'chunks_removed', 'files_removed'}."""
    target = normalise_path(str(path))
    client, embedding_func = get_chroma_client()
    collection = client.get_or_create_collection(
        name=COLLECTION_NAME, embedding_function=embedding_func)
    removed, files = 0, set()
    if not is_dir:
        # Fast path: the stored path is normally exactly this one.
        try:
            hit = collection.get(where={"filepath": target}, include=[])
            exact_ids = hit.get('ids') or []
        except Exception:
            exact_ids = []
        if exact_ids:
            removed += _delete_ids(collection, exact_ids)
            files.add(target)
    if is_dir or not removed:
        # Slow path: same path with other letter casing (Windows), or a folder.
        keep = (lambda fp: path_startswith(fp, target)) if is_dir else \
               (lambda fp: path_equals(fp, target))
        ids, seen = _scan_chunk_ids(collection, keep)
        removed += _delete_ids(collection, ids)
        files.update(seen)
    _forget_records_under(target, exact=not is_dir)
    return {'chunks_removed': removed, 'files_removed': len(files)}


def find_untracked_chunks() -> dict:
    """Pieces whose file is not under any tracked entry (read-only).
    Returns {'files': {filepath: chunks}, 'chunks': n, 'kept_unknown': n}.
    Pieces without a real file path are never counted for removal
    ('kept_unknown')."""
    tracked = [normalise_path(d) for d in (load_auto_update_list() or [])]

    def untracked(fp):
        return _is_real_file_path(fp) and not any(path_startswith(fp, t) for t in tracked)

    client, embedding_func = get_chroma_client()
    collection = client.get_or_create_collection(
        name=COLLECTION_NAME, embedding_function=embedding_func)
    _ids, files = _scan_chunk_ids(collection, untracked)
    _u_ids, unknown = _scan_chunk_ids(collection, lambda fp: not _is_real_file_path(fp))
    return {'files': files, 'chunks': sum(files.values()),
            'kept_unknown': sum(unknown.values())}


def remove_untracked_chunks() -> dict:
    """Delete every piece whose file is not under a tracked entry, and the
    tracking/email records for those files. Tracked entries and files on
    disk are never touched. Re-reads the tracked list at the moment it runs.
    Returns {'chunks_removed', 'files_removed', 'files': {fp: n}}."""
    tracked = [normalise_path(d) for d in (load_auto_update_list() or [])]

    def untracked(fp):
        return _is_real_file_path(fp) and not any(path_startswith(fp, t) for t in tracked)

    client, embedding_func = get_chroma_client()
    collection = client.get_or_create_collection(
        name=COLLECTION_NAME, embedding_function=embedding_func)
    ids, files = _scan_chunk_ids(collection, untracked)
    removed = _delete_ids(collection, ids)
    # Forget tracking records outside every tracked entry, so they can't
    # bring the files back or show up as "deleted" in a later scan.
    try:
        db = load_tracking_database()
        stale = [k for k in db
                 if _is_real_file_path(k) and not any(
                     path_startswith(k, t) or path_startswith(t, k) for t in tracked)]
        for k in stale:
            del db[k]
        if stale:
            save_tracking_database(db)
    except Exception as e:
        print(f"⚠️  Tracking DB: {e}")
    for fp in files:
        _forget_records_under(fp, exact=True)
    return {'chunks_removed': removed, 'files_removed': len(files), 'files': files}


def generate_auto_update_script():
    """Generate auto-update script for all tracked directories"""
    dirs = load_auto_update_list()
    
    if not dirs:
        print("⚠️  No directories in auto-update list")
        return None
    
    # Determine platform
    is_windows = sys.platform == 'win32'
    
    if is_windows:
        script_path = Path.home() / 'AI-Prowler' / 'rag_auto_update.bat'
        script_content = generate_windows_script(dirs)
    else:
        script_path = Path.home() / 'AI-Prowler' / 'rag_auto_update.sh'
        script_content = generate_unix_script(dirs)
    
    try:
        with open(script_path, 'w') as f:
            f.write(script_content)
        
        # Make executable on Unix
        if not is_windows:
            os.chmod(script_path, 0o755)
        
        return script_path
    except Exception as e:
        print(f"❌ Error creating script: {e}")
        return None

def generate_windows_script(directories):
    """Generate Windows batch script.

    Fixed 2026-07-14: the actual update command's output (including any
    "no collection_map rule safely matches" skip warning) is now
    redirected to a persistent log file. Previously ONLY a single
    "Auto-update completed" timestamp line was ever logged — none of the
    real command output, meaning a skip warning fired by a Scheduled Task
    run (which Windows Task Scheduler executes with no visible console at
    all) was completely unreviewable; it printed to a console that didn't
    exist. The decorative "echo [i/N] Updating..." progress lines are
    deliberately left un-redirected so a manual double-click run still
    shows basic progress on screen; the detailed output (including any
    warning) always goes to the log either way.
    """
    log_path = r'%USERPROFILE%\AI-Prowler\.rag_update.log'
    script = """@echo off
REM ============================================================
REM AI Prowler Auto-Update Script
REM Auto-generated from indexed directories
REM Last updated: {timestamp}
REM
REM Full output from each update (including any scope-skip warnings)
REM is logged to: {log_path}
REM ============================================================

echo ============================================================
echo AI PROWLER AUTO-UPDATE
echo ============================================================
echo Started: %DATE% %TIME%
echo.

echo [%DATE% %TIME%] ===== Auto-update run started ===== >> "{log_path}"

""".format(timestamp=datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
          log_path=log_path)

    for i, directory in enumerate(directories, 1):
        dir_name = Path(directory).name or Path(directory).as_posix()
        script += f"""echo [{i}/{len(directories)}] Updating: {dir_name}
echo [%DATE% %TIME%] --- Updating: {directory} --- >> "{log_path}"
"{sys.executable}" "{Path(__file__).resolve()}" update "{directory}" --yes >> "{log_path}" 2>&1
if errorlevel 1 (
    echo   [FAIL] Update failed - see {log_path}
) else (
    echo   [OK] Updated
)
echo.

"""

    script += """echo ============================================================
echo COMPLETE
echo ============================================================
echo Finished: %DATE% %TIME%
echo Full log: {log_path}
echo.

echo [%DATE% %TIME%] Auto-update completed >> "{log_path}"
""".format(log_path=log_path)

    return script

def generate_unix_script(directories):
    """Generate Unix shell script"""
    script = """#!/bin/bash
# ============================================================
# AI Prowler Auto-Update Script
# Auto-generated from indexed directories
# Last updated: {timestamp}
# ============================================================

echo "============================================================"
echo "AI PROWLER AUTO-UPDATE"
echo "============================================================"
echo "Started: $(date)"
echo

""".format(timestamp=datetime.now().strftime('%Y-%m-%d %H:%M:%S'))
    
    for i, directory in enumerate(directories, 1):
        dir_name = Path(directory).name or Path(directory).as_posix()
        script += f"""echo "[{i}/{len(directories)}] Updating: {dir_name}"
if python3 rag_preprocessor.py update "{directory}" --yes; then
    echo "  ✅ Updated"
else
    echo "  ❌ Update failed"
fi
echo

"""
    
    script += """echo "============================================================"
echo "COMPLETE"
echo "============================================================"
echo "Finished: $(date)"

# Optional: Log completion
echo "[$(date)] Auto-update completed" >> ~/.rag_update.log
"""
    
    return script

def command_auto_update():
    """Run auto-update on all tracked directories"""
    dirs = load_auto_update_list()
    
    if not dirs:
        print("⚠️  No directories in auto-update list")
        print("   Index some directories first: rag index <directory>")
        return
    
    print("=" * 70)
    print("🚀 AUTO-UPDATE ALL TRACKED DIRECTORIES")
    print("=" * 70)
    print()
    print(f"Found {len(dirs)} directory(ies) to update:")
    for directory in dirs:
        print(f"  • {directory}")
    print()
    
    response = input("Update all directories? (y/n): ")
    if response.lower() != 'y':
        print("Cancelled.")
        return
    
    print()
    
    # Update each directory
    for i, directory in enumerate(dirs, 1):
        dir_name = Path(directory).name or Path(directory).as_posix()
        print(f"[{i}/{len(dirs)}] {dir_name}")
        print()
        
        try:
            command_update(directory, recursive=True, auto_confirm=True)
        except Exception as e:
            print(f"  ❌ Error: {e}")
        
        print()
    
    print("=" * 70)
    print("✅ AUTO-UPDATE COMPLETE")
    print("=" * 70)

def command_list_auto_update():
    """List directories in auto-update list"""
    dirs = load_auto_update_list()
    
    print()
    print("=" * 70)
    print("📋 AUTO-UPDATE DIRECTORY LIST")
    print("=" * 70)
    print()
    
    if not dirs:
        print("No directories in auto-update list.")
        print()
        print("Directories are added automatically when you run:")
        print("  rag index <directory>")
        print()
    else:
        print(f"Found {len(dirs)} directory(ies):")
        print()
        for i, directory in enumerate(dirs, 1):
            print(f"  {i}. {directory}")
        print()
        print("These directories will be updated when you run:")
        print("  rag auto-update")
        print()
        print("Or generate a script:")
        print("  rag generate-script")
        print()

def command_generate_script():
    """Generate auto-update script"""
    dirs = load_auto_update_list()
    
    if not dirs:
        print("⚠️  No directories in auto-update list")
        print("   Index some directories first: rag index <directory>")
        return
    
    print()
    print("=" * 70)
    print("📝 GENERATING AUTO-UPDATE SCRIPT")
    print("=" * 70)
    print()
    print(f"Including {len(dirs)} directory(ies):")
    for directory in dirs:
        print(f"  • {directory}")
    print()
    
    script_path = generate_auto_update_script()
    
    if script_path:
        print(f"✅ Script created: {script_path}")
        print()
        print("To use:")
        if sys.platform == 'win32':
            print(f"  1. Double-click: {script_path}")
            print(f"  2. Or schedule in Task Scheduler")
        else:
            print(f"  1. Run: {script_path}")
            print(f"  2. Or schedule in cron/launchd")
        print()

def command_config(args):
    """Configure RAG settings"""
    global OLLAMA_MODEL
    
    if args.show:
        # Show current configuration
        print()
        print("=" * 70)
        print("⚙️  CURRENT CONFIGURATION")
        print("=" * 70)
        print()
        print(f"Model: {OLLAMA_MODEL}")
        print(f"Ollama URL: {OLLAMA_URL}")
        print(f"Block size: {CHUNK_PIECES} word pieces (about 100 words)")
        print(f"Block overlap: {CHUNK_PIECES_OVERLAP} word pieces")
        print(f"Context window: {get_model_context_window(OLLAMA_MODEL):,} tokens")
        print(f"Optimal chunks: {calculate_optimal_chunks(OLLAMA_MODEL)}")
        print()
        print(f"Config file: {CONFIG_FILE}")
        print()
        return
    
    if args.list_models:
        # List available models
        print()
        print("=" * 70)
        print("📋 AVAILABLE MODELS")
        print("=" * 70)
        print()
        print("Llama 3.2 (Recommended):")
        print("  • llama3.2:1b   - 128K context, fastest")
        print("  • llama3.2:3b   - 128K context, balanced")
        print()
        print("Llama 3.1:")
        print("  • llama3.1:8b   - 128K context, high quality")
        print("  • llama3.1:70b  - 128K context, best quality (slow)")
        print()
        print("Qwen 2.5:")
        print("  • qwen2.5:0.5b  - 32K context, ultra-fast")
        print("  • qwen2.5:7b    - 128K context, excellent")
        print("  • qwen2.5:14b   - 128K context, very good")
        print()
        print("Mistral:")
        print("  • mistral:7b    - 32K context, good quality")
        print("  • mixtral:8x7b  - 32K context, excellent")
        print()
        print("To install a model:")
        print("  ollama pull <model-name>")
        print()
        print("To set as default:")
        print("  rag config --model <model-name>")
        print()
        return
    
    if args.model:
        # Set model
        print()
        print("=" * 70)
        print("⚙️  UPDATING CONFIGURATION")
        print("=" * 70)
        print()
        
        # Check if model is available
        print(f"Checking if {args.model} is available...")
        try:
            response = requests.get(f"{OLLAMA_URL}/api/tags", timeout=5)
            models = response.json().get('models', [])
            model_names = [m['name'] for m in models]
            
            if args.model not in model_names:
                print()
                print(f"⚠️  Model '{args.model}' not found locally")
                print()
                print("Install it first:")
                print(f"  ollama pull {args.model}")
                print()
                return
        except:
            print("⚠️  Could not connect to Ollama to verify model")
            print("   Saving configuration anyway...")
        
        # Save configuration
        if save_config(model=args.model):
            OLLAMA_MODEL = args.model
            
            print()
            print(f"✅ Model set to: {args.model}")
            print(f"   Context window: {get_model_context_window(args.model):,} tokens")
            print(f"   Optimal chunks: {calculate_optimal_chunks(args.model)}")
            print()
            print("Configuration saved!")
            print()
        else:
            print()
            print("❌ Could not save configuration")
            print()

def command_license():
    """Manage license key"""
    
    current_license = load_license_key()
    
    print()
    print("=" * 70)
    print("🔑 LICENSE MANAGEMENT")
    print("=" * 70)
    print()
    
    if current_license and validate_license_key(current_license):
        print(f"Current license: {current_license}")
        print("Status: ✅ Valid")
        print()
        print(f"Machine ID: {generate_machine_id()}")
        print()
        
        response = input("Enter new license key? (y/n): ")
        if response.lower() != 'y':
            return
        print()
    
    # Prompt for new license
    if not prompt_for_license():
        sys.exit(1)

# ═══════════════════════════════════════════════════════════
# MAIN FUNCTION
# ═══════════════════════════════════════════════════════════

def main():
    parser = argparse.ArgumentParser(
        description="AI Prowler Document Preprocessor",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Index documents (automatically sets up tracking)
  python rag_preprocessor.py index ~/Documents
  python rag_preprocessor.py index /path/to/unity/project --no-recursive
  
  # Ask questions
  python rag_preprocessor.py query "What is NEAT mutation rate?"
  python rag_preprocessor.py query "How does elite preservation work?" -n 5
  
  # Manage database
  python rag_preprocessor.py list
  python rag_preprocessor.py stats
  python rag_preprocessor.py clear
  
  # Keep index up-to-date (check + update in one command)
  python rag_preprocessor.py update ~/Documents
  python rag_preprocessor.py update ~/Documents --yes  # Skip confirmation
  
  # Auto-update all tracked directories
  python rag_preprocessor.py auto-update             # Update all at once
  python rag_preprocessor.py list-dirs               # Show tracked directories
  python rag_preprocessor.py generate-script         # Create update script
  
  # Manual tracking (optional - index does this automatically)
  python rag_preprocessor.py scan ~/Documents
  python rag_preprocessor.py check ~/Documents
  
  # Check setup
  python rag_preprocessor.py test
        """
    )
    
    subparsers = parser.add_subparsers(dest='command', help='Command to run')
    
    # Index command
    index_parser = subparsers.add_parser('index', help='Index documents from directory')
    index_parser.add_argument('directory', help='Directory containing documents')
    index_parser.add_argument('--no-recursive', action='store_true',
                             help='Do not search subdirectories')
    
    # Query command
    query_parser = subparsers.add_parser('query', help='Ask a question about indexed documents')
    query_parser.add_argument('question', help='Question to ask')
    query_parser.add_argument('-n', '--num-contexts', type=int, default=3,
                            help='Number of context chunks to use (default: 3)')
    query_parser.add_argument('--quiet', action='store_true',
                            help='Less verbose output')
    
    # List command
    subparsers.add_parser('list', help='List all indexed files')
    
    # Stats command
    subparsers.add_parser('stats', help='Show database statistics')
    
    # Clear command
    clear_parser = subparsers.add_parser('clear', help='Clear all indexed documents')
    clear_parser.add_argument('--force', action='store_true',
                            help='Skip confirmation prompt')
    
    # Test command
    subparsers.add_parser('test', help='Test connection to Ollama')
    
    # Auto-update commands
    subparsers.add_parser('auto-update', help='Update all tracked directories')
    subparsers.add_parser('list-dirs', help='List directories in auto-update list')
    subparsers.add_parser('generate-script', help='Generate auto-update script')
    
    # Configuration commands
    config_parser = subparsers.add_parser('config', help='Configure RAG settings')
    config_parser.add_argument('--model', help='Set Ollama model')
    config_parser.add_argument('--list-models', action='store_true', help='List available models')
    config_parser.add_argument('--show', action='store_true', help='Show current configuration')
    
    # License command
    subparsers.add_parser('license', help='Enter or check license key')
    
    # Scan command
    scan_parser = subparsers.add_parser('scan', help='Scan directory for new/modified files')
    scan_parser.add_argument('directory', help='Directory to scan')
    scan_parser.add_argument('--no-recursive', action='store_true',
                            help='Do not search subdirectories')
    
    # Check command
    check_parser = subparsers.add_parser('check', help='Quick check for changes')
    check_parser.add_argument('directory', help='Directory to check')
    check_parser.add_argument('--no-recursive', action='store_true',
                             help='Do not search subdirectories')
    
    # Update command
    update_parser = subparsers.add_parser('update', help='Check for changes and update index')
    update_parser.add_argument('directory', help='Directory to update')
    update_parser.add_argument('--no-recursive', action='store_true',
                               help='Do not search subdirectories')
    update_parser.add_argument('--yes', '-y', action='store_true',
                               help='Skip confirmation prompt')
    
    args = parser.parse_args()
    
    # Execute command
    if args.command == 'index':
        recursive = not args.no_recursive
        index_directory(args.directory, recursive=recursive)
        
    elif args.command == 'query':
        rag_query(args.question, n_contexts=args.num_contexts, 
                 verbose=not args.quiet)
        
    elif args.command == 'list':
        list_indexed_files()
        
    elif args.command == 'stats':
        show_stats()
        
    elif args.command == 'clear':
        clear_database(confirm=args.force)
        
    elif args.command == 'test':
        print("\n🔧 Testing Ollama connection...")
        if check_ollama_available():
            print("✅ Ollama is running and accessible")
            print(f"   URL: {OLLAMA_URL}")
            print(f"   Model: {OLLAMA_MODEL}")
        else:
            print("❌ Cannot connect to Ollama")
            print("   Please start Ollama: ollama serve")
            print(f"   Or check URL: {OLLAMA_URL}")
    
    elif args.command == 'scan':
        recursive = not args.no_recursive
        command_scan(args.directory, recursive=recursive)
    
    elif args.command == 'check':
        recursive = not args.no_recursive
        command_check(args.directory, recursive=recursive)
    
    elif args.command == 'update':
        recursive = not args.no_recursive
        auto_confirm = args.yes if hasattr(args, 'yes') else False
        command_update(args.directory, recursive=recursive, auto_confirm=auto_confirm)
    
    elif args.command == 'auto-update':
        command_auto_update()
    
    elif args.command == 'list-dirs':
        command_list_auto_update()
    
    elif args.command == 'generate-script':
        command_generate_script()
    
    elif args.command == 'config':
        command_config(args)
    
    elif args.command == 'license':
        command_license()
        
    else:
        parser.print_help()

if __name__ == "__main__":
    # Check license before running (if required)
    if LICENSE_REQUIRED and not check_license():
        if not prompt_for_license():
            print("License required. Exiting.")
            sys.exit(1)
    
    main()
