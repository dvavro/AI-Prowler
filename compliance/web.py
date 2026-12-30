"""compliance/web.py - reading a public web page as plain text, and checking a quote is on it (2026-12-09).

The License Research and Change Watch agents never trust a rule the AI reports
until AI-Prowler itself has read the source page and found the quoted words on
it. fetch_text() is that read; quote_on_page() is that check. Tests replace
FETCH_TEXT so nothing reaches the network.
"""

from __future__ import annotations

import hashlib
import re
import threading
import urllib.error
import urllib.parse
import urllib.request
from html.parser import HTMLParser

TIMEOUT = 20
MAX_BYTES = 3_000_000
PDF_BYTES, PDF_PAGES = 15_000_000, 200
UA = "Mozilla/5.0 (compatible; AI-Prowler compliance check; +https://ai-prowler.com)"


_PDF_LOCK = threading.Lock()


class _Text(HTMLParser):
    SKIP = {"script", "style", "noscript", "svg", "head", "template"}
    BLOCK = {"p", "div", "br", "li", "tr", "td", "th", "h1", "h2", "h3", "h4", "h5", "h6", "section", "article",
             "table", "ul", "ol", "dd", "dt", "blockquote", "pre"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts, self.skip = [], 0

    def handle_starttag(self, tag, attrs):
        if tag in self.SKIP:
            self.skip += 1
        elif tag in self.BLOCK:
            self.parts.append("\n")

    def handle_endtag(self, tag):
        if tag in self.SKIP and self.skip:
            self.skip -= 1
        elif tag in self.BLOCK:
            self.parts.append("\n")

    def handle_data(self, data):
        if not self.skip:
            self.parts.append(data)


def html_to_text(html: str) -> str:
    p = _Text()
    try:
        p.feed(html)
        p.close()
    except Exception:  # noqa: BLE001 - a broken page still gives what was read
        pass
    text = "".join(p.parts)
    lines = [re.sub(r"[ \t ]+", " ", ln).strip() for ln in text.splitlines()]
    return "\n".join(ln for ln in lines if ln)


def pdf_to_text(raw: bytes) -> str:
    """The words of a PDF (2026-12-27: most states publish their rate tables, rules and forms as PDFs). "" for a scan."""
    import pypdfium2 as pdfium
    try:
        from estimator.plan_engine.pdf_pages import PDFIUM_LOCK as lock       # PDFium does one thing at a time
    except Exception:  # noqa: BLE001 - without the Estimator
        lock = _PDF_LOCK
    parts = []
    with lock:
        doc = pdfium.PdfDocument(raw)
        try:
            for i in range(min(len(doc), PDF_PAGES)):
                page = doc[i]
                words = page.get_textpage()
                parts.append(words.get_text_range())
                words.close()
                page.close()
        finally:
            doc.close()
    lines = [re.sub(r"[ \t\u00a0\ufffe]+", " ", ln).strip() for ln in "\n".join(parts).splitlines()]
    return "\n".join(ln for ln in lines if ln)


def _http_text(url: str) -> tuple[str | None, str]:
    """(text, '') or (None, why)."""
    import os
    if os.environ.get("PYTEST_CURRENT_TEST") or os.environ.get("COMPLIANCE_OFFLINE"):
        return None, "offline (tests)"
    if not re.match(r"^https?://", url or "", re.I):
        return None, "not a web address"
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "text/html,text/plain,*/*"})
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
            ctype = (r.headers.get("Content-Type") or "").lower()
            pdf = "pdf" in ctype or urllib.parse.urlparse(url).path.lower().endswith(".pdf")
            raw = r.read(PDF_BYTES if pdf else MAX_BYTES)
            if raw[:4] == b"%PDF" and len(raw) == MAX_BYTES:
                raw += r.read(PDF_BYTES - MAX_BYTES)
    except urllib.error.HTTPError as e:
        return None, f"HTTP {e.code}"
    except Exception as e:  # noqa: BLE001
        return None, f"could not reach the page ({type(e).__name__})"
    if "pdf" in ctype or raw[:4] == b"%PDF":
        try:
            words = pdf_to_text(raw)
        except Exception as e:  # noqa: BLE001 - damaged, password, or no PDF reader
            return None, f"the page is a PDF that couldn't be read ({type(e).__name__})"
        return (words, "") if len(words) > 40 else (None, "the page is a scanned PDF (a picture, no words to read)")
    charset = "utf-8"
    m = re.search(r"charset=([\w-]+)", ctype)
    if m:
        charset = m.group(1)
    body = raw.decode(charset, errors="replace")
    return (html_to_text(body) if "html" in ctype or "<html" in body[:2000].lower() else body.strip()), ""


FETCH_TEXT = _http_text     # tests monkeypatch this


def fetch_text(url: str) -> tuple[str | None, str]:
    try:
        return FETCH_TEXT(url)
    except Exception as e:  # noqa: BLE001
        return None, f"could not read the page ({type(e).__name__})"


class _Links(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.out, self.href, self.words, self.before = [], None, [], ""

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self.href, self.words = dict(attrs).get("href"), []

    def handle_data(self, data):
        if self.href:
            self.words.append(data)
        else:
            self.before = (self.before + " " + data)[-600:]

    def handle_endtag(self, tag):
        if tag == "a" and self.href:
            words = " ".join("".join(self.words).split())
            if len(words) < 10:                      # "PDF", "here": what it is stands before it, in the same row of a list of forms
                words = f"{' '.join(self.before.split())[-160:]} {words}".strip()
            else:
                self.before = ""
            self.out.append((words, self.href))
            self.href = None


def _http_links(url: str) -> list[tuple[str, str]]:
    import os
    if os.environ.get("PYTEST_CURRENT_TEST") or os.environ.get("COMPLIANCE_OFFLINE") or not re.match(r"^https?://", url or "", re.I):
        return []
    with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "text/html,*/*"}), timeout=TIMEOUT) as r:
        base, raw = r.geturl(), r.read(MAX_BYTES)
    if raw[:4] == b"%PDF":
        return []
    p = _Links()
    p.feed(raw.decode("utf-8", errors="replace"))
    return [(words, urllib.parse.urljoin(base, href)) for words, href in p.out]


FETCH_LINKS = _http_links    # tests monkeypatch this


def fetch_links(url: str) -> list[tuple[str, str]]:
    """[(its words, full address)] for the links on a page; [] when it can't be read."""
    try:
        return FETCH_LINKS(url)
    except Exception:  # noqa: BLE001
        return []


def _norm(s: str) -> str:
    s = (s or "").lower().replace("’", "'").replace("‘", "'").replace("“", '"').replace("”", '"')
    s = s.replace("–", "-").replace("—", "-")
    return re.sub(r"[^a-z0-9$%.,'\"-]+", " ", s).strip()


def quote_on_page(quote: str, text: str | None) -> bool:
    """True when the quoted words (at least 6 of them) appear on the page, ignoring spacing, case and punctuation
    style. A short quote proves nothing, so it never counts."""
    q = _norm(quote)
    if not text or len(q.split()) < 6:
        return False
    return q in _norm(text)


def fingerprint(text: str) -> str:
    return hashlib.sha256(_norm(text).encode("utf-8")).hexdigest()


OFFICIAL = ("gov", "us", "mil", "floridarevenue.com", "myfloridalicense.com", "kslegislature.org",      # states' own sites that aren't .gov
            "law.cornell.edu", "municode.com", "amlegal.com", "ecode360.com")


def is_official(url: str) -> bool:
    """A government web address (.gov / .us / .mil), or an official code library that publishes local codes. Only the END of the host name says whose
    site it is: tax.georgia.gov.example.com and example.com/?x=.gov are example.com's (2026-12-27: those counted as official)."""
    try:
        parts = urllib.parse.urlsplit(str(url or "").strip())
        host = (parts.hostname or "").rstrip(".")
    except ValueError:
        return False
    return parts.scheme in ("http", "https") and any(host.endswith("." + end) or host == end for end in OFFICIAL)
