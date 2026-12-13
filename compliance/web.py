"""compliance/web.py - reading a public web page as plain text, and checking a quote is on it (2026-12-09).

The License Research and Change Watch agents never trust a rule the AI reports
until AI-Prowler itself has read the source page and found the quoted words on
it. fetch_text() is that read; quote_on_page() is that check. Tests replace
FETCH_TEXT so nothing reaches the network.
"""

from __future__ import annotations

import hashlib
import re
import urllib.error
import urllib.request
from html.parser import HTMLParser

TIMEOUT = 20
MAX_BYTES = 3_000_000
UA = "Mozilla/5.0 (compatible; AI-Prowler compliance check; +https://ai-prowler.com)"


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
            raw = r.read(MAX_BYTES)
    except urllib.error.HTTPError as e:
        return None, f"HTTP {e.code}"
    except Exception as e:  # noqa: BLE001
        return None, f"could not reach the page ({type(e).__name__})"
    if "pdf" in ctype or raw[:4] == b"%PDF":
        return None, "the page is a PDF (not read automatically yet)"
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


def is_official(url: str) -> bool:
    """A government web address (.gov / .us / .mil), or an official code library that publishes local codes."""
    host = re.sub(r"^https?://", "", (url or "").lower()).split("/")[0].split(":")[0]
    return (host.endswith(".gov") or host.endswith(".us") or host.endswith(".mil") or ".gov." in host
            or host.endswith("law.cornell.edu") or "legislature" in host or host.startswith("legis.")
            or host.endswith("municode.com") or host.endswith("amlegal.com") or host.endswith("ecode360.com"))
