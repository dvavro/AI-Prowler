"""
doc_compare_addenda.py
======================
Checking addenda against a document and its next revision (2026-12-23, David: "it needs to check
addendum and check that for correctness"). Used by doc_compare.py; no AI, no guessing.

An addendum is a list of instructions ("Section 07 52 16, Paragraph 1.2.A: Delete "20 year" and
insert "10 year"."). Each one is read into: section, paragraph, delete / change / add, the old words
and the new words. Then:
  - is the addendum itself right?  The section exists in the old document, and the words it says to
    change are really there (a wrong section number or a misquote is common).
  - was it carried out?  The new words are in the new revision and the old words are gone.
  - what else changed?  Changes in the new revision that no addendum mentions.
Without a new revision (many agencies only send the addendum) the first part still runs.
An instruction it can't read into exact words is marked "check", never guessed.
"""
from __future__ import annotations

import re

import doc_compare as dc

STATUS = {
    "done": "carried out",
    "not_done": "NOT carried out in the new revision",
    "partly": "only partly carried out",
    "replaced": "changed again by a later addendum",
    "ready": "fits the old document",
    "problem": "doesn't fit the old document",
    "check": "check by eye",
    "notice": "notice (dates, bidding, answers)",
}
_CSI = re.compile(rf"(?<![\d.])({dc._CSI})(?![\d])")
_PARA = re.compile(r"\b(?i:sub-?paragraphs?|paragraphs?|paras?\.?|articles?|items?|clauses?|parts?)\s+"
                   r"(\d{1,2}(?:\.\d{1,2})*(?:[.\-\s]?\(?[A-Z]\)?(?![A-Za-z]))?(?:[.\-\s]?\(?\d{1,2}\)?(?![\d/]))?(?:[.\-\s]?\(?[a-z]\)?(?![A-Za-z]))?)")
_START = re.compile(r"^(?:(?:Specification\s+|Spec\.?\s+)?SECTION\b|(?:In\s+)?(?:Paragraph|Article|Part|Item)\s+\d|"
                    r"(?:Delete|Remove|Strike|Replace|Substitute|Revise|Change|Modify|Add|Insert|Include|Clarif\w+|Question|Answer|Q\d*[.:]|A\d*[.:]))", re.I)
_DEL = re.compile(r"\b(?:delete[ds]?|remove[ds]?|strike|omit(?:ted)?)\b", re.I)
_CHG = re.compile(r"\b(?:replace[ds]?|substitute[ds]?|revise[ds]?|change[ds]?|modif(?:y|ied)|to read|in lieu of)\b", re.I)
_ADD = re.compile(r"\b(?:add(?:ed|s)?|insert(?:ed|s)?|include the following|append)\b", re.I)
_NOTICE = re.compile(r"\b(?:bid (?:date|opening|due)|bids? (?:are|is|will be) due|pre-?bid|question|answer|clarif|acknowledg|"
                     r"receipt of this addendum|deadline|extended|postponed)\b", re.I)
_CURLY = re.compile(r"“([^”]{2,}?)”")
# straight quotes; a " after a digit is an inch mark when the next " closes the quote ("1/2" thick board")
_STRAIGHT = re.compile(r'(?:(?<=[\s(:])|^)"((?:[^"]|(?<=\d)"(?=[^"]*[^\s("]"))+)"(?=[\s.,;:)]|$)')


def _tok(s: str) -> str:
    return " " + " ".join(w for w in (dc.key(x).strip(".,;:()'\"").lower() for x in s.split()) if w) + " "


def _count(needle: str, hay: str) -> int:
    n = _tok(needle)
    c = hay.count(n)
    if not c and len(n) > 14:                          # a word split at a line end
        c = hay.replace(" ", "").count(n.replace(" ", ""))
    return c


def _quotes(t: str) -> list:
    out = [(m.start(), m[1].strip(" ,;")) for m in _CURLY.finditer(t)] or [(m.start(), m[1].strip(" ,;")) for m in _STRAIGHT.finditer(t)]
    return [q for _p, q in sorted(out) if q]


def _texts(t: str) -> tuple:
    """(kind, old words, new words) of one instruction."""
    d, c, a = _DEL.search(t), _CHG.search(t), _ADD.search(t)
    q = _quotes(t)
    m_read = re.search(r"\bto read(?:\s+as\s+follows)?\s*[:,]?\s*(.+)$", t, re.I | re.S)
    if q:
        if len(q) >= 2 and (c or (d and a)):
            first = re.search(r"\bin lieu of\b", t, re.I)
            return ("change", q[1], q[0]) if first and t.find(q[1]) > first.start() > t.find(q[0]) else ("change", q[0], q[1])
        if d and not a and not c:
            return "delete", q[0], ""
        if m_read or (a and not d):
            return ("change" if m_read or c else "add"), "", q[-1]
        if d or c:
            return ("delete" if d else "change"), q[0], ""
        return "", "", ""
    for pat in (r"\bfrom\s+(.{1,90}?)\s+to\s+(.{1,90}?)(?:[.;]|$)", r"\breplace\s+(.{1,90}?)\s+with\s+(.{1,90}?)(?:[.;](?:\s|$)|$)",
                r"\bdelete\s+(.{1,90}?)\s+and\s+(?:insert|substitute|replace with|add)\s+(.{1,90}?)(?:[.;](?:\s|$)|$)"):
        m = re.search(pat, t, re.I)
        if m and c or m and d:
            return "change", m[1].strip(), m[2].strip()
    if m_read and len(m_read[1].split()) >= 3:
        return "change", "", m_read[1].strip().strip('"')
    if a and not d and not c:
        m = re.search(r"(?:following[^:]{0,40}:|\b[Aa]dd[^:]{0,60}:)\s*(.+)$", t, re.S)
        return "add", "", (m[1].strip() if m and len(m[1].split()) >= 3 else "")
    if c or (d and a):
        return "change", "", ""
    return ("delete", "", "") if d else ("", "", "")


def _para(t: str) -> str:
    m = _PARA.search(t)
    if not m:
        return ""
    return ".".join(re.findall(r"\d+(?:\.\d+)*|[A-Za-z]", re.sub(r"[()]", " ", m[1]))) if m else ""


_REAL_SEC = re.compile(r"(PART\s+1\b|1\.0?1\s)", re.I)
_OTHER_HEAD = re.compile(r"^(?:ARTICLE|CHAPTER|APPENDIX|EXHIBIT)\s+(?:[IVXLCDM]+|\d+|[A-Z])\b|^(?:TABLE OF CONTENTS|PROJECT MANUAL)\b")


def number_in(doc: dc.Doc) -> str:
    """The number of an addendum file, from its first lines."""
    return next((dc.addendum_no(t) for t, _p, _s in doc.lines[:15] if dc.addendum_no(t)), "")


def bound(doc: dc.Doc) -> list:
    """Addenda bound INTO a spec (2026-12-23, David: "what if the addendum is in the spec?"): [{no, items}]. Their lines are
    taken out of the document, so they are read as instructions and the spec's own text is compared without them. Only a part
    headed "ADDENDUM NO. n" (on the page or in its page header) with instructions in it counts; a mention never does. What
    isn't an instruction is kept as "check by eye", so nothing disappears."""
    lines, found, i = doc.lines, [], 0
    total = len(lines)
    while i < total:
        no = dc.addendum_no(lines[i][0])
        if not no:
            i += 1
            continue
        j = i + 1
        while j < total:
            t = lines[j][0]
            other = dc.addendum_no(t)
            if (other and other != no) or _OTHER_HEAD.match(t) or (
                    dc._SEC_LINE.match(t) and any(_REAL_SEC.match(x[0]) for x in lines[j + 1:j + 9])):
                break
            j += 1
            if re.match(r"END OF ADDENDUM\b", t, re.I):
                break
        found.append((no, set(range(i, j))))
        i = j
    have = {n for n, _s in found}
    for no in sorted(set(doc.headed.values()) - have):              # "ADDENDUM NO. 1" only in the page header
        pages = {p for p, n in doc.headed.items() if n == no}
        found.append((no, {k for k, x in enumerate(lines) if x[1] in pages}))
    out, gone = [], set()
    for no, idx in found:
        if not idx or len(idx) > 0.6 * total:                        # the file IS an addendum
            continue
        part = dc.Doc(doc.name)
        part.lines = [lines[k] for k in sorted(idx) if not dc.addendum_no(lines[k][0])]
        items = read(part, f"Addendum {no}, inside {doc.name}", keep_all=True)
        if not any(x["kind"] not in ("notice", "other") and (x["section"] or x["para"]) for x in items):
            continue
        gone |= idx
        same = next((o for o in out if o["no"] == no), None)
        if same:
            same["items"] += items
        else:
            out.append({"no": no, "items": items})
    if gone:
        keep = [k for k in range(total) if k not in gone]
        doc.starts = {next((n for n, k in enumerate(keep) if k >= at), len(keep)): s for at, s in doc.starts.items() if at not in gone}
        doc.lines = [lines[k] for k in keep]
    return out


def read(doc: dc.Doc, name: str, keep_all: bool = False) -> list:
    """The addendum's instructions, in order. keep_all: also the sentences that aren't instructions ("other")."""
    clauses = []
    for t, p, _s in doc.lines:
        m = dc._MARK.match(t)
        body = t[m.end():] if m else t
        if m or _START.match(body) or not clauses:
            clauses.append([p, body])
        else:
            clauses[-1][1] += " " + t
    out, sec = [], ""
    for i, (p, t) in enumerate(clauses):
        head = _CSI.search(t)
        if head and re.search(r"\bsection\b", t[:head.start() + 1] + " " + t[max(0, head.start() - 30):head.start()], re.I) or \
                (head and head.start() == 0):
            sec = dc.csi(head[1])
        kind, old, new = _texts(t)
        if kind and not old and not new and t.rstrip().endswith(":") and i + 1 < len(clauses) and \
                not _texts(clauses[i + 1][1])[0]:
            new = clauses[i + 1][1].strip().strip('"“”')            # "Add the following:" / the text on its own
            t += " " + clauses[i + 1][1]
            clauses[i + 1][1] = ""
            if kind == "delete":
                old, new = new, ""
        if not t.strip():
            continue
        other = not kind and not _NOTICE.search(t)
        if other and not (keep_all and len(t.split()) >= 8):
            continue
        whole = bool(re.search(r"\b(?:in its entirety|entire section|(?:delete|add|insert)(?:\s+the)?(?:\s+(?:new|attached|following))*\s+(?:specification\s+)?section\b)", t, re.I)) \
            and not _para(t) and not old and bool(head)
        out.append({"addendum": name, "page": p, "section": sec if kind else "", "para": _para(t) if kind else "",
                    "kind": "section_" + ("add" if kind == "add" else "delete" if kind == "delete" else "change") if whole and kind
                    else kind or ("other" if other else "notice"), "old": old[:600], "new": new[:1200], "text": t.strip()[:900]})
    for n, x in enumerate(out, 1):
        x["n"] = n
    return out


class _Text:
    """A document's words by section and paragraph, for looking phrases up."""

    def __init__(self, secs: dict):
        self.secs = secs
        self.by = {k: _tok(" ".join(u.label + " " + u.text for u in s.units)) for k, s in secs.items()}
        self.all = " ".join(self.by.values())

    def scope(self, sec: str, para: str) -> str:
        s = self.secs.get(sec)
        if s is None:
            return self.all if not sec else ""
        if para:
            want = para.upper()
            hit = [u for u in s.units if u.where.upper() == want or u.where.upper().startswith(want + ".")]
            if hit:
                return _tok(" ".join(u.label + " " + u.text for u in hit))
        return self.by[sec]

    def elsewhere(self, words: str, sec: str) -> list:
        return [self.secs[k].name for k, t in self.by.items() if k != sec and _count(words, t)]


def check(items: list, old_secs: dict, new_secs: dict | None) -> list:
    """Every instruction with its status and why."""
    A, B = _Text(old_secs), _Text(new_secs) if new_secs is not None else None
    for i, x in enumerate(items):
        x["status"], x["why"] = _one(x, A, B)
        if x["status"] in ("not_done", "partly") and x["section"]:
            later = next((y for y in items[i + 1:] if y["section"] == x["section"] and y["addendum"] != x["addendum"]
                          and (y["para"] == x["para"] or not y["para"]) and y["kind"] != "notice"), None)
            if later:
                x["status"], x["why"] = "replaced", f"{later['addendum']} changes the same place again."
    return items


def _one(x: dict, A: _Text, B: _Text | None) -> tuple:
    kind, sec, old, new = x["kind"], x["section"], x["old"], x["new"]
    if kind == "other":
        return "check", "AI-Prowler couldn't read this as an instruction. Read it yourself."
    if sec and not any(re.match(r"\d\d \d\d \d\d|\d{5}", k) for k in A.secs):
        if kind.startswith("section_"):
            return "check", "This document has no section numbers to look this up by."
        sec = ""                                       # the document isn't cut by these numbers: look everywhere
    if kind == "notice":
        return "notice", ""
    if kind == "section_add":
        if B is None:
            return ("problem", f"Section {sec} is already in the old document.") if sec in A.secs else ("ready", "")
        return ("done", "") if sec in B.secs else ("not_done", f"Section {sec} is not in the new revision.")
    if sec and sec not in A.secs:
        if B is not None and sec in B.secs and kind == "add":
            return "done", ""
        return "problem", f"The old document has no Section {sec}. The section number may be wrong."
    if kind == "section_delete":
        if B is None:
            return "ready", ""
        return ("not_done", f"Section {sec} is still in the new revision.") if sec in B.secs else ("done", "")
    a = A.scope(sec, x["para"])
    if old and not _count(old, a):
        in_sec = sec and _count(old, A.by.get(sec, ""))
        other = [] if in_sec else A.elsewhere(old, sec)
        if in_sec:
            note = f"The words are in Section {sec}, but not in paragraph {x['para']}."
            a = A.by[sec]
        elif other:
            note = "The words to change are in " + "; ".join(other[:3]) + " instead."
        else:
            note = "The words it says to change are not in the old document. Check the quote."
        if B is None or not (new and _count(new, B.scope(sec, x["para"]) or B.all)):
            return "problem", note
        return "done", note
    if B is None:
        return ("ready", "") if old or new else ("check", "No exact words could be read from this instruction.")
    if not old and not new:
        return "check", "No exact words could be read from this instruction."
    b = B.scope(sec, x["para"])
    if new and not _count(new, b) and sec and _count(new, B.by.get(sec, "")):
        b = B.by[sec]
        a = A.by[sec]
    has_new = bool(new) and _count(new, b) > 0
    gone = True
    if old:
        inside = _count(old, _tok(new)) if new else 0
        gone = _count(old, b) - _count(new, b) * inside < max(1, _count(old, a)) if new else _count(old, b) < _count(old, a)
    if new and not has_new:
        extra = " The old words are still there." if old and not gone else " The old words are gone, though." if old else ""
        return "not_done", "The new words are not in the new revision." + extra
    if old and not gone:
        return ("partly", "The new words are there, but the old words are still there too.") if new else \
            ("not_done", "The words are still in the new revision.")
    return "done", ""


def uncovered(changes: list, items: list) -> list:
    """Numbers of the changes no addendum instruction accounts for."""
    live = [x for x in items if x["kind"] != "notice"]
    out = []
    for c in changes:
        if c["kind"] in ("minor", "moved", "table_text", "picture_text"):
            continue
        sec = c.get("id", "")
        where = str(c.get("new_where") or c.get("old_where") or "").upper()
        said = _tok(f"{c.get('old') or ''} {c.get('new') or ''}")
        ok = False
        for x in live:
            if x["section"] and x["section"] != sec:
                continue
            if x["kind"].startswith("section_"):
                ok = True
            elif (x["new"] and (_count(x["new"], said) or (c.get("new") and _tok(c["new"]) in _tok(x["new"])))) or \
                    (x["old"] and c.get("old") and (_count(x["old"], _tok(c["old"])) or _tok(c["old"]) in _tok(x["old"]))):
                ok = True
            elif not x["old"] and not x["new"] and x["section"] and (not x["para"] or where.startswith(x["para"].upper())):
                ok = True
            if ok:
                c.setdefault("addenda", []).append(x["n"])
                break
        if not ok:
            out.append(c["n"])
    return out
