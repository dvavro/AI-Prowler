"""compliance/screen.py - a bid's requirements checked against the business's credentials (2026-12-09).

Shared by the CRM's bid screen (crm_bids) and the Estimator's Bid Package agent,
so both say the same thing. Each requirement comes back met yes / no / unknown
with why. Insurance and bonds compare amounts; licenses, registrations and
certifications match words in the credential's name, category and issuer.
Anything that can't be decided is "unknown" - never "yes".
"""

from __future__ import annotations

import datetime
import re

from compliance import credentials

KINDS = ("license", "insurance", "bond", "registration", "certification", "experience", "form", "other")
_STOP = {"must", "have", "with", "required", "proof", "provide", "certificate", "current", "valid", "copy", "submit",
         "bidder", "bidders", "shall", "proposal"}


def amount(v):
    """'$1,000,000', '1M', '$500k' -> dollars, or None."""
    m = re.search(r"\$?\s*([\d,]+(?:\.\d+)?)\s*(k|m|million|thousand)?\b", str(v or ""), re.I)
    if not m:
        return None
    n = float(m.group(1).replace(",", ""))
    mult = (m.group(2) or "").lower()
    return n * (1_000_000 if mult in ("m", "million") else 1_000 if mult in ("k", "thousand") else 1)


def _words(text) -> set:
    return set(re.findall(r"[a-z]{4,}", str(text or "").lower())) - _STOP


def screen(creds: list, reqs: list, on_date: str | None = None) -> list:
    day = on_date or datetime.date.today().isoformat()
    live = [c for c in creds if c.get("is_active", 1) and not (c.get("expires_on") and str(c["expires_on"])[:10] < day)]
    out = []
    for r in reqs or []:
        if not isinstance(r, dict):
            r = {"item": str(r)}
        item = str(r.get("item") or r.get("text") or "").strip()
        kind = r.get("kind") if r.get("kind") in KINDS else "other"
        need = amount(r.get("amount")) if r.get("amount") not in (None, "") else None
        words = _words(item)
        same = [c for c in live if c["kind"] == kind or (kind == "registration" and c["kind"] in ("registration", "other"))]
        met, why = "unknown", ""
        if kind in ("insurance", "bond"):
            if not same:
                met, why = "no", f"no {kind} on file"
            elif need is not None:
                best = max(float(c.get("limit_each") or 0) for c in same)
                met = "yes" if best >= need else "no"
                why = f"you have ${best:,.0f}; needs ${need:,.0f}"
            else:
                hit = [c for c in same if words & _words(c.get("name"))]
                met, why = ("yes", hit[0]["name"]) if hit else ("unknown", "check the coverage type")
        elif kind in ("license", "registration", "certification"):
            hit = [c for c in same if words & _words(f"{c.get('name')} {c.get('license_category') or ''} "
                                                     f"{c.get('issuer') or ''}")]
            met, why = ("yes", hit[0]["name"]) if hit else (("no", f"no matching {kind} on file") if not same else
                                                           ("unknown", "check it matches"))
        out.append({**r, "item": item, "kind": kind, "amount": need, "met": met, "why": why})
    return out


def screen_conn(conn, reqs: list, company_id: str = "default") -> list:
    return screen(credentials.list_credentials(conn, company_id=company_id), reqs)
