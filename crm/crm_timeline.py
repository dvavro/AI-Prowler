"""
crm_timeline.py - builds one customer's timeline, newest first.

Phase 1 sources: CRM interactions plus AI Prowler's existing jobs, quotes and
invoices, and (Phase 2) CRM service requests. Tickets, SMS and email are
added in Phase 3.
"""

from typing import Optional

from crm_db import customer_display_name, reading, _require_customer


def _has_table(conn, name):
    return conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)
    ).fetchone() is not None


def _money(v):
    return f"${v:,.2f}" if isinstance(v, (int, float)) else ""


# 2026-12-08: plain words on the timeline instead of "PORTAL to customer: ..." / "SMS from customer".
CHANNEL_WORDS = {"sms": "Text", "email": "Email", "call": "Call", "voicemail": "Voicemail", "whatsapp": "WhatsApp",
                 "note": "Note", "visit": "Visit", "portal": "Web portal"}
TITLE_MAX = 110


def _interaction_text(r) -> tuple:
    """(title, detail, group) for one interaction. The detail is left out when it
    only repeats the summary (was "testing 123 - testing 123"), and a very long
    summary is shortened in the title with the rest kept in the detail."""
    word = CHANNEL_WORDS.get(r["channel"], (r["channel"] or "").title())
    arrow = {"in": " from customer", "out": " to customer"}.get(r["direction"], "")
    summary = (r["summary"] or "").strip()
    body = (r["body"] or "").strip()
    if len(summary) > TITLE_MAX:
        cut = summary[:TITLE_MAX].rsplit(" ", 1)[0]
        body = body if body and body not in summary else summary
        summary = cut + "…"
    elif body and (body in summary or summary.endswith(body) or body == summary):
        body = ""
    group = "note" if r["channel"] in ("note", "visit") or r["direction"] == "internal" else "msg"
    return f"{word}{arrow}: {summary}", body, group


def get_timeline(db_path: str, customer_id: str, limit: int = 50,
                 kinds: Optional[list] = None) -> dict:
    """Return {"customer": {...}, "summary": {...}, "events": [...]}.

    Each event: {"kind", "when", "title", "detail", "ref"}. kinds filters by
    event kind (interaction, job, quote, invoice, request)."""
    events = []
    with reading(db_path) as conn:
        cust = _require_customer(conn, customer_id)

        for r in conn.execute(
            "SELECT * FROM crm_interactions WHERE customer_id = ? AND is_active = 1",
            (customer_id,),
        ):
            title, detail, group = _interaction_text(r)
            events.append({
                "kind": "interaction",
                "group": group,
                "when": r["occurred_at"],
                "title": title,
                "detail": detail,
                "ref": f"interaction:{r['interaction_id']}",
                "by": r["user_id"],
            })

        if _has_table(conn, "jobs"):
            for r in conn.execute(
                "SELECT job_id, service_date, service_type, job_status, quote_amount "
                "FROM jobs WHERE customer_id = ?", (customer_id,)
            ):
                events.append({
                    "kind": "job",
                    "group": "money",
                    "when": r["service_date"] or "",
                    "title": f"Job {r['job_id']}: {r['service_type'] or 'service'} "
                             f"({r['job_status'] or 'scheduled'})",
                    "detail": _money(r["quote_amount"]),
                    "ref": f"job:{r['job_id']}",
                })

        if _has_table(conn, "quotes"):
            for r in conn.execute(
                "SELECT quote_id, quote_date, service_type, quote_total, status "
                "FROM quotes WHERE customer_id = ?", (customer_id,)
            ):
                events.append({
                    "kind": "quote",
                    "group": "money",
                    "when": r["quote_date"] or "",
                    "title": f"Quote {r['quote_id']}: {r['service_type'] or ''} ({r['status'] or 'Open'})",
                    "detail": _money(r["quote_total"]),
                    "ref": f"quote:{r['quote_id']}",
                })

        if _has_table(conn, "crm_service_requests"):
            for r in conn.execute(
                "SELECT request_id, created_at, title, priority, status, resolved_at "
                "FROM crm_service_requests WHERE customer_id = ?", (customer_id,)
            ):
                events.append({
                    "kind": "request",
                    "group": "request",
                    "when": r["created_at"] or "",
                    "title": f"Service request #{r['request_id']}: {r['title']} "
                             f"({r['priority']}, {r['status']})",
                    "detail": f"resolved {r['resolved_at'][:10]}" if r["resolved_at"] else "",
                    "ref": f"request:{r['request_id']}",
                })

        summary = {"lifetime_value": 0.0, "open_balance": 0.0, "open_quotes": 0,
                   "next_job_date": None, "last_contact_at": None}
        if _has_table(conn, "invoices"):
            for r in conn.execute(
                "SELECT invoice_id, invoice_date, total_due, amount_paid, balance_due, payment_status "
                "FROM invoices WHERE customer_id = ?", (customer_id,)
            ):
                events.append({
                    "kind": "invoice",
                    "group": "money",
                    "when": r["invoice_date"] or "",
                    "title": f"Invoice {r['invoice_id']} ({r['payment_status'] or 'Unpaid'})",
                    "detail": f"{_money(r['total_due'])} total, {_money(r['balance_due'])} due",
                    "ref": f"invoice:{r['invoice_id']}",
                })
                summary["lifetime_value"] += float(r["amount_paid"] or 0)
                summary["open_balance"] += float(r["balance_due"] or 0)
        if _has_table(conn, "quotes"):
            summary["open_quotes"] = conn.execute(
                "SELECT COUNT(*) FROM quotes WHERE customer_id = ? AND COALESCE(status,'Open') = 'Open'",
                (customer_id,),
            ).fetchone()[0]
        if _has_table(conn, "jobs"):
            row = conn.execute(
                "SELECT MIN(service_date) FROM jobs WHERE customer_id = ? AND service_date >= date('now') "
                "AND lower(COALESCE(job_status,'')) NOT IN ('complete','completed','cancelled','canceled')",
                (customer_id,),
            ).fetchone()
            summary["next_job_date"] = row[0] if row else None
        prof = conn.execute(
            "SELECT last_contact_at FROM crm_customer_profile WHERE customer_id = ?", (customer_id,)
        ).fetchone()
        summary["last_contact_at"] = prof["last_contact_at"] if prof else None

    if kinds:
        events = [e for e in events if e["kind"] in kinds]
    events.sort(key=lambda e: e["when"] or "", reverse=True)
    summary["lifetime_value"] = round(summary["lifetime_value"], 2)
    summary["open_balance"] = round(summary["open_balance"], 2)
    return {
        "customer": {"customer_id": customer_id, "display_name": customer_display_name(cust),
                     "phone": cust["phone"], "email": cust["email"]},
        "summary": summary,
        "events": events[: max(1, int(limit))],
    }
