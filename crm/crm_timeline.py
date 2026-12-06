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
            arrow = {"in": "from customer", "out": "to customer"}.get(r["direction"], "")
            events.append({
                "kind": "interaction",
                "when": r["occurred_at"],
                "title": f"{r['channel'].upper()} {arrow}".strip() + f": {r['summary']}",
                "detail": r["body"] or "",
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
