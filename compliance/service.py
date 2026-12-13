"""compliance/service.py - opening the shared compliance data the way both apps should (2026-12-09).

open_db() connects to AI-Prowler's job database, makes sure the compliance
tables exist and the shipped starter rules are in (Florida's for now - rows
for Florida jurisdictions only, so they never touch a job in another state).
"""

from __future__ import annotations

from compliance import agencies, schema, seed_florida

# Which kinds of work each Estimator module is, for permit exemptions that exclude kinds of work
# (Florida's HB 803 excludes electrical, plumbing, structural, mechanical and gas work, for example).
WORK_CATEGORIES = {
    "electrical": ["electrical"],
    "plumbing": ["plumbing", "gas"],
    "hvac": ["mechanical"],
    "framing": ["structural"],
    "steel": ["structural"],
    "masonry": ["structural"],          # CMU walls, footings, lintels - conservative
    "demolition": ["structural"],
    "concrete": ["structural"],         # footings and slabs - conservative
    "excavation": [],
}


def work_categories(module_id: str) -> list[str]:
    return list(WORK_CATEGORIES.get(module_id, []))


def open_db(db_path: str | None = None):
    conn = schema.connect(db_path)
    for seeder in (seed_florida.seed, agencies.seed):
        try:
            seeder(conn)
        except Exception:  # noqa: BLE001 - starter data must never stop the app; the check says "unknown" instead
            pass
    return conn


def queue_unknowns(conn, result: dict, by: str = "check") -> list[int]:
    """After a check_trade: put the places it couldn't answer on the License Research list."""
    from compliance import research
    if not result.get("needs_research"):
        return []
    return research.queue_research(conn, result["needs_research"], result.get("work_type") or "*",
                                   reason="a license / permit check came back 'not known yet'", by=by)
