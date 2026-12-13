"""compliance/schema.py - the shared compliance tables (2026-12-09).

The tables live in AI-Prowler's job database (ai_prowler_jobs.db), next to the
customers and the CRM tables, so the CRM and the Estimator read one copy.
Every table starts with ``compliance_``. Rules:

- Only adds compliance_ tables; never touches another table.
- IF NOT EXISTS everywhere, so applying twice changes nothing.
- Nothing is hard-deleted: rules are closed with effective_to, credentials
  retired with is_active = 0.
"""

from __future__ import annotations

import datetime
import os
import sqlite3

SCHEMA_VERSION = 2          # 2 (2026-12-09): agencies, research queue, proposals, watch sources, change log

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS compliance_meta (
    key                 TEXT PRIMARY KEY,
    value               TEXT
);

-- Every state, county, city/town or county subdivision looked at.
CREATE TABLE IF NOT EXISTS compliance_jurisdictions (
    fips                TEXT PRIMARY KEY,               -- state 2, county 5, place 7, subdivision 10 digits
    level               TEXT NOT NULL,                  -- state / county / place / county_subdivision
    name                TEXT NOT NULL,
    state_code          TEXT,                           -- 'FL'
    parent_fips         TEXT,
    kind_note           TEXT,                           -- consolidated city-county, parish, borough...
    licensing_url       TEXT,
    research_status     TEXT NOT NULL DEFAULT 'none',   -- none / queued / done / not_found / error
    researched_at       TEXT,
    created_at          TEXT
);

-- ZIP code -> county shares (HUD-USPS crosswalk, or the ZIP centre when no HUD key).
CREATE TABLE IF NOT EXISTS compliance_zip_jurisdictions (
    zip                 TEXT NOT NULL,
    fips                TEXT NOT NULL,
    share               REAL NOT NULL DEFAULT 1,
    source              TEXT NOT NULL DEFAULT 'centre', -- hud / centre / owner
    loaded_at           TEXT,
    PRIMARY KEY (zip, fips)
);

-- Address and ZIP lookups already done.
CREATE TABLE IF NOT EXISTS compliance_locations (
    location_key        TEXT PRIMARY KEY,               -- 'addr:<normalized>' or 'zip:<zip>'
    payload             TEXT NOT NULL,                  -- JSON: the resolved location
    looked_up_at        TEXT
);

-- License rules: one jurisdiction, one work type.
CREATE TABLE IF NOT EXISTS compliance_license_rules (
    rule_id             INTEGER PRIMARY KEY AUTOINCREMENT,
    jurisdiction_fips   TEXT NOT NULL,
    work_type           TEXT NOT NULL,                  -- estimator module id or '*' for any business
    applies_by          TEXT NOT NULL DEFAULT 'work_location', -- work_location / business_location / both / doing_business_in_state
    applies_to          TEXT NOT NULL DEFAULT 'all',    -- all / residential / commercial
    license_needed      TEXT NOT NULL,                  -- required / none / business_tax_receipt / depends / unknown
    license_name        TEXT,
    license_category    TEXT,
    accepted_categories TEXT,                           -- JSON list of categories that also satisfy it
    agency              TEXT,
    value_threshold     REAL,                           -- required only at or above this job value (dollars)
    exemptions          TEXT,                           -- JSON
    rule_details        TEXT,                           -- JSON: note, qualifier replacement days...
    source_url          TEXT,
    source_quote        TEXT,
    status              TEXT NOT NULL DEFAULT 'ai_researched', -- ai_researched / owner_confirmed / not_found
    effective_from      TEXT NOT NULL DEFAULT '1900-01-01',
    effective_to        TEXT,                           -- NULL = still in force
    checked_at          TEXT,
    created_by          TEXT,
    created_at          TEXT,
    last_edited_by      TEXT,
    last_edited_at      TEXT
);
CREATE INDEX IF NOT EXISTS idx_compliance_license_rules
    ON compliance_license_rules(jurisdiction_fips, work_type, effective_to);

-- Permit rules: one jurisdiction, one work type.
CREATE TABLE IF NOT EXISTS compliance_permit_rules (
    rule_id             INTEGER PRIMARY KEY AUTOINCREMENT,
    jurisdiction_fips   TEXT NOT NULL,
    work_type           TEXT NOT NULL,                  -- module id or '*'
    property_type       TEXT NOT NULL DEFAULT 'all',    -- all / single_family / residential / commercial
    permit_needed       TEXT NOT NULL,                  -- required / none / depends / unknown / exemption
    permit_name         TEXT,
    exemption           TEXT,                           -- JSON for permit_needed='exemption'
    typical_fee         TEXT,
    inspections         TEXT,                           -- JSON list
    rule_details        TEXT,                           -- JSON: note
    source_url          TEXT,
    source_quote        TEXT,
    status              TEXT NOT NULL DEFAULT 'ai_researched',
    effective_from      TEXT NOT NULL DEFAULT '1900-01-01',
    effective_to        TEXT,
    checked_at          TEXT,
    created_by          TEXT,
    created_at          TEXT,
    last_edited_by      TEXT,
    last_edited_at      TEXT
);
CREATE INDEX IF NOT EXISTS idx_compliance_permit_rules
    ON compliance_permit_rules(jurisdiction_fips, work_type, effective_to);

-- What the business holds: licenses, insurance, bonds, registrations, certifications.
CREATE TABLE IF NOT EXISTS compliance_credentials (
    credential_id       INTEGER PRIMARY KEY AUTOINCREMENT,
    company_id          TEXT NOT NULL DEFAULT 'default',
    kind                TEXT NOT NULL,                  -- license / insurance / bond / registration / certification / other
    name                TEXT NOT NULL,
    number              TEXT,
    issuer              TEXT,
    holder_name         TEXT,
    holder_role         TEXT,                           -- owner_qualifier / primary_qualifier / secondary_qualifier /
                                                        -- financially_responsible_officer / employee_not_qualifier / company
    holder_employee_id  TEXT,
    license_level       TEXT,                           -- state_certified / state_registered / local / business_tax_receipt
    license_category    TEXT,
    valid_area          TEXT,                           -- JSON list of jurisdiction FIPS codes
    limit_each          REAL,
    limit_total         REAL,
    details             TEXT,                           -- JSON
    starts_on           TEXT,
    expires_on          TEXT,
    qualifies_since     TEXT,
    print_on_bids       INTEGER NOT NULL DEFAULT 0,
    document_ref        TEXT,
    is_active           INTEGER NOT NULL DEFAULT 1,
    created_by          TEXT,
    created_at          TEXT,
    last_edited_by      TEXT,
    last_edited_at      TEXT,
    version             INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS idx_compliance_credentials ON compliance_credentials(company_id, kind, is_active);

-- v2: where to look in each state (starter list, filled in / corrected by the License Research agent).
CREATE TABLE IF NOT EXISTS compliance_agencies (
    agency_id           INTEGER PRIMARY KEY AUTOINCREMENT,
    state_fips          TEXT NOT NULL,
    role                TEXT NOT NULL,                  -- contractor_licensing / trade_licensing / building_code / business_registration / legislature
    name                TEXT NOT NULL,
    url                 TEXT,
    covers              TEXT,                           -- JSON list of work types, or '*'
    notes               TEXT,
    verified            INTEGER NOT NULL DEFAULT 0,     -- 0 = starter list, 1 = the agent or the owner checked the url
    created_by          TEXT,
    created_at          TEXT,
    last_edited_at      TEXT,
    UNIQUE (state_fips, role, name)
);

-- Places and trades that need researching (from checks that came back "not known yet").
CREATE TABLE IF NOT EXISTS compliance_research_queue (
    item_id             INTEGER PRIMARY KEY AUTOINCREMENT,
    jurisdiction_fips   TEXT NOT NULL,
    work_type           TEXT NOT NULL,                  -- module id or '*'
    reason              TEXT,
    status              TEXT NOT NULL DEFAULT 'queued', -- queued / running / done / not_found / error / skipped
    attempts            INTEGER NOT NULL DEFAULT 0,
    result              TEXT,                           -- JSON summary
    error               TEXT,
    requested_by        TEXT,
    requested_at        TEXT,
    finished_at         TEXT
);
CREATE INDEX IF NOT EXISTS idx_compliance_research_queue ON compliance_research_queue(status, jurisdiction_fips);

-- Changes the agents found that wait for the owner (anything looser, or that conflicts with a rule).
CREATE TABLE IF NOT EXISTS compliance_proposals (
    proposal_id         INTEGER PRIMARY KEY AUTOINCREMENT,
    kind                TEXT NOT NULL,                  -- license_rule / permit_rule / agency / notice
    action              TEXT NOT NULL,                  -- add / change / close / note
    target_id           INTEGER,                        -- rule_id or agency_id it changes
    payload             TEXT NOT NULL,                  -- JSON: the rule fields or changes
    reason              TEXT,
    source_url          TEXT,
    source_quote        TEXT,
    effective_from      TEXT,
    status              TEXT NOT NULL DEFAULT 'open',   -- open / applied / dismissed
    created_by          TEXT,
    created_at          TEXT,
    decided_by          TEXT,
    decided_at          TEXT,
    result_id           INTEGER
);
CREATE INDEX IF NOT EXISTS idx_compliance_proposals ON compliance_proposals(status);

-- Pages the Change Watch re-reads (rule sources, agency pages, provider pricing pages, laws...).
CREATE TABLE IF NOT EXISTS compliance_watch_sources (
    watch_id            INTEGER PRIMARY KEY AUTOINCREMENT,
    kind                TEXT NOT NULL,                  -- license / permit / agency / tax / law / provider / bid_site / integration
    url                 TEXT NOT NULL,
    label               TEXT,
    ref_table           TEXT,
    ref_ids             TEXT,                           -- JSON list of rule ids this page backs
    interval_days       INTEGER NOT NULL DEFAULT 365,
    fingerprint         TEXT,
    snapshot            TEXT,                           -- the page's main text last time (trimmed)
    last_checked_at     TEXT,
    last_changed_at     TEXT,
    last_ok_at          TEXT,
    fail_count          INTEGER NOT NULL DEFAULT 0,
    status              TEXT NOT NULL DEFAULT 'ok',     -- ok / changed / unreachable / paused
    created_at          TEXT,
    UNIQUE (kind, url)
);

-- Everything the agents did, so the owner can see why a rule says what it says.
CREATE TABLE IF NOT EXISTS compliance_change_log (
    log_id              INTEGER PRIMARY KEY AUTOINCREMENT,
    at                  TEXT NOT NULL,
    actor               TEXT NOT NULL,                  -- license_research / change_watch / owner / crm ...
    kind                TEXT NOT NULL,
    action              TEXT NOT NULL,
    ref_id              INTEGER,
    summary             TEXT NOT NULL,
    source_url          TEXT,
    details             TEXT
);
"""

TABLES = ("compliance_meta", "compliance_jurisdictions", "compliance_zip_jurisdictions",
          "compliance_locations", "compliance_license_rules", "compliance_permit_rules",
          "compliance_credentials", "compliance_agencies", "compliance_research_queue",
          "compliance_proposals", "compliance_watch_sources", "compliance_change_log")


def utcnow_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="milliseconds")


def default_db_path() -> str:
    """AI-Prowler's job database; COMPLIANCE_DB_PATH (tests) or CRM_DB_PATH wins when set; the test runner's
    throwaway folder (AIPROWLER_TEST_STATE_DIR) keeps tests away from the real one."""
    explicit = os.environ.get("COMPLIANCE_DB_PATH") or os.environ.get("CRM_DB_PATH")
    if explicit:
        return explicit
    sandbox = os.environ.get("AIPROWLER_TEST_STATE_DIR")
    if sandbox:
        os.makedirs(os.path.join(sandbox, "jobs_database"), exist_ok=True)
        return os.path.join(sandbox, "jobs_database", "ai_prowler_jobs.db")
    return os.path.join(os.path.expanduser("~"), ".ai-prowler", "jobs_database", "ai_prowler_jobs.db")


def connect(db_path: str | None = None) -> sqlite3.Connection:
    """A connection set up like AI-Prowler's (WAL, row access by name), with the tables in place."""
    path = db_path or default_db_path()
    conn = sqlite3.connect(path, timeout=5.0, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode = WAL")
    conn.execute("PRAGMA busy_timeout = 5000")
    _apply(conn)
    return conn


def _split(script: str):
    lines = []
    for line in script.splitlines():
        i = line.find("--")
        lines.append(line[:i] if i >= 0 else line)
    for part in "\n".join(lines).split(";"):
        if part.strip():
            yield part.strip()


def _apply(conn: sqlite3.Connection) -> bool:
    try:
        row = conn.execute("SELECT value FROM compliance_meta WHERE key='schema_version'").fetchone()
        if row and int(row[0]) >= SCHEMA_VERSION:
            return False
    except sqlite3.OperationalError:
        pass
    conn.execute("BEGIN IMMEDIATE")
    try:
        for stmt in _split(SCHEMA_SQL):
            conn.execute(stmt)
        conn.execute("INSERT INTO compliance_meta (key, value) VALUES ('schema_version', ?) "
                     "ON CONFLICT(key) DO UPDATE SET value = excluded.value", (str(SCHEMA_VERSION),))
        conn.execute("INSERT OR IGNORE INTO compliance_meta (key, value) VALUES ('installed_at', ?)",
                     (utcnow_iso(),))
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise
    return True


def apply_schema(db_path: str | None = None) -> dict:
    """Create the tables if needed. Safe on every start."""
    conn = sqlite3.connect(db_path or default_db_path(), timeout=5.0, isolation_level=None)
    try:
        changed = _apply(conn)
    finally:
        conn.close()
    return {"changed": changed, "version": SCHEMA_VERSION}


# -- settings (owner-controlled; stored in compliance_meta) -------------------

SETTINGS_DEFAULTS = {
    "license:satisfied_by": "qualifier_only",        # or any_licensed_employee
    "license:missing": "skip",                       # skip / warn / warn_if_sub_allowed
    "license:replacement_days": "",                  # blank = from the business's state rule
    "zip:single_county_share": "0.9",                # a ZIP is one county when one county has >= this share
    "agents:research": "on",                         # License Research runs on its own (on / off)
    "agents:research_per_day": "5",                  # most places researched a day (one AI call each)
    "agents:watch": "on",                            # Change Watch re-reads due pages each day (on / off)
    "agents:watch_per_day": "40",                    # most pages re-read a day (unchanged pages cost no AI)
    "business:address": "",                          # the business's own address (CRM; the Estimator uses its
                                                     # company profile) - for rules tied to the business location
}


def get_setting(conn, key: str) -> str:
    row = conn.execute("SELECT value FROM compliance_meta WHERE key = ?", ("setting:" + key,)).fetchone()
    return row[0] if row else SETTINGS_DEFAULTS.get(key, "")


def set_setting(conn, key: str, value: str) -> None:
    if key not in SETTINGS_DEFAULTS:
        raise ValueError(f"unknown setting '{key}'")
    conn.execute("INSERT INTO compliance_meta (key, value) VALUES (?, ?) "
                 "ON CONFLICT(key) DO UPDATE SET value = excluded.value", ("setting:" + key, str(value)))
