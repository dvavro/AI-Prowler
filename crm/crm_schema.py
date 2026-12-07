"""
crm_schema.py - AI Prowler CRM, Phase 1 (foundation).

Creates the CRM tables inside AI Prowler's existing job database
(ai_prowler_jobs.db). Rules this module follows:

- It only ADDS tables whose names start with ``crm_``. It never alters,
  renames or drops any existing AI Prowler table.
- Every statement uses IF NOT EXISTS, so applying the schema twice is a
  no-op the second time.
- Before the first migration on a database, a full copy of the database is
  saved next to it (crm_pre_migration_<timestamp>.db) using SQLite's online
  backup API, which is safe while AI Prowler is running (WAL mode).
- Like the rest of AI Prowler (db_schema.py, spec section 9), nothing is
  ever hard-deleted: rows are retired with a status or an is_active flag.
"""

import datetime
import os
import sqlite3

CRM_SCHEMA_VERSION = 6   # 6: Software sales extras + seasonal - crm_accounts, crm_account_tasks, crm_onboarding, crm_seasonal
# (earlier:)   # 1: Phase 1-2 tables; 2: crm_unmatched + crm_templates (Phase 3); 3: crm_rule_runs (Phase 4)
                         # 4: Sales - crm_leads, crm_stages, crm_products, crm_deals, crm_sales_events
                         # 5: Marketing - crm_lists, crm_campaigns, crm_campaign_drafts, crm_review_requests,
                         #    crm_referrals, crm_plans, crm_plan_steps

CUSTOMER_STATUSES = ("Lead", "Active", "Inactive", "At risk", "Do not contact")
INTERACTION_CHANNELS = ("sms", "email", "call", "voicemail", "whatsapp", "note", "visit", "portal")
INTERACTION_DIRECTIONS = ("in", "out", "internal")
REQUEST_PRIORITIES = ("Low", "Normal", "High", "Urgent")
REQUEST_STATUSES = ("New", "In progress", "Waiting on customer", "Resolved", "Closed")
FOLLOWUP_STATUSES = ("open", "done", "skipped")

CRM_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS crm_meta (
    key                 TEXT PRIMARY KEY,
    value               TEXT
);

-- One row per customer: the CRM extras that the customers table does not hold.
CREATE TABLE IF NOT EXISTS crm_customer_profile (
    customer_id         TEXT PRIMARY KEY REFERENCES customers(customer_id),
    crm_status          TEXT NOT NULL DEFAULT 'Active',
    tags                TEXT NOT NULL DEFAULT '',      -- comma-separated, lower case
    preferred_contact   TEXT,                          -- sms / email / call
    best_time           TEXT,
    notes               TEXT,
    health_score        TEXT,                          -- Good / Watch / At risk (Phase 4)
    health_reason       TEXT,
    last_contact_at     TEXT,
    created_by          TEXT,
    created_at          TEXT,
    last_edited_by      TEXT,
    last_edited_at      TEXT,
    version             INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS idx_crm_profile_status ON crm_customer_profile(crm_status);

-- Extra people at a customer (property manager, tenant, spouse...).
CREATE TABLE IF NOT EXISTS crm_contacts (
    contact_id          INTEGER PRIMARY KEY AUTOINCREMENT,
    customer_id         TEXT NOT NULL REFERENCES customers(customer_id),
    name                TEXT NOT NULL,
    role                TEXT,
    phone               TEXT,
    email               TEXT,
    is_primary          INTEGER NOT NULL DEFAULT 0,
    is_active           INTEGER NOT NULL DEFAULT 1,
    created_by          TEXT,
    created_at          TEXT,
    last_edited_by      TEXT,
    last_edited_at      TEXT,
    version             INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS idx_crm_contacts_customer ON crm_contacts(customer_id);

-- Every touchpoint shown on the customer timeline.
CREATE TABLE IF NOT EXISTS crm_interactions (
    interaction_id      INTEGER PRIMARY KEY AUTOINCREMENT,
    customer_id         TEXT NOT NULL REFERENCES customers(customer_id),
    contact_id          INTEGER REFERENCES crm_contacts(contact_id),
    channel             TEXT NOT NULL,
    direction           TEXT NOT NULL DEFAULT 'internal',
    summary             TEXT NOT NULL,
    body                TEXT,
    source_ref          TEXT,                          -- e.g. sms:123, email:<id>, ticket:T-55
    user_id             TEXT,
    occurred_at         TEXT NOT NULL,
    created_at          TEXT,
    is_active           INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS idx_crm_interactions_customer ON crm_interactions(customer_id, occurred_at);
CREATE UNIQUE INDEX IF NOT EXISTS idx_crm_interactions_source
    ON crm_interactions(source_ref) WHERE source_ref IS NOT NULL;

-- Customer service requests (Phase 2 fills in the workflow).
CREATE TABLE IF NOT EXISTS crm_service_requests (
    request_id          INTEGER PRIMARY KEY AUTOINCREMENT,
    customer_id         TEXT NOT NULL REFERENCES customers(customer_id),
    ticket_id           TEXT,
    title               TEXT NOT NULL,
    request_type        TEXT,
    priority            TEXT NOT NULL DEFAULT 'Normal',
    status              TEXT NOT NULL DEFAULT 'New',
    assigned_to         TEXT,
    due_at              TEXT,
    first_response_at   TEXT,
    resolved_at         TEXT,
    job_id              TEXT,
    satisfaction_score  INTEGER,
    satisfaction_comment TEXT,
    created_by          TEXT,
    created_at          TEXT,
    last_edited_by      TEXT,
    last_edited_at      TEXT,
    version             INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS idx_crm_requests_customer ON crm_service_requests(customer_id);
CREATE INDEX IF NOT EXISTS idx_crm_requests_status ON crm_service_requests(status, due_at);

-- Follow-ups and reminders (Phase 2).
CREATE TABLE IF NOT EXISTS crm_followups (
    followup_id         INTEGER PRIMARY KEY AUTOINCREMENT,
    customer_id         TEXT NOT NULL REFERENCES customers(customer_id),
    request_id          INTEGER REFERENCES crm_service_requests(request_id),
    kind                TEXT NOT NULL,
    due_at              TEXT NOT NULL,
    assigned_to         TEXT,
    status              TEXT NOT NULL DEFAULT 'open',
    rule_id             INTEGER REFERENCES crm_rules(rule_id),
    note                TEXT,
    created_by          TEXT,
    created_at          TEXT,
    last_edited_by      TEXT,
    last_edited_at      TEXT,
    version             INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS idx_crm_followups_due ON crm_followups(status, due_at);

-- Automatic follow-up and alert rules (Phase 4).
CREATE TABLE IF NOT EXISTS crm_rules (
    rule_id             INTEGER PRIMARY KEY AUTOINCREMENT,
    name                TEXT NOT NULL,
    trigger             TEXT NOT NULL,                 -- job_closed / quote_sent / request_resolved / no_contact_days
    delay_days          INTEGER NOT NULL DEFAULT 0,
    action              TEXT NOT NULL,
    enabled             INTEGER NOT NULL DEFAULT 1,
    created_at          TEXT,
    last_edited_at      TEXT
);

-- Messages AI Prowler received or sent that match no customer (Phase 3).
CREATE TABLE IF NOT EXISTS crm_unmatched (
    unmatched_id        INTEGER PRIMARY KEY AUTOINCREMENT,
    source_ref          TEXT NOT NULL UNIQUE,
    channel             TEXT NOT NULL,
    direction           TEXT NOT NULL,
    address             TEXT,                          -- phone number or email
    sender_name         TEXT,
    summary             TEXT NOT NULL,
    body                TEXT,
    occurred_at         TEXT NOT NULL,
    reason              TEXT,                          -- no match / several matches
    status              TEXT NOT NULL DEFAULT 'open',  -- open / linked / ignored
    customer_id         TEXT REFERENCES customers(customer_id),
    created_at          TEXT,
    last_edited_by      TEXT,
    last_edited_at      TEXT
);
CREATE INDEX IF NOT EXISTS idx_crm_unmatched_status ON crm_unmatched(status, occurred_at);

-- Saved message templates (Phase 3).
CREATE TABLE IF NOT EXISTS crm_templates (
    template_id         INTEGER PRIMARY KEY AUTOINCREMENT,
    name                TEXT NOT NULL UNIQUE,
    channel             TEXT NOT NULL DEFAULT 'any',   -- sms / email / any
    subject             TEXT,
    body                TEXT NOT NULL,
    is_active           INTEGER NOT NULL DEFAULT 1,
    created_at          TEXT,
    last_edited_by      TEXT,
    last_edited_at      TEXT
);

-- Which job or quote each automatic rule already acted on, so a rule never
-- creates the same follow-up twice (Phase 4).
CREATE TABLE IF NOT EXISTS crm_rule_runs (
    rule_id             INTEGER NOT NULL REFERENCES crm_rules(rule_id),
    subject_ref         TEXT NOT NULL,                 -- job:JOB-0001 / quote:QTE-0001
    followup_id         INTEGER REFERENCES crm_followups(followup_id),
    created_at          TEXT,
    PRIMARY KEY (rule_id, subject_ref)
);

-- Sales (schema 4). People or businesses who are not customers yet.
CREATE TABLE IF NOT EXISTS crm_leads (
    lead_id             INTEGER PRIMARY KEY AUTOINCREMENT,
    name                TEXT NOT NULL,
    company             TEXT,
    phone               TEXT,
    email               TEXT,
    source              TEXT,                          -- website / referral / call / ad / event / ...
    interest            TEXT,
    owner               TEXT,
    status              TEXT NOT NULL DEFAULT 'open',  -- open / converted / lost / archived
    customer_id         TEXT REFERENCES customers(customer_id),   -- set when converted
    lost_reason         TEXT,
    extra               TEXT,                          -- JSON: trade, team size, trial dates...
    notes               TEXT,
    last_contact_at     TEXT,
    created_by          TEXT,
    created_at          TEXT,
    last_edited_by      TEXT,
    last_edited_at      TEXT,
    version             INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS idx_crm_leads_status ON crm_leads(status, last_contact_at);

-- Pipeline stages, in order. kind: open / won / lost.
CREATE TABLE IF NOT EXISTS crm_stages (
    stage_id            INTEGER PRIMARY KEY AUTOINCREMENT,
    name                TEXT NOT NULL,
    position            INTEGER NOT NULL,
    kind                TEXT NOT NULL DEFAULT 'open',
    probability         INTEGER NOT NULL DEFAULT 10,   -- percent, for the forecast
    is_active           INTEGER NOT NULL DEFAULT 1,
    created_at          TEXT,
    last_edited_at      TEXT
);

-- Price list for deals.
CREATE TABLE IF NOT EXISTS crm_products (
    product_id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name                TEXT NOT NULL,
    price               REAL NOT NULL DEFAULT 0,
    billing             TEXT NOT NULL DEFAULT 'one_time',   -- one_time / monthly / yearly
    is_active           INTEGER NOT NULL DEFAULT 1,
    created_at          TEXT,
    last_edited_at      TEXT
);

-- One possible sale, for a customer or a lead.
CREATE TABLE IF NOT EXISTS crm_deals (
    deal_id             INTEGER PRIMARY KEY AUTOINCREMENT,
    customer_id         TEXT REFERENCES customers(customer_id),
    lead_id             INTEGER REFERENCES crm_leads(lead_id),
    title               TEXT NOT NULL,
    value               REAL NOT NULL DEFAULT 0,
    product_id          INTEGER REFERENCES crm_products(product_id),
    stage_id            INTEGER NOT NULL REFERENCES crm_stages(stage_id),
    status              TEXT NOT NULL DEFAULT 'open',  -- open / won / lost / archived
    expected_close      TEXT,
    owner               TEXT,
    next_step           TEXT,
    next_step_at        TEXT,
    quote_id            TEXT,
    lost_reason         TEXT,
    won_at              TEXT,
    lost_at             TEXT,
    extra               TEXT,                          -- JSON: plan, trial end, renewal date...
    last_activity_at    TEXT,
    created_by          TEXT,
    created_at          TEXT,
    last_edited_by      TEXT,
    last_edited_at      TEXT,
    version             INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS idx_crm_deals_status ON crm_deals(status, stage_id);
CREATE INDEX IF NOT EXISTS idx_crm_deals_customer ON crm_deals(customer_id);

-- What happened on a lead or deal (stage moves, notes, calls).
CREATE TABLE IF NOT EXISTS crm_sales_events (
    event_id            INTEGER PRIMARY KEY AUTOINCREMENT,
    deal_id             INTEGER REFERENCES crm_deals(deal_id),
    lead_id             INTEGER REFERENCES crm_leads(lead_id),
    kind                TEXT NOT NULL,                 -- created / stage / note / call / email / sms / won / lost / converted
    summary             TEXT NOT NULL,
    user_id             TEXT,
    occurred_at         TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_crm_sales_events_deal ON crm_sales_events(deal_id, occurred_at);
CREATE INDEX IF NOT EXISTS idx_crm_sales_events_lead ON crm_sales_events(lead_id, occurred_at);

-- Marketing (schema 5). Saved groups of customers or leads; members are
-- worked out from the filters each time, so lists refresh themselves.
CREATE TABLE IF NOT EXISTS crm_lists (
    list_id             INTEGER PRIMARY KEY AUTOINCREMENT,
    name                TEXT NOT NULL,
    kind                TEXT NOT NULL DEFAULT 'customers', -- customers / leads
    filters             TEXT NOT NULL DEFAULT '{}',        -- JSON
    is_active           INTEGER NOT NULL DEFAULT 1,
    created_by          TEXT,
    created_at          TEXT,
    last_edited_by      TEXT,
    last_edited_at      TEXT
);

-- A message, a list and a date. The CRM drafts one message per person.
CREATE TABLE IF NOT EXISTS crm_campaigns (
    campaign_id         INTEGER PRIMARY KEY AUTOINCREMENT,
    name                TEXT NOT NULL,
    list_id             INTEGER REFERENCES crm_lists(list_id),
    plan_id             INTEGER REFERENCES crm_plans(plan_id),
    channel             TEXT NOT NULL DEFAULT 'any',       -- sms / email / any (each person's preferred)
    subject             TEXT,
    body                TEXT NOT NULL,
    send_on             TEXT,                              -- YYYY-MM-DD
    cost                REAL NOT NULL DEFAULT 0,
    status              TEXT NOT NULL DEFAULT 'draft',     -- draft / drafted / done / archived
    drafted_at          TEXT,
    created_by          TEXT,
    created_at          TEXT,
    last_edited_by      TEXT,
    last_edited_at      TEXT
);

-- One personal draft per person in a campaign.
CREATE TABLE IF NOT EXISTS crm_campaign_drafts (
    draft_id            INTEGER PRIMARY KEY AUTOINCREMENT,
    campaign_id         INTEGER NOT NULL REFERENCES crm_campaigns(campaign_id),
    customer_id         TEXT REFERENCES customers(customer_id),
    lead_id             INTEGER REFERENCES crm_leads(lead_id),
    channel             TEXT,
    to_addr             TEXT,
    subject             TEXT,
    body                TEXT,
    status              TEXT NOT NULL DEFAULT 'ready',     -- ready / blocked / sent / skipped
    blocked_reason      TEXT,
    sent_at             TEXT,
    marked_by           TEXT,
    created_at          TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_crm_campaign_drafts_person
    ON crm_campaign_drafts(campaign_id, COALESCE(customer_id, ''), COALESCE(lead_id, 0));

-- Review requests drafted, so nobody is asked twice too soon.
CREATE TABLE IF NOT EXISTS crm_review_requests (
    review_request_id   INTEGER PRIMARY KEY AUTOINCREMENT,
    customer_id         TEXT NOT NULL REFERENCES customers(customer_id),
    ref                 TEXT,                              -- job:JOB-0001 / request:12
    status              TEXT NOT NULL DEFAULT 'drafted',   -- drafted / sent / skipped
    drafted_by          TEXT,
    drafted_at          TEXT,
    sent_at             TEXT
);
CREATE INDEX IF NOT EXISTS idx_crm_review_requests_customer ON crm_review_requests(customer_id, drafted_at);

-- Who referred whom.
CREATE TABLE IF NOT EXISTS crm_referrals (
    referral_id         INTEGER PRIMARY KEY AUTOINCREMENT,
    referrer_id         TEXT NOT NULL REFERENCES customers(customer_id),
    referred_customer_id TEXT REFERENCES customers(customer_id),
    referred_lead_id    INTEGER REFERENCES crm_leads(lead_id),
    note                TEXT,
    thanked_at          TEXT,
    is_active           INTEGER NOT NULL DEFAULT 1,
    created_by          TEXT,
    created_at          TEXT
);
CREATE INDEX IF NOT EXISTS idx_crm_referrals_referrer ON crm_referrals(referrer_id);

-- Marketing plans: one goal, dates, budget, and dated steps.
CREATE TABLE IF NOT EXISTS crm_plans (
    plan_id             INTEGER PRIMARY KEY AUTOINCREMENT,
    name                TEXT NOT NULL,
    goal                TEXT,
    goal_metric         TEXT,                              -- jobs / revenue / leads / deals_won / reviews
    goal_target         REAL,
    start_date          TEXT,
    end_date            TEXT,
    budget              REAL NOT NULL DEFAULT 0,
    template            TEXT,
    status              TEXT NOT NULL DEFAULT 'draft',     -- draft / approved / done / archived
    notes               TEXT,
    approved_by         TEXT,
    approved_at         TEXT,
    created_by          TEXT,
    created_at          TEXT,
    last_edited_by      TEXT,
    last_edited_at      TEXT
);

CREATE TABLE IF NOT EXISTS crm_plan_steps (
    step_id             INTEGER PRIMARY KEY AUTOINCREMENT,
    plan_id             INTEGER NOT NULL REFERENCES crm_plans(plan_id),
    due_date            TEXT NOT NULL,
    kind                TEXT NOT NULL DEFAULT 'task',      -- campaign / review_requests / flyer / ad / event / task
    title               TEXT NOT NULL,
    owner               TEXT,
    campaign_id         INTEGER REFERENCES crm_campaigns(campaign_id),
    cost                REAL NOT NULL DEFAULT 0,
    status              TEXT NOT NULL DEFAULT 'open',      -- open / done / skipped
    notes               TEXT,
    done_at             TEXT,
    created_at          TEXT,
    last_edited_by      TEXT,
    last_edited_at      TEXT
);
CREATE INDEX IF NOT EXISTS idx_crm_plan_steps_due ON crm_plan_steps(status, due_date);

CREATE TABLE IF NOT EXISTS crm_accounts (
    account_id          INTEGER PRIMARY KEY AUTOINCREMENT,
    deal_id             INTEGER NOT NULL UNIQUE REFERENCES crm_deals(deal_id),
    demo_date           TEXT,
    trial_start         TEXT,
    trial_end           TEXT,
    live_date           TEXT,
    renewal_date        TEXT,
    plan                TEXT,
    seats               TEXT,
    notes               TEXT,
    created_at          TEXT,
    last_edited_by      TEXT,
    last_edited_at      TEXT
);

CREATE TABLE IF NOT EXISTS crm_account_tasks (
    task_id             INTEGER PRIMARY KEY AUTOINCREMENT,
    deal_id             INTEGER NOT NULL REFERENCES crm_deals(deal_id),
    kind                TEXT NOT NULL,                     -- after_demo / trial_ending / after_live / renewal
    title               TEXT NOT NULL,
    due_date            TEXT NOT NULL,
    status              TEXT NOT NULL DEFAULT 'open',      -- open / done / skipped
    done_at             TEXT,
    done_by             TEXT,
    created_at          TEXT,
    last_edited_by      TEXT,
    last_edited_at      TEXT,
    UNIQUE (deal_id, kind)
);
CREATE INDEX IF NOT EXISTS idx_crm_account_tasks_due ON crm_account_tasks(status, due_date);

CREATE TABLE IF NOT EXISTS crm_onboarding (
    item_id             INTEGER PRIMARY KEY AUTOINCREMENT,
    deal_id             INTEGER NOT NULL REFERENCES crm_deals(deal_id),
    position            INTEGER NOT NULL DEFAULT 0,
    title               TEXT NOT NULL,
    status              TEXT NOT NULL DEFAULT 'open',      -- open / done / skipped
    done_at             TEXT,
    done_by             TEXT,
    created_at          TEXT,
    last_edited_by      TEXT,
    last_edited_at      TEXT,
    UNIQUE (deal_id, title)
);

CREATE TABLE IF NOT EXISTS crm_seasonal (
    season_id           INTEGER PRIMARY KEY AUTOINCREMENT,
    name                TEXT NOT NULL,
    service_type        TEXT NOT NULL,
    month               INTEGER NOT NULL,
    day                 INTEGER NOT NULL DEFAULT 1,
    channel             TEXT NOT NULL DEFAULT 'any',
    body                TEXT,
    is_active           INTEGER NOT NULL DEFAULT 1,
    last_year_made      INTEGER,
    last_campaign_id    INTEGER REFERENCES crm_campaigns(campaign_id),
    created_by          TEXT,
    created_at          TEXT,
    last_edited_by      TEXT,
    last_edited_at      TEXT
);
"""

CRM_TABLES = (
    "crm_meta", "crm_customer_profile", "crm_contacts", "crm_interactions",
    "crm_service_requests", "crm_followups", "crm_rules", "crm_unmatched", "crm_templates",
    "crm_rule_runs",
    "crm_leads", "crm_stages", "crm_products", "crm_deals", "crm_sales_events",
    "crm_lists", "crm_campaigns", "crm_campaign_drafts", "crm_review_requests", "crm_referrals",
    "crm_plans", "crm_plan_steps",
    "crm_accounts", "crm_account_tasks", "crm_onboarding", "crm_seasonal",
)


def utcnow_iso() -> str:
    """Same timestamp format AI Prowler uses (db_access.utcnow_iso)."""
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="milliseconds")


def default_db_path() -> str:
    """Where AI Prowler keeps its live job database."""
    return os.path.join(os.path.expanduser("~"), ".ai-prowler", "jobs_database", "ai_prowler_jobs.db")


def get_connection(db_path: str) -> sqlite3.Connection:
    """Open a connection configured like db_access.get_connection."""
    conn = sqlite3.connect(db_path, timeout=5.0, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode = WAL")
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA busy_timeout = 5000")
    return conn


def _table_exists(conn: sqlite3.Connection, name: str) -> bool:
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", (name,)
    ).fetchone()
    return row is not None


def installed_version(conn: sqlite3.Connection) -> int:
    if not _table_exists(conn, "crm_meta"):
        return 0
    row = conn.execute("SELECT value FROM crm_meta WHERE key = 'schema_version'").fetchone()
    return int(row["value"]) if row else 0


def backup_database(db_path: str, label: str = "crm_pre_migration") -> str:
    """Copy the whole database next to itself with SQLite's backup API.
    Returns the backup file path."""
    stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    folder = os.path.dirname(os.path.abspath(db_path))
    dest = os.path.join(folder, f"{label}_{stamp}.db")
    src = sqlite3.connect(db_path)
    try:
        out = sqlite3.connect(dest)
        try:
            src.backup(out)
        finally:
            out.close()
    finally:
        src.close()
    return dest


def apply_crm_schema(db_path: str, make_backup: bool = True) -> dict:
    """Create the CRM tables if needed. Safe to call on every startup.

    Returns a dict: {"changed": bool, "version": int, "backup": path or None}.
    Raises RuntimeError if the database has no AI Prowler customers table,
    because the CRM is built on top of it.
    """
    conn = get_connection(db_path)
    try:
        if not _table_exists(conn, "customers"):
            raise RuntimeError(
                "This database has no 'customers' table. Open AI Prowler's job "
                "tracker once so it creates its database, then try again."
            )
        current = installed_version(conn)
    finally:
        conn.close()

    if current >= CRM_SCHEMA_VERSION:
        return {"changed": False, "version": current, "backup": None}

    backup_path = backup_database(db_path) if make_backup else None

    conn = get_connection(db_path)
    try:
        conn.execute("BEGIN IMMEDIATE")
        try:
            # executescript would commit implicitly; run statements one by one
            for statement in _split_sql(CRM_SCHEMA_SQL):
                conn.execute(statement)
            conn.execute(
                "INSERT INTO crm_meta (key, value) VALUES ('schema_version', ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (str(CRM_SCHEMA_VERSION),),
            )
            conn.execute(
                "INSERT OR IGNORE INTO crm_meta (key, value) VALUES ('installed_at', ?)",
                (utcnow_iso(),),
            )
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise
    finally:
        conn.close()
    return {"changed": True, "version": CRM_SCHEMA_VERSION, "backup": backup_path}


def _split_sql(script: str):
    """Split the schema script into single statements (no semicolons appear
    inside string literals in CRM_SCHEMA_SQL)."""
    cleaned = []
    for line in script.splitlines():
        idx = line.find("--")
        cleaned.append(line[:idx] if idx >= 0 else line)
    for part in "\n".join(cleaned).split(";"):
        if part.strip():
            yield part.strip()
