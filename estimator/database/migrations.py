"""Versioned schema migrations for estimator.db.

Rules:
- Migrations are append-only. Never edit a migration that has shipped; add a new one.
- Each migration runs in one transaction and is recorded in schema_migrations.
- Every business table carries company_id, and rows that people create carry the
  user who created them, so Server mode multi-user works without rework.
- Money columns are INTEGER cents; quantities and percentages are TEXT decimals
  (exact, never float).
"""
from __future__ import annotations

import sqlite3
from datetime import datetime, timezone

MIGRATIONS: list[tuple[int, str, str]] = [
    (1, "phase0_core", """
CREATE TABLE company_profile (
    company_id      TEXT PRIMARY KEY,
    name            TEXT NOT NULL DEFAULT '',
    logo_path       TEXT,
    address         TEXT,
    phone           TEXT,
    license_no      TEXT,
    colors_json     TEXT,
    service_area_json TEXT,
    tax_rules_json  TEXT,
    crop_sending_enabled INTEGER NOT NULL DEFAULT 1,
    updated_by      TEXT,
    updated_at      TEXT NOT NULL
);

CREATE TABLE setup_progress (
    company_id  TEXT NOT NULL,
    step        TEXT NOT NULL,
    status      TEXT NOT NULL DEFAULT 'not_started'
                CHECK (status IN ('not_started', 'done', 'skipped')),
    data_json   TEXT,
    updated_by  TEXT,
    updated_at  TEXT NOT NULL,
    PRIMARY KEY (company_id, step)
);

CREATE TABLE markups (
    company_id        TEXT PRIMARY KEY,
    overhead_pct      TEXT NOT NULL DEFAULT '0',
    profit_pct        TEXT NOT NULL DEFAULT '0',
    labor_burden_pct  TEXT NOT NULL DEFAULT '0',
    tax_pct           TEXT NOT NULL DEFAULT '0',
    taxable_kinds     TEXT NOT NULL DEFAULT 'material',
    tax_base          TEXT NOT NULL DEFAULT 'cost' CHECK (tax_base IN ('cost', 'price')),
    min_margin_pct    TEXT NOT NULL DEFAULT '0',
    round_to_cents    INTEGER,
    rounding_mode     TEXT NOT NULL DEFAULT 'half_up',
    minimum_charge_cents INTEGER,
    updated_by        TEXT,
    updated_at        TEXT NOT NULL
);

CREATE TABLE price_book (
    id              INTEGER PRIMARY KEY,
    company_id      TEXT NOT NULL,
    price_key       TEXT NOT NULL,
    description     TEXT NOT NULL DEFAULT '',
    kind            TEXT NOT NULL CHECK (kind IN ('material', 'labor', 'equipment', 'sub', 'other')),
    unit            TEXT NOT NULL,
    cost_cents      INTEGER NOT NULL CHECK (cost_cents >= 0),
    labor_hours     TEXT,
    supplier        TEXT,
    is_sample       INTEGER NOT NULL DEFAULT 0,
    effective_date  TEXT NOT NULL,
    created_by      TEXT,
    created_at      TEXT NOT NULL,
    UNIQUE (company_id, price_key, effective_date)
);
CREATE INDEX ix_price_book_key ON price_book (company_id, price_key, effective_date);

CREATE TABLE estimates (
    id                 INTEGER PRIMARY KEY,
    company_id         TEXT NOT NULL,
    customer_id        TEXT,
    job_id             TEXT,
    address            TEXT,
    title              TEXT NOT NULL DEFAULT '',
    status             TEXT NOT NULL DEFAULT 'draft'
                       CHECK (status IN ('draft', 'in_review', 'approved', 'sent', 'won', 'lost', 'expired', 'archived')),
    rev                INTEGER NOT NULL DEFAULT 1,       -- optimistic-concurrency counter, bumps on every write
    revision           INTEGER NOT NULL DEFAULT 1,       -- estimate revision number (v1, v2…) after finalizing
    parent_estimate_id INTEGER REFERENCES estimates (id),
    change_summary     TEXT,
    due_date           TEXT,
    totals_json        TEXT,
    assigned_to        TEXT,
    created_by         TEXT,
    created_at         TEXT NOT NULL,
    updated_by         TEXT,
    updated_at         TEXT NOT NULL
);
CREATE INDEX ix_estimates_company ON estimates (company_id, status);

CREATE TABLE trade_sections (
    id              INTEGER PRIMARY KEY,
    estimate_id     INTEGER NOT NULL REFERENCES estimates (id) ON DELETE CASCADE,
    module_id       TEXT NOT NULL,
    module_version  TEXT,
    params_json     TEXT,
    needs_reprice   INTEGER NOT NULL DEFAULT 0,
    sort_order      INTEGER NOT NULL DEFAULT 0,
    created_by      TEXT,
    created_at      TEXT NOT NULL,
    UNIQUE (estimate_id, module_id)
);

CREATE TABLE line_items (
    id                INTEGER PRIMARY KEY,
    trade_section_id  INTEGER NOT NULL REFERENCES trade_sections (id) ON DELETE CASCADE,
    assembly_use_id   INTEGER,
    kind              TEXT NOT NULL CHECK (kind IN ('material', 'labor', 'equipment', 'sub', 'other')),
    description       TEXT NOT NULL DEFAULT '',
    quantity          TEXT NOT NULL,
    unit              TEXT NOT NULL,
    unit_cost_cents   INTEGER NOT NULL CHECK (unit_cost_cents >= 0),
    waste_pct         TEXT NOT NULL DEFAULT '0',
    price_key         TEXT,
    calc_json         TEXT,          -- full price breakdown from the pricing stack
    total_cents       INTEGER,
    override_by       TEXT,
    sort_order        INTEGER NOT NULL DEFAULT 0,
    created_by        TEXT,
    created_at        TEXT NOT NULL,
    updated_at        TEXT NOT NULL
);
CREATE INDEX ix_line_items_section ON line_items (trade_section_id);

CREATE TABLE estimate_events (
    id            INTEGER PRIMARY KEY,
    company_id    TEXT NOT NULL,
    estimate_id   INTEGER,
    actor         TEXT NOT NULL,        -- user id, or 'agent:<role>' with on_behalf_of
    on_behalf_of  TEXT,
    action        TEXT NOT NULL,
    before_json   TEXT,
    after_json    TEXT,
    at            TEXT NOT NULL
);
CREATE INDEX ix_events_estimate ON estimate_events (estimate_id, at);
"""),
    (2, "director", """
CREATE TABLE director_jobs (
    id                  INTEGER PRIMARY KEY,
    company_id          TEXT NOT NULL,
    estimate_id         INTEGER REFERENCES estimates (id),
    customer_id         TEXT,
    lane                TEXT CHECK (lane IN ('quick_quote', 'standard_estimate', 'full_takeoff')),
    module_id           TEXT,
    playbook_id         TEXT,
    playbook_version    TEXT,
    stage               TEXT NOT NULL DEFAULT 'triage',
    state               TEXT NOT NULL DEFAULT 'active'
                        CHECK (state IN ('active', 'waiting_on_user', 'waiting_on_ai', 'waiting_on_customer',
                                         'waiting_on_feature', 'done', 'cancelled')),
    waiting_on          TEXT,
    assigned_to         TEXT,
    due_date            TEXT,
    request_text        TEXT NOT NULL DEFAULT '',
    answers_json        TEXT,
    open_questions_json TEXT,
    next_step_json      TEXT,
    rev                 INTEGER NOT NULL DEFAULT 1,
    created_by          TEXT,
    created_at          TEXT NOT NULL,
    updated_by          TEXT,
    updated_at          TEXT NOT NULL
);
CREATE INDEX ix_director_jobs_company ON director_jobs (company_id, state);

CREATE TABLE director_steps (
    id            INTEGER PRIMARY KEY,
    job_id        INTEGER NOT NULL REFERENCES director_jobs (id) ON DELETE CASCADE,
    stage         TEXT NOT NULL,
    agent_role    TEXT NOT NULL,
    provider      TEXT,
    state         TEXT NOT NULL CHECK (state IN ('queued', 'running', 'done', 'blocked', 'failed', 'skipped')),
    input_summary TEXT,
    result_json   TEXT,
    actor         TEXT,
    started_at    TEXT NOT NULL,
    finished_at   TEXT
);
CREATE INDEX ix_director_steps_job ON director_steps (job_id);

CREATE TABLE playbook_overrides (
    company_id     TEXT NOT NULL,
    playbook_id    TEXT NOT NULL,
    overrides_json TEXT NOT NULL,
    updated_by     TEXT,
    updated_at     TEXT NOT NULL,
    PRIMARY KEY (company_id, playbook_id)
);

CREATE TABLE director_settings (
    company_id               TEXT PRIMARY KEY,
    quick_send_limit_cents   INTEGER NOT NULL DEFAULT 10000 CHECK (quick_send_limit_cents >= 0),
    calendar_booking_enabled INTEGER NOT NULL DEFAULT 0,
    customer_intake_enabled  INTEGER NOT NULL DEFAULT 0,
    follow_up_days           INTEGER NOT NULL DEFAULT 5 CHECK (follow_up_days >= 1),
    review_reminder_days     INTEGER NOT NULL DEFAULT 2 CHECK (review_reminder_days >= 1),
    briefing_enabled         INTEGER NOT NULL DEFAULT 1,
    briefing_time            TEXT NOT NULL DEFAULT '07:00',
    briefing_channel         TEXT NOT NULL DEFAULT 'chat' CHECK (briefing_channel IN ('chat', 'pwa', 'email')),
    updated_by               TEXT,
    updated_at               TEXT NOT NULL
);
"""),
    (3, "bids", """
CREATE TABLE bids (
    id             INTEGER PRIMARY KEY,
    company_id     TEXT NOT NULL,
    estimate_id    INTEGER NOT NULL REFERENCES estimates (id),
    version        INTEGER NOT NULL,
    number         TEXT NOT NULL,
    customer_id    TEXT,
    customer_json  TEXT,
    scope_text     TEXT,
    inclusions     TEXT,
    exclusions     TEXT,
    terms          TEXT,
    snapshot_json  TEXT NOT NULL,        -- frozen line items and totals at the time the bid was made
    total_cents    INTEGER NOT NULL,
    html_path      TEXT,
    pdf_path       TEXT,
    status         TEXT NOT NULL DEFAULT 'draft'
                   CHECK (status IN ('draft', 'sent', 'viewed', 'won', 'lost', 'expired', 'void')),
    valid_until    TEXT,
    sent_at        TEXT,
    sent_to        TEXT,
    quote_id       TEXT,                 -- AI-Prowler Quotes row (QTE-####) after conversion
    job_id         TEXT,                 -- AI-Prowler Jobs row (JOB-####) after conversion
    rev            INTEGER NOT NULL DEFAULT 1,
    created_by     TEXT,
    created_at     TEXT NOT NULL,
    updated_by     TEXT,
    updated_at     TEXT NOT NULL,
    UNIQUE (estimate_id, version)
);
CREATE INDEX ix_bids_company ON bids (company_id, status);
ALTER TABLE director_jobs ADD COLUMN customer_json TEXT;
"""),
    (4, "standard lane review limit", """
ALTER TABLE director_settings ADD COLUMN review_required_over_cents INTEGER NOT NULL DEFAULT 50000
    CHECK (review_required_over_cents >= 0);
"""),
    (5, "options and multi-trade jobs", """
CREATE TABLE estimate_scenarios (
    id            INTEGER PRIMARY KEY,
    company_id    TEXT NOT NULL,
    estimate_id   INTEGER NOT NULL REFERENCES estimates (id),
    module_id     TEXT NOT NULL,
    option_id     TEXT NOT NULL,
    label         TEXT NOT NULL,
    answers_json  TEXT NOT NULL,         -- the answers this option changes
    total_cents   INTEGER NOT NULL,      -- whole-estimate total with this option
    totals_json   TEXT NOT NULL,
    uses_samples  INTEGER NOT NULL DEFAULT 0,
    chosen        INTEGER NOT NULL DEFAULT 0,
    created_by    TEXT,
    created_at    TEXT NOT NULL,
    UNIQUE (estimate_id, module_id, option_id)
);
CREATE INDEX ix_scenarios_estimate ON estimate_scenarios (estimate_id);
ALTER TABLE director_jobs ADD COLUMN trades_json TEXT;   -- extra trades on one job: {module_id: answers}
"""),
    (6, "director watcher and notices", """
ALTER TABLE director_settings ADD COLUMN watcher_enabled INTEGER NOT NULL DEFAULT 1;
ALTER TABLE director_settings ADD COLUMN watch_interval_minutes INTEGER NOT NULL DEFAULT 15
    CHECK (watch_interval_minutes BETWEEN 5 AND 240);
ALTER TABLE director_settings ADD COLUMN auto_expire_bids INTEGER NOT NULL DEFAULT 1;
ALTER TABLE director_settings ADD COLUMN due_soon_days INTEGER NOT NULL DEFAULT 2 CHECK (due_soon_days BETWEEN 0 AND 30);
ALTER TABLE director_settings ADD COLUMN briefing_email TEXT;
CREATE TABLE director_notices (
    id                INTEGER PRIMARY KEY,
    company_id        TEXT NOT NULL,
    kind              TEXT NOT NULL,      -- briefing, follow_up, expiring, expired, review_reminder, stuck, due_soon, overdue
    dedupe_key        TEXT NOT NULL,      -- one notice per event (e.g. follow_up:12, briefing:2026-11-07)
    job_id            INTEGER,
    estimate_id       INTEGER,
    bid_id            INTEGER,
    message           TEXT NOT NULL,
    created_at        TEXT NOT NULL,
    delivered_via     TEXT,               -- chat (the inbox) or email
    delivered_at      TEXT,
    delivery_attempts INTEGER NOT NULL DEFAULT 0,
    last_error        TEXT,
    read_at           TEXT,
    UNIQUE (company_id, dedupe_key)
);
CREATE INDEX ix_notices_unread ON director_notices (company_id, read_at);
CREATE TABLE director_watch_runs (
    id           INTEGER PRIMARY KEY,
    company_id   TEXT NOT NULL,
    started_at   TEXT NOT NULL,
    finished_at  TEXT,
    result_json  TEXT
);
CREATE INDEX ix_watch_runs_company ON director_watch_runs (company_id, id);
"""),
    (7, "estimate runner and agent manager", """
CREATE TABLE runs (
    id            INTEGER PRIMARY KEY,
    company_id    TEXT NOT NULL,
    estimate_id   INTEGER NOT NULL REFERENCES estimates (id),
    job_id        INTEGER,                 -- the Director job that started it, if any
    plan_set_id   INTEGER,                 -- plan engine (Coder 2 track), NULL until then
    state         TEXT NOT NULL DEFAULT 'running'
                  CHECK (state IN ('running', 'needs_review', 'completed', 'partial', 'failed', 'cancelled')),
    started_by    TEXT NOT NULL,
    created_at    TEXT NOT NULL,
    updated_at    TEXT NOT NULL,
    finished_at   TEXT
);
CREATE INDEX ix_runs_estimate ON runs (company_id, estimate_id);
CREATE TABLE takeoff_tasks (
    id              INTEGER PRIMARY KEY,
    company_id      TEXT NOT NULL,
    run_id          INTEGER NOT NULL REFERENCES runs (id),
    estimate_id     INTEGER NOT NULL,
    module_id       TEXT NOT NULL,
    position        INTEGER NOT NULL,
    sheet_ids_json  TEXT,
    depends_on_json TEXT NOT NULL DEFAULT '[]',
    state           TEXT NOT NULL DEFAULT 'queued'
                    CHECK (state IN ('queued', 'running', 'needs_review', 'completed', 'blocked', 'failed')),
    progress        INTEGER NOT NULL DEFAULT 0,
    proposed_json   TEXT,                  -- quantities a takeoff agent (or person) submitted
    answers_json    TEXT,                  -- quantities a person approved (only these are priced)
    confidence      INTEGER,               -- 0-100, from the takeoff agent
    submitted_by    TEXT,
    reviewed_by     TEXT,
    error           TEXT,
    note            TEXT,
    started_at      TEXT,
    finished_at     TEXT,
    updated_at      TEXT NOT NULL,
    UNIQUE (run_id, module_id)
);
CREATE INDEX ix_tasks_run ON takeoff_tasks (run_id);
CREATE TABLE agent_configs (
    company_id           TEXT NOT NULL,
    module_id            TEXT NOT NULL,
    enabled              INTEGER NOT NULL DEFAULT 1,
    confidence_threshold INTEGER NOT NULL DEFAULT 85 CHECK (confidence_threshold BETWEEN 0 AND 100),
    auto_advance         INTEGER NOT NULL DEFAULT 0,
    sheet_rules_json     TEXT,
    defaults_json        TEXT,
    updated_by           TEXT,
    updated_at           TEXT,
    PRIMARY KEY (company_id, module_id)
);
"""),
    (8, "api-key agents: roles, budgets, usage, task queue", """
CREATE TABLE agent_roles (
    company_id        TEXT NOT NULL,
    role              TEXT NOT NULL,
    provider          TEXT NOT NULL DEFAULT 'off'
                      CHECK (provider IN ('off', 'chat_only', 'claude_api', 'grok_api')),
    model             TEXT,                   -- NULL = AI-Prowler's agent model for that provider
    fallback_provider TEXT CHECK (fallback_provider IS NULL OR fallback_provider IN ('claude_api', 'grok_api')),
    updated_by        TEXT,
    updated_at        TEXT,
    PRIMARY KEY (company_id, role)
);
CREATE TABLE agent_budgets (
    company_id    TEXT PRIMARY KEY,
    daily_cents   INTEGER NOT NULL DEFAULT 200,
    monthly_cents INTEGER NOT NULL DEFAULT 2000,
    updated_by    TEXT,
    updated_at    TEXT
);
CREATE TABLE agent_tasks (
    id            INTEGER PRIMARY KEY,
    company_id    TEXT NOT NULL,
    role          TEXT NOT NULL,
    dedupe_key    TEXT NOT NULL,
    estimate_id   INTEGER,
    job_id        INTEGER,
    bid_id        INTEGER,
    state         TEXT NOT NULL DEFAULT 'queued'
                  CHECK (state IN ('queued', 'waiting_for_ai', 'paused', 'done', 'failed', 'cancelled')),
    attempts      INTEGER NOT NULL DEFAULT 0,
    provider_used TEXT,
    model_used    TEXT,
    result_json   TEXT,                   -- the actions that were applied, and any drafts
    applied_at    TEXT,                   -- when a person used a draft
    error         TEXT,
    created_at    TEXT NOT NULL,
    updated_at    TEXT NOT NULL,
    finished_at   TEXT,
    UNIQUE (company_id, dedupe_key)
);
CREATE INDEX ix_agent_tasks_state ON agent_tasks (company_id, state, id);
CREATE TABLE agent_usage (
    id            INTEGER PRIMARY KEY,
    company_id    TEXT NOT NULL,
    task_id       INTEGER,
    role          TEXT NOT NULL,
    provider      TEXT NOT NULL,
    model         TEXT,
    input_tokens  INTEGER NOT NULL DEFAULT 0,
    output_tokens INTEGER NOT NULL DEFAULT 0,
    cost_micros   INTEGER NOT NULL DEFAULT 0, -- millionths of a dollar
    ok            INTEGER NOT NULL DEFAULT 1,
    error         TEXT,
    at            TEXT NOT NULL
);
CREATE INDEX ix_agent_usage_company ON agent_usage (company_id, at);
"""),
    (9, "actual job costs for the learning loop", """
CREATE TABLE estimate_actuals (
    id                   INTEGER PRIMARY KEY,
    company_id           TEXT NOT NULL,
    estimate_id          INTEGER NOT NULL REFERENCES estimates (id) ON DELETE CASCADE,
    line_item_id         INTEGER,
    price_key            TEXT,
    module_id            TEXT,
    kind                 TEXT CHECK (kind IS NULL OR kind IN ('material', 'labor', 'equipment', 'sub', 'other')),
    description          TEXT NOT NULL DEFAULT '',
    est_quantity         TEXT,
    est_unit_cost_cents  INTEGER,
    est_total_cents      INTEGER,
    actual_quantity      TEXT,
    actual_cost_cents    INTEGER NOT NULL CHECK (actual_cost_cents >= 0),
    actual_hours         TEXT,
    note                 TEXT,
    recorded_by          TEXT,
    recorded_at          TEXT NOT NULL
);
CREATE INDEX ix_actuals_estimate ON estimate_actuals (company_id, estimate_id);
CREATE INDEX ix_actuals_key ON estimate_actuals (company_id, price_key)
"""),
    (10, "assignments for one person, practice project", """
ALTER TABLE director_notices ADD COLUMN for_user TEXT;
ALTER TABLE estimates ADD COLUMN is_practice INTEGER NOT NULL DEFAULT 0
"""),
    (11, "drawing model: plan sets, sheets, viewports, drawing objects, schedules, legends", """
CREATE TABLE plan_sets (
    id                     INTEGER PRIMARY KEY,
    company_id             TEXT NOT NULL,
    estimate_id            INTEGER NOT NULL REFERENCES estimates (id) ON DELETE CASCADE,
    file_path              TEXT NOT NULL,
    original_name          TEXT NOT NULL,
    file_type              TEXT NOT NULL CHECK (file_type IN ('pdf', 'image', 'dxf', 'dwg')),
    file_size              INTEGER NOT NULL,
    sha256                 TEXT NOT NULL,
    page_count             INTEGER,
    revision               INTEGER NOT NULL DEFAULT 1,
    supersedes_plan_set_id INTEGER REFERENCES plan_sets (id) ON DELETE SET NULL,
    status                 TEXT NOT NULL DEFAULT 'uploaded'
                           CHECK (status IN ('uploaded', 'processing', 'processed', 'failed')),
    error                  TEXT,
    engine                 TEXT,
    validation_json        TEXT,
    uploaded_by            TEXT NOT NULL,
    created_at             TEXT NOT NULL,
    processed_at           TEXT
);
CREATE INDEX ix_plan_sets_estimate ON plan_sets (company_id, estimate_id);
CREATE INDEX ix_plan_sets_hash ON plan_sets (company_id, estimate_id, sha256);

CREATE TABLE sheets (
    id             INTEGER PRIMARY KEY,
    company_id     TEXT NOT NULL,
    plan_set_id    INTEGER NOT NULL REFERENCES plan_sets (id) ON DELETE CASCADE,
    page_no        INTEGER NOT NULL,
    sheet_no       TEXT,
    title          TEXT,
    discipline     TEXT NOT NULL DEFAULT 'other',
    revision       TEXT,
    revision_date  TEXT,
    units          TEXT NOT NULL DEFAULT 'paper_in',
    width          TEXT,
    height         TEXT,
    image_path     TEXT,
    confidence     TEXT
);
CREATE INDEX ix_sheets_plan_set ON sheets (plan_set_id, page_no);

CREATE TABLE viewports (
    id                INTEGER PRIMARY KEY,
    company_id        TEXT NOT NULL,
    sheet_id          INTEGER NOT NULL REFERENCES sheets (id) ON DELETE CASCADE,
    label             TEXT,
    bbox_json         TEXT,
    scale_note        TEXT,
    scale_ratio       TEXT,
    scale_method      TEXT,
    scale_confidence  TEXT,
    is_nts            INTEGER NOT NULL DEFAULT 0,
    scale_set_by      TEXT,
    scale_set_at      TEXT
);
CREATE INDEX ix_viewports_sheet ON viewports (sheet_id);

CREATE TABLE drawing_objects (
    id               INTEGER PRIMARY KEY,
    company_id       TEXT NOT NULL,
    sheet_id         INTEGER NOT NULL REFERENCES sheets (id) ON DELETE CASCADE,
    viewport_id      INTEGER REFERENCES viewports (id) ON DELETE SET NULL,
    kind             TEXT NOT NULL CHECK (kind IN ('line', 'polyline', 'polygon', 'room', 'wall', 'opening',
                                                   'symbol', 'text', 'dimension')),
    geometry_json    TEXT NOT NULL,
    real_units_json  TEXT,
    layer            TEXT,
    block_name       TEXT,
    label            TEXT,
    tag              TEXT,
    source           TEXT NOT NULL CHECK (source IN ('cad', 'vector', 'raster', 'ai', 'manual')),
    confidence       TEXT,
    revision_status  TEXT NOT NULL DEFAULT 'current'
);
CREATE INDEX ix_objects_sheet ON drawing_objects (sheet_id, kind);
CREATE INDEX ix_objects_tag ON drawing_objects (company_id, tag);

CREATE TABLE schedules (
    id             INTEGER PRIMARY KEY,
    company_id     TEXT NOT NULL,
    sheet_id       INTEGER NOT NULL REFERENCES sheets (id) ON DELETE CASCADE,
    schedule_type  TEXT NOT NULL,
    title          TEXT,
    bbox_json      TEXT,
    confidence     TEXT
);
CREATE INDEX ix_schedules_sheet ON schedules (sheet_id);

CREATE TABLE schedule_rows (
    id                 INTEGER PRIMARY KEY,
    company_id         TEXT NOT NULL,
    schedule_id        INTEGER NOT NULL REFERENCES schedules (id) ON DELETE CASCADE,
    mark               TEXT,
    fields_json        TEXT NOT NULL DEFAULT '{}',
    linked_object_ids  TEXT NOT NULL DEFAULT '[]',
    confidence         TEXT,
    reviewed_by        TEXT,
    reviewed_at        TEXT
);
CREATE INDEX ix_schedule_rows ON schedule_rows (schedule_id);

CREATE TABLE legends (
    id          INTEGER PRIMARY KEY,
    company_id  TEXT NOT NULL,
    sheet_id    INTEGER NOT NULL REFERENCES sheets (id) ON DELETE CASCADE,
    discipline  TEXT,
    title       TEXT,
    bbox_json   TEXT,
    confidence  TEXT
);
CREATE INDEX ix_legends_sheet ON legends (sheet_id)
"""),
    (12, "measurements: proposed, approved (locked), rejected; suggested changes", """
CREATE TABLE measurements (
    id                 INTEGER PRIMARY KEY,
    company_id         TEXT NOT NULL,
    estimate_id        INTEGER NOT NULL REFERENCES estimates (id) ON DELETE CASCADE,
    module_id          TEXT,
    trade_section_id   INTEGER,
    feeds              TEXT,
    sheet_id           INTEGER REFERENCES sheets (id) ON DELETE SET NULL,
    viewport_id        INTEGER REFERENCES viewports (id) ON DELETE SET NULL,
    layer              TEXT,
    kind               TEXT NOT NULL CHECK (kind IN ('area', 'length', 'perimeter', 'count', 'volume', 'other')),
    label              TEXT,
    room               TEXT,
    qty                TEXT NOT NULL,
    unit               TEXT NOT NULL,
    source_object_ids  TEXT NOT NULL DEFAULT '[]',
    calc_json          TEXT,
    geometry_json      TEXT,
    method             TEXT NOT NULL CHECK (method IN ('cad', 'vector', 'raster', 'ai', 'manual', 'typed')),
    confidence         TEXT,
    status             TEXT NOT NULL DEFAULT 'proposed' CHECK (status IN ('proposed', 'approved', 'rejected')),
    locked             INTEGER NOT NULL DEFAULT 0,
    suggested_qty      TEXT,
    suggested_by       TEXT,
    suggested_reason   TEXT,
    suggested_at       TEXT,
    needs_remeasure    INTEGER NOT NULL DEFAULT 0,
    reject_reason      TEXT,
    proposed_by        TEXT NOT NULL,
    created_at         TEXT NOT NULL,
    updated_at         TEXT NOT NULL,
    approved_by        TEXT,
    approved_at        TEXT
);
CREATE INDEX ix_measurements_estimate ON measurements (company_id, estimate_id, module_id, status);
CREATE INDEX ix_measurements_sheet ON measurements (sheet_id)
"""),
    (13, "reviews with versions, AI send log, crop notice and review-before-send settings", """
CREATE TABLE reviews (
    id               INTEGER PRIMARY KEY,
    company_id       TEXT NOT NULL,
    estimate_id      INTEGER NOT NULL REFERENCES estimates (id) ON DELETE CASCADE,
    target_type      TEXT NOT NULL CHECK (target_type IN ('count', 'measurement', 'detection_set', 'schedule')),
    target_id        INTEGER NOT NULL,
    version          INTEGER NOT NULL,
    base_version     INTEGER,
    status           TEXT NOT NULL CHECK (status IN ('original', 'in_review', 'approved', 'superseded', 'cancelled')),
    object_ids       TEXT NOT NULL DEFAULT '[]',
    changes_json     TEXT NOT NULL DEFAULT '{}',
    result_qty       TEXT,
    unit             TEXT,
    note             TEXT,
    reviewer_id      TEXT,
    approver_id      TEXT,
    second_check_by  TEXT,
    second_check_at  TEXT,
    created_at       TEXT NOT NULL,
    approved_at      TEXT,
    UNIQUE (company_id, target_type, target_id, version)
);
CREATE INDEX ix_reviews_estimate ON reviews (company_id, estimate_id, status);

CREATE TABLE ai_send_log (
    id           INTEGER PRIMARY KEY,
    company_id   TEXT NOT NULL,
    estimate_id  INTEGER,
    sheet_id     INTEGER,
    kind         TEXT NOT NULL CHECK (kind IN ('crop', 'full_sheet')),
    purpose      TEXT NOT NULL,
    bbox_json    TEXT,
    width_px     INTEGER,
    height_px    INTEGER,
    bytes        INTEGER,
    sha256       TEXT,
    file_path    TEXT,
    provider     TEXT,
    user_asked   INTEGER NOT NULL DEFAULT 0,
    actor        TEXT NOT NULL,
    created_at   TEXT NOT NULL
);
CREATE INDEX ix_ai_send_log ON ai_send_log (company_id, created_at);

ALTER TABLE company_profile ADD COLUMN crop_notice_shown_at TEXT;
ALTER TABLE company_profile ADD COLUMN require_reviews_before_send INTEGER NOT NULL DEFAULT 0
"""),
    # Coder 2 Sprint 10 (Symbol Recognition Engine v1). Plan-set dictionary entries are definitions with a legend_id
    # and no library (they go when the plan set is read again); standard, company and firm definitions have a library.
    (14, "symbol libraries, definitions, examples and detections", """
CREATE TABLE symbol_libraries (
    id          INTEGER PRIMARY KEY,
    company_id  TEXT NOT NULL,
    level       TEXT NOT NULL CHECK (level IN ('standard', 'company', 'firm')),
    firm_name   TEXT,
    version     INTEGER NOT NULL DEFAULT 1,
    updated_at  TEXT NOT NULL
);
CREATE UNIQUE INDEX ux_symbol_libraries ON symbol_libraries (company_id, level, COALESCE(firm_name, ''));

CREATE TABLE symbol_definitions (
    id                INTEGER PRIMARY KEY,
    company_id        TEXT NOT NULL,
    library_id        INTEGER REFERENCES symbol_libraries (id) ON DELETE CASCADE,
    plan_set_id       INTEGER REFERENCES plan_sets (id) ON DELETE CASCADE,
    legend_id         INTEGER REFERENCES legends (id) ON DELETE CASCADE,
    entry_key         TEXT,
    code              TEXT,
    description       TEXT,
    subscripts_json   TEXT NOT NULL DEFAULT '[]',
    item_type         TEXT,
    trade             TEXT,
    assembly_id       TEXT,
    ocr_aliases_json  TEXT NOT NULL DEFAULT '[]',
    block_names_json  TEXT NOT NULL DEFAULT '[]',
    confidence        TEXT,
    needs_confirming  INTEGER NOT NULL DEFAULT 0,
    status            TEXT NOT NULL DEFAULT 'proposed' CHECK (status IN ('proposed', 'approved', 'rejected')),
    approved_by       TEXT,
    approved_at       TEXT,
    version           INTEGER NOT NULL DEFAULT 1,
    created_at        TEXT NOT NULL
);
CREATE INDEX ix_symbol_definitions_library ON symbol_definitions (company_id, library_id, item_type);
CREATE INDEX ix_symbol_definitions_plan_set ON symbol_definitions (plan_set_id);

CREATE TABLE symbol_examples (
    id               INTEGER PRIMARY KEY,
    company_id       TEXT NOT NULL,
    definition_id    INTEGER NOT NULL REFERENCES symbol_definitions (id) ON DELETE CASCADE,
    image_path       TEXT,
    source_sheet_id  INTEGER REFERENCES sheets (id) ON DELETE SET NULL,
    source           TEXT NOT NULL CHECK (source IN ('legend', 'confirmed', 'standard')),
    created_at       TEXT NOT NULL
);
CREATE INDEX ix_symbol_examples ON symbol_examples (definition_id);

CREATE TABLE symbol_detections (
    id                 INTEGER PRIMARY KEY,
    company_id         TEXT NOT NULL,
    plan_set_id        INTEGER NOT NULL REFERENCES plan_sets (id) ON DELETE CASCADE,
    drawing_object_id  INTEGER REFERENCES drawing_objects (id) ON DELETE CASCADE,
    definition_id      INTEGER REFERENCES symbol_definitions (id) ON DELETE SET NULL,
    sheet_id           INTEGER NOT NULL REFERENCES sheets (id) ON DELETE CASCADE,
    viewport_id        INTEGER REFERENCES viewports (id) ON DELETE SET NULL,
    room_id            INTEGER REFERENCES drawing_objects (id) ON DELETE SET NULL,
    item_type          TEXT,
    trade              TEXT,
    label              TEXT,
    location_json      TEXT NOT NULL,
    rotation           TEXT,
    mirrored           INTEGER NOT NULL DEFAULT 0,
    method             TEXT NOT NULL CHECK (method IN ('cad', 'vector', 'raster', 'ocr', 'ai', 'manual')),
    scores_json        TEXT NOT NULL DEFAULT '{}',
    confidence         TEXT,
    needs_review       INTEGER NOT NULL DEFAULT 0,
    evidence_crop      TEXT,
    status             TEXT NOT NULL DEFAULT 'proposed' CHECK (status IN ('proposed', 'approved', 'rejected')),
    reviewed_by        TEXT,
    reviewed_at        TEXT,
    created_at         TEXT NOT NULL
);
CREATE INDEX ix_symbol_detections ON symbol_detections (company_id, plan_set_id, item_type, status);
CREATE INDEX ix_symbol_detections_sheet ON symbol_detections (sheet_id)
"""),
    # Coder 2 Sprint 11 (visual verification, company library and learning): where a detection came from and what the
    # engine first said (history is never rewritten); vector line work kept with a confirmed example so future plan
    # sets can match it.
    (15, "symbol review: detection origin and original result; example line work", """
ALTER TABLE symbol_detections ADD COLUMN origin TEXT NOT NULL DEFAULT 'engine';
ALTER TABLE symbol_detections ADD COLUMN original_json TEXT;
ALTER TABLE symbol_examples ADD COLUMN template_json TEXT;
ALTER TABLE symbol_examples ADD COLUMN detection_id INTEGER;
ALTER TABLE symbol_examples ADD COLUMN added_by TEXT
"""),
    (16, "revision reports, processing-PC queue, server compute limits", """
CREATE TABLE revision_reports (
    id                       INTEGER PRIMARY KEY,
    company_id               TEXT NOT NULL,
    estimate_id              INTEGER NOT NULL REFERENCES estimates (id) ON DELETE CASCADE,
    old_plan_set_id          INTEGER REFERENCES plan_sets (id) ON DELETE SET NULL,
    new_plan_set_id          INTEGER REFERENCES plan_sets (id) ON DELETE SET NULL,
    summary_json             TEXT NOT NULL,
    changed_object_ids       TEXT NOT NULL DEFAULT '[]',
    flagged_measurement_ids  TEXT NOT NULL DEFAULT '[]',
    carried_measurement_ids  TEXT NOT NULL DEFAULT '[]',
    created_by               TEXT NOT NULL,
    created_at               TEXT NOT NULL
);
CREATE INDEX ix_revision_reports ON revision_reports (company_id, estimate_id);

ALTER TABLE plan_sets ADD COLUMN queue_state TEXT;
ALTER TABLE plan_sets ADD COLUMN queue_pc TEXT;
ALTER TABLE plan_sets ADD COLUMN queued_at TEXT;
ALTER TABLE plan_sets ADD COLUMN published_from TEXT;
ALTER TABLE plan_sets ADD COLUMN published_at TEXT;
ALTER TABLE plan_sets ADD COLUMN server_job TEXT;

ALTER TABLE company_profile ADD COLUMN server_small_processing INTEGER NOT NULL DEFAULT 0;
ALTER TABLE company_profile ADD COLUMN server_small_max_sheets INTEGER NOT NULL DEFAULT 10
"""),
    (17, "design firm on plan sets, assembly uses, line overrides", """
ALTER TABLE plan_sets ADD COLUMN design_firm TEXT;
ALTER TABLE plan_sets ADD COLUMN design_firm_source TEXT;
CREATE INDEX ix_plan_sets_firm ON plan_sets (company_id, design_firm);

CREATE TABLE assembly_uses (
    id                INTEGER PRIMARY KEY,
    company_id        TEXT NOT NULL,
    estimate_id       INTEGER NOT NULL REFERENCES estimates (id) ON DELETE CASCADE,
    trade_section_id  INTEGER NOT NULL REFERENCES trade_sections (id) ON DELETE CASCADE,
    assembly_id       TEXT NOT NULL,          -- module id @ version: the module's line rules are its assembly
    module_id         TEXT NOT NULL,
    params_json       TEXT NOT NULL,          -- every answer used, measured or typed
    sources_json      TEXT NOT NULL,          -- per question: measured (with measurement ids), typed or default
    measurement_ids   TEXT NOT NULL DEFAULT '[]',
    applied_by        TEXT NOT NULL,
    applied_at        TEXT NOT NULL
);
CREATE INDEX ix_assembly_uses_section ON assembly_uses (trade_section_id);

ALTER TABLE line_items ADD COLUMN override_reason TEXT;
ALTER TABLE line_items ADD COLUMN override_at TEXT
"""),
    (18, "guided tours: help progress per user", """
CREATE TABLE help_progress (
    user_id     TEXT NOT NULL,
    tour_id     TEXT NOT NULL,
    status      TEXT NOT NULL DEFAULT not_started,
    updated_at  TEXT NOT NULL,
    PRIMARY KEY (user_id, tour_id)
);
CREATE INDEX ix_help_progress_user ON help_progress (user_id)
"""),
    (19, "price book rows carry their trade", """
ALTER TABLE price_book ADD COLUMN module_id TEXT
"""),
    (20, "concrete agent auto-runs", """
CREATE TABLE auto_runs (
    id                   INTEGER PRIMARY KEY,
    company_id           TEXT NOT NULL,
    estimate_id          INTEGER NOT NULL,
    sheet_id             INTEGER NOT NULL,
    viewport_id          INTEGER NOT NULL,
    module_id            TEXT NOT NULL,
    status               TEXT NOT NULL DEFAULT 'running' CHECK (status IN ('running', 'done', 'failed')),
    step                 TEXT NOT NULL DEFAULT 'starting',
    error                TEXT,
    candidate_id         TEXT,
    candidates_json      TEXT NOT NULL DEFAULT '[]',
    measurement_ids_json TEXT NOT NULL DEFAULT '[]',
    created_by           TEXT NOT NULL,
    created_at           TEXT NOT NULL,
    updated_at           TEXT NOT NULL
)
"""),
    (21, "per-trade sheet activation for takeoff", """
CREATE TABLE sheet_trade_active (
    company_id  TEXT NOT NULL,
    sheet_id    INTEGER NOT NULL,
    module_id   TEXT NOT NULL,
    active      INTEGER NOT NULL CHECK (active IN (0, 1)),
    updated_by  TEXT,
    updated_at  TEXT NOT NULL,
    PRIMARY KEY (company_id, sheet_id, module_id)
);
CREATE INDEX ix_sheet_trade_active_sheet ON sheet_trade_active (company_id, sheet_id)
"""),
    (22, "AI log: every LLM call, what was sent and what came back", """
CREATE TABLE ai_log (
    id               INTEGER PRIMARY KEY,
    company_id       TEXT NOT NULL,
    created_at       TEXT NOT NULL,
    provider         TEXT NOT NULL,
    model            TEXT NOT NULL,
    role             TEXT NOT NULL,
    purpose          TEXT NOT NULL,
    auto_run_id      INTEGER,
    task_id          INTEGER,
    estimate_id      INTEGER,
    system_prompt    TEXT NOT NULL,
    user_prompt      TEXT NOT NULL,
    images_json      TEXT NOT NULL DEFAULT [],
    response_text    TEXT,
    parsed_json      TEXT,
    input_tokens     INTEGER NOT NULL DEFAULT 0,
    output_tokens    INTEGER NOT NULL DEFAULT 0,
    cost_micros      INTEGER NOT NULL DEFAULT 0,
    duration_ms      INTEGER,
    ok               INTEGER NOT NULL,
    error            TEXT
);
CREATE INDEX ix_ai_log_company ON ai_log (company_id, created_at);
CREATE INDEX ix_ai_log_run ON ai_log (company_id, auto_run_id)
"""),
    # 2026-11-12, David: every project gets a Director job, in a new 'project' lane. SQLite can't change a CHECK, so
    # director_jobs is rebuilt. director_steps is rebuilt with it, pointing at the new table first, so dropping the old
    # jobs table never cascades into the steps (the rename then moves the steps' reference to director_jobs).
    (23, "project lane for Director jobs", """
CREATE TABLE director_jobs_new (
    id                  INTEGER PRIMARY KEY,
    company_id          TEXT NOT NULL,
    estimate_id         INTEGER REFERENCES estimates (id),
    customer_id         TEXT,
    lane                TEXT CHECK (lane IN ('quick_quote', 'standard_estimate', 'full_takeoff', 'project')),
    module_id           TEXT,
    playbook_id         TEXT,
    playbook_version    TEXT,
    stage               TEXT NOT NULL DEFAULT 'triage',
    state               TEXT NOT NULL DEFAULT 'active'
                        CHECK (state IN ('active', 'waiting_on_user', 'waiting_on_ai', 'waiting_on_customer',
                                         'waiting_on_feature', 'done', 'cancelled')),
    waiting_on          TEXT,
    assigned_to         TEXT,
    due_date            TEXT,
    request_text        TEXT NOT NULL DEFAULT '',
    answers_json        TEXT,
    open_questions_json TEXT,
    next_step_json      TEXT,
    rev                 INTEGER NOT NULL DEFAULT 1,
    created_by          TEXT,
    created_at          TEXT NOT NULL,
    updated_by          TEXT,
    updated_at          TEXT NOT NULL,
    customer_json       TEXT,
    trades_json         TEXT
);
INSERT INTO director_jobs_new (id, company_id, estimate_id, customer_id, lane, module_id, playbook_id, playbook_version,
    stage, state, waiting_on, assigned_to, due_date, request_text, answers_json, open_questions_json, next_step_json,
    rev, created_by, created_at, updated_by, updated_at, customer_json, trades_json)
  SELECT id, company_id, estimate_id, customer_id, lane, module_id, playbook_id, playbook_version,
    stage, state, waiting_on, assigned_to, due_date, request_text, answers_json, open_questions_json, next_step_json,
    rev, created_by, created_at, updated_by, updated_at, customer_json, trades_json FROM director_jobs;
CREATE TABLE director_steps_new (
    id            INTEGER PRIMARY KEY,
    job_id        INTEGER NOT NULL REFERENCES director_jobs_new (id) ON DELETE CASCADE,
    stage         TEXT NOT NULL,
    agent_role    TEXT NOT NULL,
    provider      TEXT,
    state         TEXT NOT NULL CHECK (state IN ('queued', 'running', 'done', 'blocked', 'failed', 'skipped')),
    input_summary TEXT,
    result_json   TEXT,
    actor         TEXT,
    started_at    TEXT NOT NULL,
    finished_at   TEXT
);
INSERT INTO director_steps_new (id, job_id, stage, agent_role, provider, state, input_summary, result_json, actor,
    started_at, finished_at)
  SELECT id, job_id, stage, agent_role, provider, state, input_summary, result_json, actor, started_at, finished_at
  FROM director_steps;
DROP TABLE director_steps;
DROP TABLE director_jobs;
ALTER TABLE director_jobs_new RENAME TO director_jobs;
ALTER TABLE director_steps_new RENAME TO director_steps;
CREATE INDEX ix_director_jobs_company ON director_jobs (company_id, state);
CREATE INDEX ix_director_jobs_estimate ON director_jobs (company_id, estimate_id);
CREATE INDEX ix_director_steps_job ON director_steps (job_id)
"""),
    # 2026-11-13 (David): the auto calibrator's result per view - how it calibrated (the dimensions it used and the
    # cross-check), or that a person has to calibrate it by hand and why. NULL = never tried.
    (24, "auto calibration result on viewports", """
ALTER TABLE viewports ADD COLUMN calibration_json TEXT
"""),
    # 2026-11-13 (David): projects sent from a PC to the server (project_sync.py). One row per sending PC's project,
    # so a second send updates the same server estimate instead of making a new one.
    (25, "projects received from PCs", """
CREATE TABLE project_sync (
    company_id          TEXT NOT NULL,
    source_key          TEXT NOT NULL,
    estimate_id         INTEGER NOT NULL,
    source_pc           TEXT,
    source_estimate_id  INTEGER,
    title               TEXT,
    sent_by             TEXT,
    sent_at             TEXT,
    received_by         TEXT,
    received_at         TEXT NOT NULL,
    PRIMARY KEY (company_id, source_key)
);
CREATE INDEX ix_project_sync_estimate ON project_sync (company_id, estimate_id)
"""),
    # 2026-11-16 (David): a change order is its own estimate (priced, approved and quoted on its own) for more or
    # different work after the customer accepted; it points at the accepted estimate it adds to.
    (26, "change orders", """
ALTER TABLE estimates ADD COLUMN change_order_of INTEGER;
CREATE INDEX ix_estimates_change_order_of ON estimates (change_order_of)
"""),
    # 2026-11-17 (David): Muse is a provider for the AI agents now, so agent_roles must accept
    # 'muse_api' as a provider and as a fallback. SQLite can't change a CHECK, so the table is rebuilt.
    (27, "Muse provider for agent roles", """
CREATE TABLE agent_roles_new (
    company_id        TEXT NOT NULL,
    role              TEXT NOT NULL,
    provider          TEXT NOT NULL DEFAULT 'off'
                      CHECK (provider IN ('off', 'chat_only', 'claude_api', 'grok_api', 'muse_api')),
    model             TEXT,                   -- NULL = AI-Prowler's agent model for that provider
    fallback_provider TEXT CHECK (fallback_provider IS NULL OR fallback_provider IN ('claude_api', 'grok_api', 'muse_api')),
    updated_by        TEXT,
    updated_at        TEXT,
    PRIMARY KEY (company_id, role)
);
INSERT INTO agent_roles_new (company_id, role, provider, model, fallback_provider, updated_by, updated_at)
  SELECT company_id, role, provider, model, fallback_provider, updated_by, updated_at FROM agent_roles;
DROP TABLE agent_roles;
ALTER TABLE agent_roles_new RENAME TO agent_roles
"""),
    # 2026-11-18 (David): the Inspector agent's code reviews on electrical estimates, and the zip-code
    # cache behind them. Each run is a new inspection_reviews row; the UI shows the latest. zip_cache is
    # reference data (a zip's place is the same for every company), so it carries no company_id.
    (28, "inspection reviews and zip cache", """
CREATE TABLE inspection_reviews (
    id               INTEGER PRIMARY KEY,
    company_id       TEXT NOT NULL,
    estimate_id      INTEGER NOT NULL REFERENCES estimates (id) ON DELETE CASCADE,
    zip_code         TEXT NOT NULL,
    jurisdiction_json TEXT NOT NULL DEFAULT '{}',
    nec_edition      TEXT,
    checklist_json   TEXT NOT NULL,
    status           TEXT NOT NULL DEFAULT 'complete',
    created_by       TEXT,
    created_at       TEXT NOT NULL
);
CREATE INDEX ix_inspection_reviews_estimate ON inspection_reviews (company_id, estimate_id, id);
CREATE TABLE zip_cache (
    zip_code     TEXT PRIMARY KEY,
    city         TEXT NOT NULL,
    state        TEXT NOT NULL,
    state_abbr   TEXT NOT NULL,
    looked_up_at TEXT NOT NULL
)
"""),
    # 2026-11-18 (David): the Bill of Materials' ordered checklist, and the Inspector's
    # review per trade. bom_ordered keys on section+item (not line id) so the flags
    # survive a re-price. inspection_reviews gains module_id (one row per trade per
    # run); v28 rows were all electrical, so the default is 'electrical'.
    (29, "BOM ordered flags and inspection review per trade", """
CREATE TABLE bom_ordered (
    company_id   TEXT NOT NULL,
    estimate_id  INTEGER NOT NULL REFERENCES estimates (id) ON DELETE CASCADE,
    section_id   INTEGER NOT NULL,
    item_key     TEXT NOT NULL,
    ordered_by   TEXT,
    ordered_at   TEXT NOT NULL,
    PRIMARY KEY (company_id, estimate_id, section_id, item_key)
);
CREATE INDEX ix_bom_ordered_estimate ON bom_ordered (company_id, estimate_id);
ALTER TABLE inspection_reviews ADD COLUMN module_id TEXT NOT NULL DEFAULT 'electrical';
CREATE INDEX ix_inspection_reviews_trade ON inspection_reviews (company_id, estimate_id, module_id, id)
"""),
    # 2026-11-19 (David): an AI Auto Run rerun recalculates the trade on the sheet from scratch; whether the items a
    # person already approved are kept (and not proposed again) is the person's choice, per run. 1 = keep them.
    (30, "AI Auto Run keeps approved items (choice per run)", """
ALTER TABLE auto_runs ADD COLUMN keep_approved INTEGER NOT NULL DEFAULT 1 CHECK (keep_approved IN (0, 1))
"""),
    # 2026-11-21 (David: show the AI's streaming progress with the waiting message, "this helps the user see what's
    # going on"): while AI Auto Run reads a plan, the runner keeps the AI's latest sentence and how much has come back
    # here ({phase, thought, answer_chars, thinking_chars, at}); cleared when the run ends.
    (31, "AI Auto Run shows the AI's live progress", """
ALTER TABLE auto_runs ADD COLUMN live_json TEXT
"""),
    # 2026-11-30 (David): an example picture for a price book material item ("price:<price_key>") or a trade's choice
    # ("choice:<module>/<question>/<column>/<value>", e.g. the casement window style), shown in the windows list, its
    # hover pop-ups and on the customer's quote. The company's own picture replaces the trade's built-in drawing. Small
    # (the browser shrinks it to 800 px), so it's kept in the database and goes with its backups.
    (32, "example pictures for price book items and trade choices", """
CREATE TABLE item_pictures (
    company_id   TEXT NOT NULL,
    ref          TEXT NOT NULL,
    mime         TEXT NOT NULL,
    data         BLOB NOT NULL,
    uploaded_by  TEXT,
    uploaded_at  TEXT NOT NULL,
    PRIMARY KEY (company_id, ref)
)
"""),
    # 2026-12-01 (David: "the whole inspection must be zip code based and work across all 50 states"): the zip's
    # county (the energy code's climate zone and many permit offices go by county) and its center point. A row
    # cached before this has county NULL and is filled the next time that zip is looked up; '' means looked up
    # and the county service had none.
    (33, "zip codes know their county", """
ALTER TABLE zip_cache ADD COLUMN latitude TEXT;
ALTER TABLE zip_cache ADD COLUMN longitude TEXT;
ALTER TABLE zip_cache ADD COLUMN county TEXT;
ALTER TABLE zip_cache ADD COLUMN county_fips TEXT
"""),
    # 2026-12-03 (David: takeoff parity with zzTakeoff, Phase 1). A person's fix to a sheet's number, title or
    # discipline is kept by plan set and page, so reading the plans again keeps it. Takeoff import remembers which
    # trade question a Bluebeam/PlanSwift/zzTakeoff item name feeds once a person has confirmed it.
    (34, "sheet name fixes and remembered takeoff import names", """
CREATE TABLE sheet_name_fixes (
    company_id   TEXT NOT NULL,
    plan_set_id  INTEGER NOT NULL REFERENCES plan_sets (id) ON DELETE CASCADE,
    page_no      INTEGER NOT NULL,
    sheet_no     TEXT,
    title        TEXT,
    discipline   TEXT,
    set_by       TEXT NOT NULL,
    set_at       TEXT NOT NULL,
    PRIMARY KEY (company_id, plan_set_id, page_no)
);
CREATE TABLE takeoff_import_names (
    company_id    TEXT NOT NULL,
    name_key      TEXT NOT NULL,
    name          TEXT NOT NULL,
    source        TEXT,
    module_id     TEXT,
    feeds         TEXT,
    skip          INTEGER NOT NULL DEFAULT 0,
    confirmed_by  TEXT NOT NULL,
    confirmed_at  TEXT NOT NULL,
    PRIMARY KEY (company_id, name_key)
)
"""),
    # 2026-12-03 takeoff parity F4: a length or area measured on a plan (seen from above) can carry its slope - a roof
    # pitch like 6/12, a ramp. NULL = not given (flat as drawn). The true quantity is qty x sqrt(rise^2 + run^2) / run.
    (35, "slope on measurements (roof pitch, ramps)", """
ALTER TABLE measurements ADD COLUMN slope_rise REAL;
ALTER TABLE measurements ADD COLUMN slope_run REAL
"""),
    # 2026-12-03 takeoff parity F5: the company's own assemblies ("10x12 pressure-treated deck", "Bathroom exhaust fan
    # install"): inputs, components priced from the price book with quantity formulas, options. Every save is a new
    # version (the newest active one is used); applying one records the version on its lines.
    (36, "company assemblies", """
CREATE TABLE company_assemblies (
    id               INTEGER PRIMARY KEY,
    company_id       TEXT NOT NULL,
    key              TEXT NOT NULL,
    version          INTEGER NOT NULL,
    name             TEXT NOT NULL,
    module_id        TEXT,
    description      TEXT,
    inputs_json      TEXT NOT NULL,
    components_json  TEXT NOT NULL,
    options_json     TEXT NOT NULL,
    shared           INTEGER NOT NULL DEFAULT 1 CHECK (shared IN (0, 1)),
    status           TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'archived')),
    source           TEXT,
    created_by       TEXT NOT NULL,
    created_at       TEXT NOT NULL,
    UNIQUE (company_id, key, version)
);
CREATE INDEX ix_company_assemblies_key ON company_assemblies (company_id, key)
"""),
    # 2026-12-04 takeoff parity F9 (collaboration): who's on which sheet right now (one row per person, refreshed by a
    # heartbeat), how far each person has read an estimate's change feed (for "what changed since I left?"), and
    # comments pinned to a spot on a sheet - what a markup seat adds.
    (37, "collaboration", """
CREATE TABLE sheet_presence (
    company_id   TEXT NOT NULL,
    user_id      TEXT NOT NULL,
    estimate_id  INTEGER NOT NULL,
    sheet_id     INTEGER,
    seen_at      TEXT NOT NULL,
    PRIMARY KEY (company_id, user_id)
);
CREATE TABLE estimate_visits (
    company_id     TEXT NOT NULL,
    user_id        TEXT NOT NULL,
    estimate_id    INTEGER NOT NULL,
    last_event_id  INTEGER NOT NULL DEFAULT 0,
    visited_at     TEXT NOT NULL,
    PRIMARY KEY (company_id, user_id, estimate_id)
);
CREATE TABLE sheet_comments (
    id           INTEGER PRIMARY KEY,
    company_id   TEXT NOT NULL,
    estimate_id  INTEGER NOT NULL,
    sheet_id     INTEGER NOT NULL,
    x            REAL,
    y            REAL,
    text         TEXT NOT NULL,
    author       TEXT NOT NULL,
    created_at   TEXT NOT NULL,
    resolved_by  TEXT,
    resolved_at  TEXT
);
CREATE INDEX ix_sheet_comments_sheet ON sheet_comments (company_id, sheet_id)
"""),
    # 2026-12-06 (David): the AI Tax collector review - an AI review of the tax an estimate collects, per
    # trade, against the sales-tax rules for the job's zip code. One row per run (one LLM call per estimate,
    # not per trade); the UI shows the latest. building_type is what the review used (residential or
    # nonresidential) and assumption says why - estimates carry no building-type flag, so the review must
    # state its assumption, or the owner's pick from the review card.
    (38, "tax collector reviews", """
CREATE TABLE tax_reviews (
    id               INTEGER PRIMARY KEY,
    company_id       TEXT NOT NULL,
    estimate_id      INTEGER NOT NULL REFERENCES estimates (id) ON DELETE CASCADE,
    zip_code         TEXT NOT NULL,
    jurisdiction_json TEXT NOT NULL DEFAULT '{}',
    building_type    TEXT NOT NULL,
    assumption       TEXT NOT NULL DEFAULT '',
    checklist_json   TEXT NOT NULL,
    status           TEXT NOT NULL DEFAULT 'complete',
    created_by       TEXT,
    created_at       TEXT NOT NULL
);
CREATE INDEX ix_tax_reviews_estimate ON tax_reviews (company_id, estimate_id, id)
"""),
    # 2026-12-07 (David): the AI and privacy setting is removed - crops are always sent (best-in-class
    # operation). The setting only ever gated crops, never whole sheets, and it scared users into thinking
    # there is a security concern with AI. Drop both of its columns (v1 created crop_sending_enabled,
    # v13 added crop_notice_shown_at). The ai_send_log audit trail is untouched.
    (39, "drop crop sending setting", """
ALTER TABLE company_profile DROP COLUMN crop_sending_enabled;
ALTER TABLE company_profile DROP COLUMN crop_notice_shown_at;
"""),
    # 2026-12-09 (David): the License & permit review (design spec). The rules live in AI-Prowler's shared
    # compliance tables (jobs database); here only what belongs to an estimate: each review's result (so the
    # Reviewer's est_validate can read it without looking anything up), an owner's override of a missing-license
    # block, and two line fields - who a line is subcontracted to, and which permit item a line is.
    (40, "license and permit review", """
CREATE TABLE compliance_reviews (
    id               INTEGER PRIMARY KEY,
    company_id       TEXT NOT NULL,
    estimate_id      INTEGER NOT NULL REFERENCES estimates (id) ON DELETE CASCADE,
    trades_key       TEXT NOT NULL,
    job_location_json TEXT NOT NULL DEFAULT '{}',
    result_json      TEXT NOT NULL,
    blocking         INTEGER NOT NULL DEFAULT 0,
    created_by       TEXT,
    created_at       TEXT NOT NULL
);
CREATE INDEX ix_compliance_reviews_estimate ON compliance_reviews (company_id, estimate_id, id);

CREATE TABLE compliance_overrides (
    id               INTEGER PRIMARY KEY,
    company_id       TEXT NOT NULL,
    estimate_id      INTEGER NOT NULL REFERENCES estimates (id) ON DELETE CASCADE,
    module_id        TEXT NOT NULL,
    note             TEXT NOT NULL,
    created_by       TEXT,
    created_at       TEXT NOT NULL,
    UNIQUE (company_id, estimate_id, module_id)
);

-- a whole trade subcontracted (survives re-pricing, which rebuilds a trade's lines) - its lines carry it too
CREATE TABLE compliance_subcontracts (
    id               INTEGER PRIMARY KEY,
    company_id       TEXT NOT NULL,
    estimate_id      INTEGER NOT NULL REFERENCES estimates (id) ON DELETE CASCADE,
    module_id        TEXT NOT NULL,
    sub_json         TEXT NOT NULL,
    created_by       TEXT,
    created_at       TEXT NOT NULL,
    UNIQUE (company_id, estimate_id, module_id)
);

ALTER TABLE line_items ADD COLUMN subcontracted_to TEXT;
ALTER TABLE line_items ADD COLUMN permit_kind TEXT
"""),
    # 2026-12-09 (David): the Bid Package agent (design spec) - a public bid from its documents to a ready-to-sign
    # package: the documents and addenda, the requirements and forms checklist, questions for the agency, the
    # agency's price schedule mapped to the estimate, and the result after the bid opening.
    (41, "bid packages for public bids", """
CREATE TABLE bid_packages (
    id               INTEGER PRIMARY KEY,
    company_id       TEXT NOT NULL,
    estimate_id      INTEGER NOT NULL REFERENCES estimates (id) ON DELETE CASCADE,
    crm_bid_id       INTEGER,
    title            TEXT NOT NULL,
    agency           TEXT,
    solicitation_no  TEXT,
    url              TEXT,
    due_at           TEXT,
    questions_due_at TEXT,
    prebid_at        TEXT,
    prebid_mandatory INTEGER NOT NULL DEFAULT 0,
    delivery_method  TEXT,
    evaluation_method TEXT,
    contract_term    TEXT,
    status           TEXT NOT NULL DEFAULT 'documents',
    bid_decision     TEXT,
    decision_note    TEXT,
    summary_json     TEXT NOT NULL DEFAULT '{}',
    created_by       TEXT,
    created_at       TEXT NOT NULL,
    updated_at       TEXT NOT NULL,
    rev              INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX ix_bid_packages_estimate ON bid_packages (company_id, estimate_id);

CREATE TABLE bid_documents (
    id               INTEGER PRIMARY KEY,
    package_id       INTEGER NOT NULL REFERENCES bid_packages (id) ON DELETE CASCADE,
    file             TEXT NOT NULL,
    name             TEXT NOT NULL,
    kind             TEXT NOT NULL DEFAULT 'other',
    addendum_no      TEXT,
    acknowledged     INTEGER NOT NULL DEFAULT 0,
    pages            INTEGER,
    text_chars       INTEGER,
    received_at      TEXT NOT NULL,
    added_by         TEXT
);
CREATE INDEX ix_bid_documents_package ON bid_documents (package_id);

CREATE TABLE bid_requirements (
    id               INTEGER PRIMARY KEY,
    package_id       INTEGER NOT NULL REFERENCES bid_packages (id) ON DELETE CASCADE,
    kind             TEXT NOT NULL DEFAULT 'other',
    text             TEXT NOT NULL,
    amount_cents     INTEGER,
    page_ref         TEXT,
    met              TEXT NOT NULL DEFAULT 'unknown',
    status           TEXT NOT NULL DEFAULT 'todo',
    note             TEXT,
    source           TEXT NOT NULL DEFAULT 'agent',
    updated_at       TEXT NOT NULL
);
CREATE INDEX ix_bid_requirements_package ON bid_requirements (package_id);

CREATE TABLE bid_questions (
    id               INTEGER PRIMARY KEY,
    package_id       INTEGER NOT NULL REFERENCES bid_packages (id) ON DELETE CASCADE,
    text             TEXT NOT NULL,
    page_refs        TEXT,
    status           TEXT NOT NULL DEFAULT 'drafted',
    answer           TEXT,
    answered_by_addendum TEXT,
    created_at       TEXT NOT NULL,
    updated_at       TEXT NOT NULL
);

CREATE TABLE bid_price_schedule (
    id               INTEGER PRIMARY KEY,
    package_id       INTEGER NOT NULL REFERENCES bid_packages (id) ON DELETE CASCADE,
    agency_line_no   TEXT NOT NULL,
    description      TEXT NOT NULL,
    unit             TEXT,
    quantity         TEXT,
    module_id        TEXT,
    unit_price_cents INTEGER,
    price_from       TEXT,
    note             TEXT,
    updated_at       TEXT NOT NULL,
    UNIQUE (package_id, agency_line_no)
);

CREATE TABLE bid_results (
    id               INTEGER PRIMARY KEY,
    package_id       INTEGER NOT NULL UNIQUE REFERENCES bid_packages (id) ON DELETE CASCADE,
    opened_at        TEXT,
    our_price_cents  INTEGER,
    winning_price_cents INTEGER,
    winner           TEXT,
    rank             INTEGER,
    bidders          INTEGER,
    tabulation_file  TEXT,
    outcome          TEXT,
    recorded_by      TEXT,
    recorded_at      TEXT NOT NULL
)
"""),
    # 2026-12-10 (David, NSB Home photos): a person can draw a view on a sheet (a photo or scan holding several
    # drawings at different scales gets one view per drawing), and the views and scales a person sets are kept by plan
    # set and page, so reading the plans again keeps them (like sheet name fixes, migration 34).
    (42, "views and scales a person set, kept when the plans are read again", """
CREATE TABLE sheet_view_fixes (
    id           INTEGER PRIMARY KEY,
    company_id   TEXT NOT NULL,
    plan_set_id  INTEGER NOT NULL REFERENCES plan_sets (id) ON DELETE CASCADE,
    page_no      INTEGER NOT NULL,
    added        INTEGER NOT NULL DEFAULT 0,
    label        TEXT,
    bbox_json    TEXT,
    scale_note   TEXT,
    scale_ratio  TEXT,
    scale_method TEXT,
    is_nts       INTEGER NOT NULL DEFAULT 0,
    set_by       TEXT NOT NULL,
    set_at       TEXT NOT NULL
);
CREATE INDEX ix_sheet_view_fixes ON sheet_view_fixes (company_id, plan_set_id, page_no);
ALTER TABLE viewports ADD COLUMN drawn_by TEXT;
INSERT INTO sheet_view_fixes (company_id, plan_set_id, page_no, added, label, bbox_json, scale_note, scale_ratio,
                              scale_method, is_nts, set_by, set_at)
    SELECT v.company_id, s.plan_set_id, s.page_no, 0, v.label, v.bbox_json, v.scale_note, v.scale_ratio,
           v.scale_method, v.is_nts, v.scale_set_by, COALESCE(v.scale_set_at, '')
    FROM viewports v JOIN sheets s ON s.id = v.sheet_id
    WHERE v.scale_set_by IS NOT NULL AND v.scale_set_by NOT LIKE '%agent%' AND v.scale_set_by != 'auto-calibrator'
      AND (v.scale_ratio IS NOT NULL OR v.is_nts = 1)
"""),
    # 2026-12-11 (David): flatten a photo of a plan sheet - a person clicks the paper's four corners and picks its true
    # size; the plan engine squares the photo up to that size when it reads it, so printed scales work as written.
    # Kept by plan set and page (corners as fractions of the sheet picture), so reading again keeps it.
    (43, "photo sheets flattened from the paper's four corners", """
CREATE TABLE sheet_flatten (
    company_id   TEXT NOT NULL,
    plan_set_id  INTEGER NOT NULL REFERENCES plan_sets (id) ON DELETE CASCADE,
    page_no      INTEGER NOT NULL,
    corners_json TEXT NOT NULL,
    paper_w      TEXT NOT NULL,
    paper_h      TEXT NOT NULL,
    photo_w      TEXT NOT NULL,
    photo_h      TEXT NOT NULL,
    fixes_before_json TEXT,
    set_by       TEXT NOT NULL,
    set_at       TEXT NOT NULL,
    PRIMARY KEY (company_id, plan_set_id, page_no)
)
"""),
    # 2026-12-11 (David): a photo often doesn't show all four paper corners, so any four corners of a rectangle whose size
    # is known (a drawing border, a room with written dimensions at a printed scale) can be clicked. target_json:
    # {"kind": "paper"|"box", "rect": [w, h] the clicked rectangle in paper inches, "box": [x0, y0, x1, y1] the flat page
    # in the rectangle's inches, "known": what the person said}. NULL = the paper's own corners (paper_w x paper_h).
    (44, "flatten a photo from any known rectangle", """
ALTER TABLE sheet_flatten ADD COLUMN target_json TEXT
"""),
    # 2026-12-11 (David): Rebuild from written dimensions - the vision AI reads a view's written dimensions and the
    # plan is drawn again at true size from them (walls, rooms, door and window tags), checked by adding up each
    # dimension chain. Kept by plan set, page and view (name and box) so reading the plans again puts it back.
    # model_json: the plan in real feet; place_json: where it sits in the view (anchor as a share of the view's box).
    (45, "views rebuilt from their written dimensions", """
CREATE TABLE view_rebuilds (
    id           INTEGER PRIMARY KEY,
    company_id   TEXT NOT NULL,
    plan_set_id  INTEGER NOT NULL REFERENCES plan_sets (id) ON DELETE CASCADE,
    page_no      INTEGER NOT NULL,
    view_label   TEXT,
    view_bbox_json TEXT,
    model_json   TEXT NOT NULL,
    place_json   TEXT NOT NULL,
    checks_json  TEXT,
    ai_log_id    INTEGER,
    set_by       TEXT NOT NULL,
    set_at       TEXT NOT NULL
);
CREATE INDEX ix_view_rebuilds ON view_rebuilds (company_id, plan_set_id, page_no)
"""),
    # 2026-12-12 (David): photos as plans removed - Flatten the photo (43, 44) and Rebuild from written dimensions (45)
    # didn't work well enough, so plans are PDF / DWG / DXF only and their tables go.
    (46, "photo-plan tools removed (flatten, rebuild)", """
DROP TABLE IF EXISTS sheet_flatten;
DROP TABLE IF EXISTS view_rebuilds
"""),
    # 2026-12-15 (David: "make sure the final price charged to the customer makes up for the sales tax the contractor
    # is paying for materials"): who pays the sales tax - collect (charge the customer; what every company had),
    # contractor (the contractor pays it on materials, built into the price), by_trade (construction trades:
    # contractor; services: collect). See pricing/stack.py.
    (47, "who pays the sales tax", """
ALTER TABLE markups ADD COLUMN tax_mode TEXT NOT NULL DEFAULT 'collect'
    CHECK (tax_mode IN ('collect', 'contractor', 'by_trade'))
"""),
    # 2026-12-16 (David: "we need an agent that can lookup the rates and we should cache these rates per zipcode and
    # per trade"): the tax guide (estimating/tax_guide.py). The home zip turns it on; tax_delivery says where materials
    # are delivered (job_site or shop - the local surtax follows the delivery address).
    (48, "tax guide per zip and trade", """
ALTER TABLE company_profile ADD COLUMN home_zip TEXT;
ALTER TABLE company_profile ADD COLUMN tax_delivery TEXT NOT NULL DEFAULT 'job_site'
    CHECK (tax_delivery IN ('job_site', 'shop'));
CREATE TABLE tax_rules (
    company_id   TEXT NOT NULL,
    zip          TEXT NOT NULL,
    module_id    TEXT NOT NULL,
    state        TEXT NOT NULL,
    county       TEXT,
    city         TEXT,
    state_rate   TEXT NOT NULL,
    local_rate   TEXT NOT NULL,
    rate         TEXT NOT NULL,
    who_pays     TEXT NOT NULL CHECK (who_pays IN ('contractor', 'customer', 'none')),
    taxed_kinds  TEXT NOT NULL DEFAULT '',
    why          TEXT,
    rule_ref     TEXT,
    note         TEXT,
    sources_json TEXT,
    looked_up_at TEXT NOT NULL,
    good_until   TEXT NOT NULL,
    web          INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (company_id, zip, module_id)
)
"""),
    # 2026-12-23 (David: "a new spec change happens, and the contractor wants to see how it affects its estimate/cost"):
    # the spec check (estimating/spec_check.py) - an estimate's spec revisions and addenda, and each check: what was
    # compared, where the result is, what it does to the estimate, and whether the person wanted it remembered.
    (49, "spec check on an estimate", """
CREATE TABLE spec_documents (
    id           INTEGER PRIMARY KEY,
    company_id   TEXT NOT NULL,
    estimate_id  INTEGER NOT NULL REFERENCES estimates (id) ON DELETE CASCADE,
    file         TEXT NOT NULL,
    name         TEXT NOT NULL,
    role         TEXT NOT NULL DEFAULT 'spec',
    added_by     TEXT,
    added_at     TEXT NOT NULL
);
CREATE INDEX ix_spec_documents ON spec_documents (company_id, estimate_id);
CREATE TABLE spec_checks (
    id           INTEGER PRIMARY KEY,
    company_id   TEXT NOT NULL,
    estimate_id  INTEGER NOT NULL REFERENCES estimates (id) ON DELETE CASCADE,
    spec_doc     TEXT NOT NULL,
    older_doc    TEXT,
    addenda_json TEXT NOT NULL DEFAULT '[]',
    names_json   TEXT NOT NULL DEFAULT '{}',
    state        TEXT NOT NULL DEFAULT 'working',
    step         TEXT,
    result_dir   TEXT,
    impact_json  TEXT,
    learned      TEXT,
    created_by   TEXT,
    created_at   TEXT NOT NULL
);
CREATE INDEX ix_spec_checks ON spec_checks (company_id, estimate_id, id)
"""),
    # 2026-12-23 (David, drainage profiles): a view's own vertical scale (HORIZONTAL/VERTICAL = 20'/2'); empty = the
    # same as scale_ratio, which is then the horizontal one.
    (50, "a vertical scale of its own for profiles", """
ALTER TABLE viewports ADD COLUMN scale_ratio_v TEXT;
ALTER TABLE sheet_view_fixes ADD COLUMN scale_ratio_v TEXT
"""),
    # 2026-12-24 (David, a Texas job: "always look up tax per zipcode"): the rules the Tax collection review checks
    # against, looked up for each zip and trade (estimating/tax_check_rules.py) and kept until January 1st.
    (51, "tax rules to check an estimate against, per zip", """
CREATE TABLE tax_check_rules (
    company_id   TEXT NOT NULL,
    zip          TEXT NOT NULL,
    module_id    TEXT NOT NULL,
    trade_json   TEXT NOT NULL,
    place_json   TEXT NOT NULL,
    looked_up_at TEXT NOT NULL,
    good_until   TEXT NOT NULL,
    PRIMARY KEY (company_id, zip, module_id)
)
"""),
    # 2026-12-24 (David: "a way to waive them ok if its not an issue"): a person's OK on a check of the takeoff report
    (52, "checks on the takeoff report a person said are OK", """
CREATE TABLE takeoff_waivers (
    company_id  TEXT NOT NULL,
    estimate_id INTEGER NOT NULL REFERENCES estimates (id) ON DELETE CASCADE,
    check_key   TEXT NOT NULL,
    text        TEXT NOT NULL,
    reason      TEXT NOT NULL DEFAULT '',
    waived_by   TEXT NOT NULL,
    waived_at   TEXT NOT NULL,
    PRIMARY KEY (company_id, estimate_id, check_key)
)
"""),
    # 2026-12-28 (the owner: "we should have that file stay with the estimate for viewing"): photos, screenshots and satellite
    # pictures of a job, and what was highlighted on them (estimating/job_pictures.py)
    (53, "pictures of a job, kept with its estimate", """
CREATE TABLE job_pictures (
    id          INTEGER PRIMARY KEY,
    company_id  TEXT NOT NULL,
    estimate_id INTEGER NOT NULL REFERENCES estimates (id) ON DELETE CASCADE,
    name        TEXT NOT NULL,
    source      TEXT NOT NULL,
    picture     BLOB NOT NULL,
    marked      BLOB,
    marks_json  TEXT,
    info_json   TEXT,
    created_by  TEXT,
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);
CREATE INDEX ix_job_pictures ON job_pictures (company_id, estimate_id)
"""),
    # 2026-12-31: an agent's task is claimed while it runs, so two runs never send the same one to the AI (agents/queue.py)
    (54, "agent tasks are claimed while they run", """
ALTER TABLE agent_tasks ADD COLUMN claimed_at TEXT
"""),
]


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _ensure_table(conn: sqlite3.Connection) -> None:
    conn.execute(
        "CREATE TABLE IF NOT EXISTS schema_migrations ("
        " version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at TEXT NOT NULL)"
    )


def current_version(conn: sqlite3.Connection) -> int:
    _ensure_table(conn)
    row = conn.execute("SELECT MAX(version) FROM schema_migrations").fetchone()
    return int(row[0] or 0)


def migrate(conn: sqlite3.Connection, target: int | None = None) -> list[int]:
    """Apply pending migrations up to target (default: latest). Returns versions applied."""
    _ensure_table(conn)
    have = current_version(conn)
    latest = MIGRATIONS[-1][0] if MIGRATIONS else 0
    target = latest if target is None else target
    if have > latest:
        raise RuntimeError(f"estimator.db is version {have}, newer than this software ({latest}); update AI-Prowler")
    applied = []
    for version, name, sql in MIGRATIONS:
        if version <= have or version > target:
            continue
        conn.execute("BEGIN IMMEDIATE")
        try:
            # 2026-12-24: the first page after an update sends several requests at once, and each opens the database. Only one may
            # upgrade it: the others waited for the lock above and then ran the same steps ("table ... already exists", an error page).
            if conn.execute("SELECT 1 FROM schema_migrations WHERE version = ?", (version,)).fetchone():
                conn.execute("COMMIT")
                continue
            for statement in _split(sql):
                conn.execute(statement)
            conn.execute(
                "INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)",
                (version, name, _now()),
            )
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise
        applied.append(version)
    return applied


def _split(sql: str) -> list[str]:
    """Split a migration script into statements (no semicolons inside our DDL strings)."""
    parts = []
    for raw in sql.split(";"):
        lines = [ln for ln in raw.splitlines() if not ln.strip().startswith("--")]
        stmt = "\n".join(lines).strip()
        if stmt:
            parts.append(stmt)
    return parts
