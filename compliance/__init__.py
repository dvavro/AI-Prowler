"""AI-Prowler shared compliance package (2026-12-09).

One copy of the license, permit and credential rules, used by both the CRM
(public bid screening) and the Estimator (License & permit review). Designed in
the CRM spec, sections 9.11.10-9.13, and the Estimator design spec, "License &
permit review".

Everything is looked up by place - the job's address or ZIP code turned into
its state, county and city (FIPS codes) - so it works in all 50 states and DC.
Nothing in the code is tied to one state; state rules (Florida's, for example)
are rows for that state's jurisdiction and only apply to addresses there.

Public functions (both apps call these, never the tables):

    schema.apply_schema(db_path) / schema.connect(db_path)
    geo.resolve_location(conn, address=None, zip_code=None)
    rules.add_license_rule / add_permit_rule / supersede_rule / confirm_rule / list_rules
    credentials.add_credential / update_credential / retire_credential / list_credentials
    check.check_trade(conn, work_type, worksite, business=None, ...)
"""

__version__ = "0.1.0"
