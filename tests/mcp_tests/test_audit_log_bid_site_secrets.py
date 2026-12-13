"""2026-12-09: the CRM app's bid site sign-in actions carry a password / API key inside crm_app's params.
The audit log (autonomous_run_audit.log) keeps the call but never those values.
2026-12-10: the same for a lead source's sign-in (Lead sources tab, spec 9.14)."""


def test_bid_site_secrets_never_reach_the_audit_log(mcp_module, monkeypatch, tmp_path):
    log = tmp_path / "audit.log"
    monkeypatch.setattr(mcp_module, "_AUDIT_LOG_PATH", log)
    monkeypatch.setattr(mcp_module, "_cap_audit_log", lambda: None)
    for action in ("bid_site_login_save", "bid_site_add", "bid_site_login", "lead_source_login_save",
                   "lead_source_login"):
        mcp_module._append_audit_log("crm_app", {"action": action, "params": {"password": "Pa55-word!",
                                                                          "api_key": "SAMKEY-123"}}, True)
    mcp_module._append_audit_log("crm_app", {"action": "bids", "params": {"status": "open"}}, True)
    text = log.read_text(encoding="utf-8")
    assert "Pa55-word!" not in text and "SAMKEY-123" not in text
    assert text.count("<redacted>") == 5 and "bid_site_login_save" in text and '"status": "open"' in text
