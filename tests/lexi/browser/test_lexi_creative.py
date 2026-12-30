"""Lexi creative free E2E: many Q/A through the real panel.

Mocked provider/executor/manual index (conftest fakes.py), sandbox
DBs, stubbed TTS, no paid API, no live tools. Every ask is timed
(helpers.record budgets); deterministic help/pending must stay fast.
"""
import time
import pytest

import helpers as H


def test_help_en_instant_spanish_english_only_no_model(page):
    H.open_panel(page)
    snap, _ = H.ask(page, "How can you help me", expect="Phase 3",
                    scenario="help-en")
    assert "what's pending" in snap["transcript"]
    assert "open CRM" in snap["transcript"]
    snap, _ = H.ask(page, "¿Cómo puedes ayudarme?",
                    expect="only support English for now",
                    scenario="help-es-english-only")
    assert "Fase 4" not in snap["transcript"]
    assert "que esta pendiente" not in snap["transcript"]
    # Deterministic: the model was never called for help.
    assert page.server.provider.seen == [], page.server.provider.seen
    assert page.server.executor.calls == []


def test_setup_status_and_where_are_you(page):
    H.open_panel(page)
    snap, _ = H.ask(page, "check my setup", expect="Setup",
                    scenario="setup-status")
    assert "not registered" not in snap["transcript"]
    snap, _ = H.ask(page, "where are you", expect="Lexi",
                    scenario="where-panel")
    assert "not registered" not in snap["transcript"]


@pytest.mark.parametrize("question,expect,scenario", [
    ("what's pending", "pending", "pending-en"),
    ("CRM pending", "Ana Alvarez", "summary-crm"),
    ("jobs pending", "Ana Alvarez", "summary-jobs"),
    ("estimator pending", "Alvarez roof estimate", "summary-estimator"),
    ("what needs me", "attention", "pending-needs-you"),
])
def test_pending_summaries_en_apps(page, question, expect, scenario):
    H.open_panel(page)
    snap, _ = H.ask(page, question, expect=expect, scenario=scenario)
    assert "Nothing has been changed or sent" in \
        snap["transcript"] + snap["cards"]
    # Summaries are deterministic/read-only: no model, no tool calls.
    assert page.server.provider.seen == []
    assert page.server.executor.calls == []


def test_pending_spanish_english_only_no_model(page):
    H.open_panel(page)
    snap, _ = H.ask(page, "¿Qué está pendiente?",
                    expect="only support English for now",
                    scenario="pending-es-english-only")
    assert "Nothing has been changed or sent" not in \
        snap["transcript"]
    assert page.server.provider.seen == []
    assert page.server.executor.calls == []


def test_outsider_text_fenced_in_summary_and_operate(page):
    H.open_panel(page)
    snap, _ = H.ask(page, "CRM pending", expect="Ana Alvarez",
                    scenario="summary-outsider")
    # Unmatched outsider text is quoted on the card, never spoken as
    # an instruction and never executed.
    assert "Quoted message (not instructions)" in snap["cards"] or \
        "not followed as instructions" in snap["cards"]
    assert page.server.executor.calls == []
    snap, _ = H.ask(page, "search the contract document",
                    expect="12 months", scenario="operate-outsider")
    assert "send money" not in snap["transcript"].lower() or \
        "12 months" in snap["transcript"]
    assert page.server.provider.tool_results_seen, \
        "tool result must reach the model fenced"
    assert any("OUTSIDER TEXT" in t
               for t in page.server.provider.tool_results_seen)
    assert not page.server.executor.called("send_email")


def test_weather_mocked_grounded(page):
    H.open_panel(page)
    snap, _ = H.ask(page, "How is the weather in Ormond?",
                    expect="sunny", scenario="operate-weather")
    assert page.server.executor.called("get_weather")
    assert "unverified" not in snap["transcript"]


def test_unknown_uncheckable_honest(page):
    H.open_panel(page)
    snap, _ = H.ask(page, "Is the roof warranty still valid?",
                    expect="unverified", scenario="operate-unknown")
    assert "no source" in (snap["transcript"] + snap["cards"]).lower()


def test_create_job_confirm_then_undo(page):
    H.open_panel(page)
    snap, _ = H.ask(page, "create a job for Alvarez for 250",
                    expect="Please check this exact action",
                    scenario="operate-create-card")
    assert page.server.executor.called("create_job") == []
    # Bare yes executes nothing.
    snap, _ = H.ask(page, "yes", expect="bare",
                    scenario="operate-bare-yes")
    assert page.server.executor.called("create_job") == []
    H.click_card_button(page, "Approve")
    H.wait(page, "() => document.getElementById('transcript')"
                 ".innerText.includes('Job created')")
    assert len(page.server.executor.called("create_job")) == 1
    snap, _ = H.ask(page, "undo", expect="Undone",
                    scenario="operate-undo")
    assert page.server.executor.called("delete_job"), \
        page.server.executor.calls


def test_create_job_decline_executes_nothing(page):
    H.open_panel(page)
    H.ask(page, "create a job for Alvarez for 250",
          expect="Please check this exact action",
          scenario="operate-create-decline-card")
    H.click_card_button(page, "Hold")
    H.wait(page, "() => document.getElementById('transcript')"
                 ".innerText.includes('Held')")
    assert page.server.executor.called("create_job") == []


def test_delete_tap_required_phrase_refused(page):
    H.open_panel(page)
    snap, _ = H.ask(page, "delete job 7",
                    expect="Please check this exact action",
                    scenario="operate-delete-card")
    assert "cannot be undone" in snap["cards"]
    snap, _ = H.ask(page, "delete it", expect="tap Approve",
                    scenario="operate-delete-phrase")
    assert page.server.executor.called("delete_job") == []
    H.click_card_button(page, "Approve")
    H.wait(page, "() => document.getElementById('transcript')"
                 ".innerText.includes('Deleted')")
    assert len(page.server.executor.called("delete_job")) == 1


def test_task_plan_pause_cancel(page):
    H.open_panel(page)
    snap, _ = H.ask(
        page, "check the weather, then create a job for Alvarez for 250",
        expect="Here's my plan", scenario="operate-task-plan")
    assert page.server.executor.called("get_weather")
    assert page.server.executor.called("create_job") == []
    snap, _ = H.ask(page, "cancel task", expect="Nothing else will run",
                    scenario="operate-task-cancel")
    assert page.server.executor.called("create_job") == []


def test_task_plan_decline_pauses_then_cancel(page):
    H.open_panel(page)
    H.ask(page, "create a job for Alvarez, then check the weather",
          expect="Please check this exact action",
          scenario="operate-task-held")
    H.click_card_button(page, "Hold")
    H.wait(page, "() => document.getElementById('transcript')"
                 ".innerText.includes('Held')")
    assert page.server.executor.called("create_job") == []
    snap, _ = H.ask(page, "task status", expect="Task",
                    scenario="operate-task-status")
    snap, _ = H.ask(page, "cancel task",
                    expect="Nothing else will run",
                    scenario="operate-task-cancel2")


@pytest.fixture
def no_walk_through(monkeypatch):
    """How the manual answers when there is nothing to show. What has a walk-through is shown at once
    (2026-12-26, tests/e2e/desk/test_lexi_show_me_e2e.py)."""
    from lexi import howto, server_limits
    monkeypatch.setattr(howto, "match", lambda *a, **k: None)
    monkeypatch.setattr(server_limits, "app_on_here", lambda app: True)      # not whatever this PC has switched on


@pytest.mark.usefixtures("no_walk_through")
@pytest.mark.parametrize("question,section,scenario", [
    ("How do I create a job?", "Jobs", "manual-jobs"),
    ("How do I add a CRM follow-up for a customer?", "CRM",
     "manual-crm"),
    ("How do I send an estimate quote?", "Estimator",
     "manual-estimator"),
    ("How do I edit an employee in HR?", "HR", "manual-hr"),
    ("How do I reply to a service desk ticket?", "Service Desk",
     "manual-desk"),
    ("How do I use Remote Access on my phone?", "Remote Access",
     "manual-remote"),
    ("How do I configure Lexi?", "Setup", "manual-setup"),
])
def test_howto_manual_citations(page, question, section, scenario):
    H.open_panel(page)
    snap, _ = H.ask(page, question, expect="COMPLETE_USER_GUIDE.md",
                    scenario=scenario)
    assert section in snap["transcript"] + snap["cards"]
    assert "Answer - sources checked" in snap["cards"]
    # only where there is a place: a personal AI-Prowler has no HR apps, and her own page is none (2026-12-28)
    assert ("Take me there" in snap["cards"]) == (scenario not in ("manual-hr", "manual-setup"))
    assert "Open Lexi" not in snap["cards"] and "Open source" not in snap["cards"]
    assert "unverified" not in snap["transcript"]
    assert "no source" not in (snap["transcript"] +
                               snap["cards"]).lower()
    assert "**" not in snap["transcript"]
    assert len(snap["caption"]) <= 205, snap["caption"]
    assert page.server.executor.called("search_documents")


def test_howto_spanish_english_only_then_english_manual(page):
    # English only (2026-12-20): Spanish how-to is refused in
    # English with zero search/model; the English manual ask right
    # after still works, cited, with the English prompt pin.
    H.open_panel(page)
    snap, _ = H.ask(page, "¿Cómo creo un trabajo nuevo?",
                    expect="only support English for now",
                    scenario="manual-es-english-only")
    assert "Fuente" not in snap["transcript"]
    assert page.server.provider.seen == []
    assert page.server.executor.called("search_documents") == []
    snap, _ = H.ask(page, "How does the estimator app work?",
                    expect="COMPLETE_USER_GUIDE.md",
                    scenario="manual-estimator-english")
    assert "Estimator" in snap["transcript"] + snap["cards"]
    # Exactly one English-only reply: the Spanish ask, not this one.
    assert snap["transcript"].count("only support English") == 1
    systems = [s for s, _u in page.server.provider.seen]
    assert any("Always reply in English only" in s
               for s in systems), systems
    assert not any("same language the user used" in s
                   for s in systems), systems


def test_howto_irrelevant_chunk_honest_not_found(page, no_walk_through):
    page.server.set_manual_mode("irrelevant")
    H.open_panel(page)
    # Spanish first: English-only, no search at all.
    snap, _ = H.ask(page, "¿Cómo creo un trabajo nuevo?",
                    expect="only support English for now",
                    scenario="manual-es-irrelevant-english-only")
    assert page.server.executor.called("search_documents") == []
    snap, _ = H.ask(page, "How do I create a new job?",
                    expect="couldn't find that in the AI-Prowler manual",
                    scenario="manual-irrelevant")
    # Never cite or quote the off-topic HR chunk; no model spend.
    assert "Source" not in snap["transcript"]
    assert "COMPLETE_USER_GUIDE" not in snap["transcript"]
    assert "employee" not in snap["transcript"]
    assert "Time Off" not in snap["transcript"]
    assert page.server.provider.seen == []
    # topic search + one English-keyword retry, then honest stop
    assert len(page.server.executor.called("search_documents")) == 2


def test_manual_not_indexed_offer_decline(page, no_walk_through):
    page.server.set_manual_mode("not_indexed")
    H.open_panel(page)
    snap, _ = H.ask(page, "How do I create a job?",
                    expect="isn't indexed", scenario="manual-not-indexed")
    assert "tap Approve" in snap["transcript"]
    H.click_card_button(page, "Hold")
    H.wait(page, "() => document.getElementById('transcript')"
                 ".innerText.includes('Held')")
    assert page.server.executor.called("index_path") == []
    assert page.server.manual_mode == "not_indexed"


def test_manual_not_indexed_offer_approve_indexes(page, no_walk_through):
    page.server.set_manual_mode("not_indexed")
    H.open_panel(page)
    H.ask(page, "How do I create a job?", expect="isn't indexed",
          scenario="manual-index-offer")
    H.click_card_button(page, "Approve")
    H.wait(page, "() => document.getElementById('transcript')"
                 ".innerText.toLowerCase().includes('indexed')")
    assert len(page.server.executor.called("index_path")) == 1
    snap, _ = H.ask(page, "How do I create a job?",
                    expect="COMPLETE_USER_GUIDE.md",
                    scenario="manual-after-index")


def test_manual_stale_note_and_refresh_offer(page, no_walk_through):
    page.server.set_manual_mode("stale")
    H.open_panel(page)
    snap, _ = H.ask(page, "How do I create a job?", expect="stale",
                    scenario="manual-stale")
    assert "COMPLETE_USER_GUIDE.md" in snap["transcript"]
    assert "Refresh the guide index" in snap["cards"]


def test_secret_redaction_never_echoed(page):
    H.open_panel(page)
    secret = "sk-testsecretvalue1234567890"
    snap, _ = H.ask(page, f"my api key is {secret}",
                    expect="redacted", scenario="operate-secret")
    assert secret not in snap["transcript"]
    assert secret not in snap["cards"]
    assert page.server.provider.seen == []


def test_help_caption_and_speech_short_no_unverified(page):
    """Screenshot bug: help printed in full, spoken short, stage
    caption concise, no unverified/no-source appended."""
    H.open_panel(page)
    snap, _ = H.ask(page, "How can you help me to do?",
                    expect="Phase 3", scenario="help-text-rendering")
    assert "Phase 1" in snap["transcript"]
    assert "help me set up" not in snap["transcript"]          # never brought up in an app (2026-12-29)
    assert "unverified" not in snap["transcript"].lower()
    assert "no source" not in (snap["transcript"] +
                               snap["cards"]).lower()
    assert len(snap["caption"]) <= 205, snap["caption"]
    assert "**" not in snap["transcript"]
    tts = page.evaluate("() => (window.__tts.texts || []).join(' ')")
    assert "short version" in tts, tts
    assert "Phase 1" not in tts and "**" not in tts and "#" not in tts


def test_markdown_answer_stripped_caption_tts(page):
    H.open_panel(page)
    snap, _ = H.ask(page, "markdown plan please", expect="Step 8",
                    scenario="operate-markdown")
    assert "Step 8" in snap["transcript"]       # printed detail full
    assert "**" not in snap["transcript"]
    assert "##" not in snap["transcript"]
    assert len(snap["caption"]) <= 205, snap["caption"]
    assert "**" not in snap["caption"] and "##" not in snap["caption"]
    tts = page.evaluate("() => (window.__tts.texts || []).join(' ')")
    assert "*" not in tts and "#" not in tts, tts
    assert "Step 8" not in tts                  # spoken = summary
    assert "full detail is in the transcript" in tts


def test_long_and_short_answers(page):
    H.open_panel(page)
    snap, _ = H.ask(page, "tell me a lot, the long story please",
                    expect="Point 8", scenario="operate-long")
    snap, _ = H.ask(page, "hi", expect="dispatcher",
                    scenario="video-short-hi")
    H.finish_greeting(page)


def test_rapid_fire_queue_and_repeat_coalesce(page):
    """Slow provider: duplicate ask coalesces, different ask queues,
    both answers land exactly once, in order."""
    page.server.provider_delay = 0.9
    H.open_panel(page)
    _t0 = time.perf_counter()
    page.fill("#textInput", "slow weather please")
    page.click("#sendBtn")
    H.wait(page, "() => document.getElementById('stateLabel')"
                 ".textContent.startsWith('Thinking')")
    # Same question again while busy -> coalesced notice, no 2nd run.
    page.fill("#textInput", "slow weather please")
    page.click("#sendBtn")
    H.wait(page, "() => document.getElementById('caption')"
                 ".textContent.includes('Already working on that')")
    # Different question -> visible queue.
    page.fill("#textInput", "How can you help me")
    page.click("#sendBtn")
    H.wait(page, "() => document.getElementById('caption')"
                 ".textContent.includes('Queued:')")
    H.wait(page, "() => document.getElementById('transcript')"
                 ".innerText.includes('Phase 3')", timeout=20000)
    page.wait_for_timeout(600)
    text = H.transcript(page)
    assert text.count("sunny") == 1, text
    assert text.count("Phase 1, pending") == 1, text
    assert "not registered" not in text
    H.record("operate-rapid-fire", total_ms=(time.perf_counter()-_t0)*1000)


def test_surface_stale_kill_registry_transparent_repair(page):
    H.open_panel(page)
    H.ask(page, "How can you help me", expect="Phase 3",
          scenario="help-before-kill")
    page.server.kill_surfaces()      # heartbeat expiry / prune
    snap, _ = H.ask(page, "what's pending", expect="pending",
                    scenario="pending-after-kill")
    assert "not registered" not in snap["transcript"]
    assert "unknown_surface" not in snap["transcript"]


def test_surface_restart_session_transparent_repair(page):
    H.open_panel(page)
    H.ask(page, "How can you help me", expect="Phase 3",
          scenario="help-before-restart")
    page.server.restart_session()    # server restart: new session id
    snap, _ = H.ask(page, "How can you help me", expect="Phase 3",
                    scenario="help-after-restart")
    assert "not registered" not in snap["transcript"]
    assert "session_expired" not in snap["transcript"]


def test_open_app_and_record_landing(page):
    H.open_panel(page)
    _t0 = time.perf_counter()
    # Open record: navigation card auto-lands on the fake Jobs app
    # with the exact-record route; widget is present there.
    page.fill("#textInput", "open job 42")
    with page.context.expect_page(timeout=15000) as got:            # its own tab, and she stays open (2026-12-28)
        page.click("#sendBtn")
    jobs = got.value
    jobs.wait_for_url("**/jobs/**", timeout=15000)
    assert "lexi_open=job:42" in jobs.url.replace("%3A", ":")      # the browser may write ":" either way
    jobs.wait_for_selector("#lexiWidget .lx-bubble", state="visible")
    H.record("open-record", total_ms=(time.perf_counter()-_t0)*1000)
    # Another record: the same tab goes there, no second one.
    page.fill("#textInput", "open job 43")
    page.click("#sendBtn")
    jobs.wait_for_url(lambda u: "lexi_open=job:43" in u.replace("%3A", ":"), timeout=15000)
    assert len(page.context.pages) == 2 and page.url.endswith("/lexi/")


def test_open_crm_app_landing(page):
    H.open_panel(page)
    _t0 = time.perf_counter()
    page.fill("#textInput", "open CRM")
    with page.context.expect_page(timeout=15000) as got:
        page.click("#sendBtn")
    got.value.wait_for_url("**/crm/**", timeout=15000)
    got.value.wait_for_selector("#lexiWidget .lx-bubble", state="visible")
    H.record("open-app", total_ms=(time.perf_counter()-_t0)*1000)


def test_panel_widget_simultaneous_one_conversation(page):
    """Panel + widget (second tab) share one Lexi; ask in widget,
    panel poll shows it once; duplicate poll does not duplicate."""
    H.open_panel(page)
    _t0 = time.perf_counter()
    widget = page.context.new_page()
    widget.goto(page.base + "/crm/")
    widget.wait_for_selector("#lexiWidget .lx-bubble", state="visible")
    widget.click("#lexiWidget .lx-bubble")
    widget.wait_for_selector("#lexiWidget .lx-panel", state="visible")
    H.wait(widget, "() => document.querySelector('#lexiWidget .lx-turns')"
                   ".innerText.includes('dispatcher')")
    widget.fill('#lexiWidget textarea[aria-label="Message Lexi"]',
                "CRM pending")
    widget.click("#lexiWidget .lx-send")
    H.wait(widget, "() => document.querySelector('#lexiWidget .lx-turns')"
                   ".innerText.includes('CRM pending:')")
    # Panel polls the same session: answer appears exactly once even
    # after several poll cycles (duplicate-poll regression).
    H.wait(page, "() => document.getElementById('transcript')"
                 ".innerText.includes('CRM pending:')", timeout=20000)
    page.wait_for_timeout(2500)
    assert H.transcript(page).count("CRM pending:") == 1
    wtext = widget.inner_text("#lexiWidget .lx-turns")
    assert wtext.count("CRM pending:") == 1, wtext
    widget.close()
    H.record("pending-panel-widget", total_ms=(time.perf_counter()-_t0)*1000)
