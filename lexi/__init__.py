"""Lexi — AI-Prowler's assistant/dispatcher (Sprint 0/1/1.5, 2026-12-19).

One logical Lexi: shared /lexi/ panel (desktop Home card + phone PWA)
plus a floating widget in the seven apps, all views of one server
session. Policy registry, contracts, settings, deterministic session
service, pre-rendered speaking clips. Animation is
pre-rendered clips + local TTS only: zero AI credits at runtime.
Direct app use and external Claude/Grok/Muse MCP use remain available.
"""
__version__ = "0.6.0"
# Product phases built so far: 1 = guided setup (Sprint 2: deterministic
# flow over Setup Center detection, GUI bridge highlight, secret rules);
# 2 = pending-work summaries (Sprint 3: deterministic read-only counts/
# items, ranked card, opt-in morning/end-of-day briefings);
# 3 = operate AI-Prowler (Sprint 4: provider tool loop on the user's own
# Agent API Key, policy-filtered catalog, exact confirmation cards,
# undo/fix-that, durable redacted audit); 4 = smart Lexi (Sprint 5:
# multi-step task plans, exact record landing, grounded cited answers).
PHASE_CAPABILITY = 4
