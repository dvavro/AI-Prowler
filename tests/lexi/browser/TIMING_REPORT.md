# Lexi E2E timing report

- Generated: 2026-12-31 16:13:13 (local)
- Env: Windows 10, Python 3.11.8, headless Chromium (Playwright), sandbox server, fake provider/executor/manual index, stubbed TTS, fake mic unless noted real-STT.
- No paid API. Deterministic help/pending budgets are asserted in helpers.record().

| Scenario | n | first-feedback p50/max ms | transcript p50/max ms | answer p50/max ms | speech-start p50/max ms | total p50/max ms |
|---|---:|---:|---:|---:|---:|---:|
| pending-panel-widget | 1 | - | - | - | - | 3036/3036 |
| video-widget-switch | 1 | - | - | - | - | 4309/4309 |
