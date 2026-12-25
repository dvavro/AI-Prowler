# Lexi E2E timing report

- Generated: 2026-12-24 20:20:17 (local)
- Env: Windows 10, Python 3.11.8, headless Chromium (Playwright), sandbox server, fake provider/executor/manual index, stubbed TTS, fake mic unless noted real-STT.
- No paid API. Deterministic help/pending budgets are asserted in helpers.record().

| Scenario | n | first-feedback p50/max ms | transcript p50/max ms | answer p50/max ms | speech-start p50/max ms | total p50/max ms |
|---|---:|---:|---:|---:|---:|---:|
| help-after-restart | 1 | 44/44 | 44/44 | 44/44 | 69/69 | 145/145 |
| help-before-kill | 1 | 49/49 | 75/75 | 75/75 | 75/75 | 150/150 |
| help-before-restart | 1 | 46/46 | 71/71 | 71/71 | 71/71 | 146/146 |
| help-en | 1 | 41/41 | 67/67 | 67/67 | 67/67 | 142/142 |
| help-es-english-only | 1 | 46/46 | 71/71 | 71/71 | 71/71 | 146/146 |
| help-home-open | 1 | - | - | - | - | 130/130 |
| help-text-rendering | 1 | 49/49 | 75/75 | 75/75 | 75/75 | 151/151 |
| help-transcript-order | 1 | 43/43 | 69/69 | 69/69 | 69/69 | 143/143 |
| help-transcript-seed | 1 | 36/36 | 61/61 | 61/61 | 61/61 | 135/135 |
| manual-after-index | 1 | 49/49 | 49/49 | 49/49 | 76/76 | 151/151 |
| manual-crm | 1 | 49/49 | 73/73 | 73/73 | 73/73 | 148/148 |
| manual-desk | 1 | 51/51 | 78/78 | 78/78 | 78/78 | 151/151 |
| manual-es-english-only | 1 | 45/45 | 69/69 | 69/69 | 69/69 | 141/141 |
| manual-es-irrelevant-english-only | 1 | 48/48 | 72/72 | 72/72 | 72/72 | 145/145 |
| manual-estimator | 1 | 53/53 | 80/80 | 80/80 | 80/80 | 153/153 |
| manual-estimator-english | 1 | 53/53 | 79/79 | 79/79 | 79/79 | 154/154 |
| manual-home-open-cold | 1 | - | - | - | - | 7669/7669 |
| manual-home-open-warm | 1 | - | - | - | - | 63/63 |
| manual-hr | 1 | 49/49 | 76/76 | 76/76 | 76/76 | 151/151 |
| manual-index-offer | 1 | 44/44 | 71/71 | 71/71 | 71/71 | 71/71 |
| manual-irrelevant | 1 | 50/50 | 75/75 | 75/75 | 75/75 | 149/149 |
| manual-jobs | 1 | 40/40 | 68/68 | 68/68 | 68/68 | 142/142 |
| manual-not-indexed | 1 | 48/48 | 75/75 | 75/75 | 75/75 | 75/75 |
| manual-remote | 1 | 48/48 | 75/75 | 75/75 | 75/75 | 148/148 |
| manual-setup | 1 | 46/46 | 73/73 | 73/73 | 73/73 | 147/147 |
| manual-stale | 1 | 42/42 | 67/67 | 67/67 | 67/67 | 139/139 |
| open-app | 1 | - | - | - | - | 195/195 |
| open-record | 1 | - | - | - | - | 206/206 |
| operate-bare-yes | 1 | 56/56 | 82/82 | 82/82 | 82/82 | 82/82 |
| operate-create-card | 1 | 62/62 | 88/88 | 88/88 | 88/88 | 88/88 |
| operate-create-decline-card | 1 | 54/54 | 81/81 | 81/81 | 81/81 | 81/81 |
| operate-delete-card | 1 | 47/47 | 71/71 | 71/71 | 71/71 | 71/71 |
| operate-delete-phrase | 1 | 50/50 | 76/76 | 76/76 | 76/76 | 76/76 |
| operate-home-open-slow-list-tools | 1 | - | - | - | - | 2228/2228 |
| operate-long | 1 | 53/53 | 77/77 | 77/77 | 77/77 | 151/151 |
| operate-markdown | 1 | 63/63 | 86/86 | 86/86 | 86/86 | 136/136 |
| operate-outsider | 1 | 45/45 | 70/70 | 70/70 | 70/70 | 146/146 |
| operate-rapid-fire | 1 | - | - | - | - | 2475/2475 |
| operate-secret | 1 | 48/48 | 74/74 | 74/74 | 74/74 | 151/151 |
| operate-task-cancel | 1 | 50/50 | 76/76 | 76/76 | 76/76 | 150/150 |
| operate-task-cancel2 | 1 | 46/46 | 71/71 | 71/71 | 71/71 | 147/147 |
| operate-task-held | 1 | 60/60 | 85/85 | 85/85 | 85/85 | 85/85 |
| operate-task-plan | 1 | 43/43 | 74/74 | 74/74 | 74/74 | 74/74 |
| operate-task-status | 1 | 58/58 | 58/58 | 58/58 | 83/83 | 157/157 |
| operate-undo | 1 | 47/47 | 71/71 | 71/71 | 71/71 | 146/146 |
| operate-unknown | 1 | 48/48 | 73/73 | 73/73 | 73/73 | 146/146 |
| operate-weather | 1 | 53/53 | 77/77 | 77/77 | 77/77 | 150/150 |
| pending-after-kill | 1 | 48/48 | 48/48 | 48/48 | 74/74 | 150/150 |
| pending-en | 1 | 34/34 | 34/34 | 34/34 | 60/60 | 136/136 |
| pending-es-english-only | 1 | 34/34 | 60/60 | 60/60 | 60/60 | 136/136 |
| pending-needs-you | 1 | 47/47 | 73/73 | 73/73 | 73/73 | 148/148 |
| pending-panel-widget | 1 | - | - | - | - | 3103/3103 |
| setup-status | 1 | 43/43 | 214/214 | 214/214 | 214/214 | 287/287 |
| summary-crm | 1 | 40/40 | 64/64 | 64/64 | 64/64 | 137/137 |
| summary-estimator | 1 | 38/38 | 64/64 | 64/64 | 64/64 | 138/138 |
| summary-jobs | 1 | 46/46 | 71/71 | 71/71 | 71/71 | 144/144 |
| summary-outsider | 1 | 40/40 | 67/67 | 67/67 | 67/67 | 142/142 |
| video-minimize-tap | 1 | - | - | - | - | 3252/3252 |
| video-sequence | 1 | - | - | - | - | 7136/7136 |
| video-short-hi | 1 | 44/44 | 44/44 | 44/44 | 686/686 | 10753/10753 |
| video-widget-switch | 1 | - | - | - | - | 4260/4260 |
| voice-denied | 1 | - | - | - | - | 26/26 |
| voice-duplicate-busy | 1 | - | - | - | - | 3221/3221 |
| voice-empty | 1 | - | - | - | - | 786/786 |
| voice-fake-mic | 1 | 25/25 | 70/70 | - | - | 1284/1284 |
| voice-long-interrupt | 1 | - | - | - | - | 3712/3712 |
| voice-real-stt | 1 | - | 2838/2838 | - | - | 2838/2838 |
| voice-tts-lipsync | 1 | - | - | - | 79/79 | 1048/1048 |
| where-panel | 1 | 53/53 | 53/53 | 53/53 | 79/79 | 154/154 |
