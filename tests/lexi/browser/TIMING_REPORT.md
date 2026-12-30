# Lexi E2E timing report

- Generated: 2026-12-29 22:45:29 (local)
- Env: Windows 10, Python 3.11.8, headless Chromium (Playwright), sandbox server, fake provider/executor/manual index, stubbed TTS, fake mic unless noted real-STT.
- No paid API. Deterministic help/pending budgets are asserted in helpers.record().

| Scenario | n | first-feedback p50/max ms | transcript p50/max ms | answer p50/max ms | speech-start p50/max ms | total p50/max ms |
|---|---:|---:|---:|---:|---:|---:|
| ask | 5 | 86/95 | 107/120 | 107/120 | 111/120 | 184/195 |
| help-after-restart | 1 | 43/43 | 43/43 | 43/43 | 68/68 | 144/144 |
| help-before-kill | 1 | 42/42 | 68/68 | 68/68 | 68/68 | 150/150 |
| help-before-restart | 1 | 49/49 | 76/76 | 76/76 | 76/76 | 155/155 |
| help-en | 1 | 54/54 | 81/81 | 81/81 | 81/81 | 155/155 |
| help-es-english-only | 1 | 61/61 | 86/86 | 86/86 | 86/86 | 160/160 |
| help-home-open | 1 | - | - | - | - | 145/145 |
| help-text-rendering | 1 | 49/49 | 73/73 | 73/73 | 73/73 | 152/152 |
| help-transcript-order | 1 | 49/49 | 75/75 | 75/75 | 75/75 | 149/149 |
| help-transcript-seed | 1 | 52/52 | 78/78 | 78/78 | 78/78 | 155/155 |
| manual-after-index | 1 | 48/48 | 48/48 | 48/48 | 73/73 | 148/148 |
| manual-crm | 1 | 49/49 | 74/74 | 74/74 | 74/74 | 148/148 |
| manual-desk | 1 | 45/45 | 72/72 | 72/72 | 72/72 | 146/146 |
| manual-es-english-only | 1 | 55/55 | 83/83 | 83/83 | 83/83 | 158/158 |
| manual-es-irrelevant-english-only | 1 | 43/43 | 67/67 | 67/67 | 67/67 | 138/138 |
| manual-estimator | 1 | 46/46 | 72/72 | 72/72 | 72/72 | 146/146 |
| manual-estimator-english | 1 | 48/48 | 72/72 | 72/72 | 72/72 | 147/147 |
| manual-home-open-cold | 1 | - | - | - | - | 7616/7616 |
| manual-home-open-warm | 1 | - | - | - | - | 37/37 |
| manual-hr | 1 | 46/46 | 71/71 | 71/71 | 71/71 | 146/146 |
| manual-index-offer | 1 | 46/46 | 72/72 | 72/72 | 72/72 | 72/72 |
| manual-irrelevant | 1 | 52/52 | 76/76 | 76/76 | 76/76 | 151/151 |
| manual-jobs | 1 | 55/55 | 90/90 | 90/90 | 90/90 | 164/164 |
| manual-not-indexed | 1 | 42/42 | 69/69 | 69/69 | 69/69 | 69/69 |
| manual-remote | 1 | 51/51 | 84/84 | 84/84 | 84/84 | 160/160 |
| manual-setup | 1 | 48/48 | 75/75 | 75/75 | 75/75 | 149/149 |
| manual-stale | 1 | 51/51 | 83/83 | 83/83 | 83/83 | 158/158 |
| open-app | 1 | - | - | - | - | 219/219 |
| open-record | 1 | - | - | - | - | 242/242 |
| operate-bare-yes | 1 | 50/50 | 75/75 | 75/75 | 75/75 | 75/75 |
| operate-create-card | 1 | 49/49 | 74/74 | 74/74 | 74/74 | 74/74 |
| operate-create-decline-card | 1 | 59/59 | 84/84 | 84/84 | 84/84 | 84/84 |
| operate-delete-card | 1 | 51/51 | 76/76 | 76/76 | 76/76 | 76/76 |
| operate-delete-phrase | 1 | 48/48 | 72/72 | 72/72 | 72/72 | 72/72 |
| operate-home-open-slow-list-tools | 1 | - | - | - | - | 2209/2209 |
| operate-long | 1 | 49/49 | 73/73 | 73/73 | 73/73 | 147/147 |
| operate-markdown | 1 | 54/54 | 78/78 | 78/78 | 78/78 | 150/150 |
| operate-outsider | 1 | 55/55 | 81/81 | 81/81 | 81/81 | 155/155 |
| operate-rapid-fire | 1 | - | - | - | - | 2502/2502 |
| operate-secret | 1 | 49/49 | 76/76 | 76/76 | 76/76 | 150/150 |
| operate-task-cancel | 1 | 46/46 | 73/73 | 73/73 | 73/73 | 147/147 |
| operate-task-cancel2 | 1 | 42/42 | 69/69 | 69/69 | 69/69 | 148/148 |
| operate-task-held | 1 | 61/61 | 85/85 | 85/85 | 85/85 | 85/85 |
| operate-task-plan | 1 | 55/55 | 85/85 | 85/85 | 85/85 | 85/85 |
| operate-task-status | 1 | 40/40 | 40/40 | 40/40 | 67/67 | 143/143 |
| operate-undo | 1 | 61/61 | 88/88 | 88/88 | 88/88 | 138/138 |
| operate-unknown | 1 | 49/49 | 73/73 | 73/73 | 73/73 | 147/147 |
| operate-weather | 1 | 50/50 | 74/74 | 74/74 | 74/74 | 147/147 |
| pending-after-kill | 1 | 58/58 | 58/58 | 58/58 | 83/83 | 160/160 |
| pending-en | 1 | 53/53 | 53/53 | 53/53 | 80/80 | 155/155 |
| pending-es-english-only | 1 | 45/45 | 70/70 | 70/70 | 70/70 | 144/144 |
| pending-needs-you | 1 | 53/53 | 80/80 | 80/80 | 80/80 | 154/154 |
| pending-panel-widget | 1 | - | - | - | - | 3140/3140 |
| setup-status | 1 | 45/45 | 339/339 | 339/339 | 339/339 | 412/412 |
| summary-crm | 1 | 51/51 | 76/76 | 76/76 | 76/76 | 150/150 |
| summary-estimator | 1 | 52/52 | 77/77 | 77/77 | 77/77 | 152/152 |
| summary-jobs | 1 | 51/51 | 76/76 | 76/76 | 76/76 | 150/150 |
| summary-outsider | 1 | 47/47 | 73/73 | 73/73 | 73/73 | 147/147 |
| video-minimize-tap | 1 | - | - | - | - | 3234/3234 |
| video-sequence | 1 | - | - | - | - | 7292/7292 |
| video-short-hi | 1 | 44/44 | 44/44 | 44/44 | 700/700 | 10770/10770 |
| video-widget-switch | 1 | - | - | - | - | 4299/4299 |
| voice-denied | 1 | - | - | - | - | 45/45 |
| voice-duplicate-busy | 1 | - | - | - | - | 3244/3244 |
| voice-empty | 1 | - | - | - | - | 819/819 |
| voice-fake-mic | 1 | 46/46 | 72/72 | - | - | 1313/1313 |
| voice-long-interrupt | 1 | - | - | - | - | 3714/3714 |
| voice-real-stt | 1 | - | 1919/1919 | - | - | 1919/1919 |
| voice-tts-lipsync | 1 | - | - | - | 88/88 | 1015/1015 |
| where-panel | 1 | 44/44 | 44/44 | 44/44 | 69/69 | 143/143 |
