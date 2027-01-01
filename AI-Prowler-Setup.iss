; ============================================================
; AI-Prowler Installer (Admin Mode, 64-bit Compatible)
; Version 9.1.0
;
; PURPOSE:
;   - Installs the AI-Prowler application into Program Files
;   - Deploys RAG_RUN.bat as the primary launcher
;   - Creates Start Menu and Desktop shortcuts for all users
;
; PYTHON ENVIRONMENT:
;   - Bundles python-3.11.8-amd64.exe
;   - Installs Python into:
;       %LocalAppData%\Programs\Python\Python311
;   - Adds Python to PATH for the current user
;   - Upgrades pip and installs all dependencies from requirements.txt
;     (pip steps are guarded - skipped cleanly if Python isn't ready yet)
;     Python MSI wait timeout raised to 600s to support slow HDDs on older PCs
;   - huggingface-hub and sentence-transformers are pinned to a tested pair
;     to prevent the Windows Errno 22 double-backslash path bug
;   - Clears stale HuggingFace model cache before pip install to ensure a
;     clean model download with the pinned package versions
;   - Installs Microsoft Visual C++ 2022 x64 Redistributable if not already present
;     (required by PyTorch on all machines — prevents WinError 1114 on fresh installs)
;   - Installs PyTorch: CUDA 12.8 build if NVIDIA GPU detected, CPU build otherwise
;     (CUDA 12.8 / cu128 required for Blackwell GPUs — RTX 50xx series)
;   - Downloads and silently installs Tesseract OCR 5.x (UB-Mannheim build)
;     enabling automatic OCR of scanned PDFs and image files
;
; SELF-LEARNING SYSTEM:
;   - Installs self_learning.py alongside the other app files
;   - Provides RAG-based knowledge accumulation — Claude records
;     learnings (facts, business lessons, project insights) into
;     a structured JSON file + ChromaDB index, instantly available
;     without GPU training
;   - Data stored at: %USERPROFILE%\.ai-prowler\learnings\
;   - MCP tools (record_learning, search_learnings, etc.) are built into
;     ai_prowler_mcp.py; desktop GUI tab (🧠 Learnings) is built into rag_gui.py
;   - Learnings folder is included in the uninstall data-deletion prompt
;
; ANALYSIS TASKS & SCHEDULING (v8.0.0):
;   - Installs custom_tasks_manager.py — CRUD, scheduling, and due-date
;     advancement for My Custom Analyses tasks. Required by ai_prowler_mcp.py
;     (get_pending_analysis_tasks, complete_analysis_task, save_analysis_report)
;     and by rag_gui.py (Custom Analyses tab, DEFAULT_REPORT_FOLDER constant).
;   - Tasks stored at: %USERPROFILE%\.ai-prowler\custom_analysis_tasks.json
;   - Pending queue at: %USERPROFILE%\.ai-prowler\pending_tasks.json
;   - Reports saved to: %USERPROFILE%\Documents\AI-Prowler_tasks_reports\
;
; PROACTIVE ALERTS SCHEDULER (v8.0.0):
;   - Installs scheduler_jobs.py — six proactive alert job functions:
;       * Morning Briefing (jobs, weather, overdue invoices, SMS, due tasks)
;       * Overdue Invoice Alert (silent unless AR aging 31+ days)
;       * Due Analysis Tasks (alerts when scheduled analyses are due)
;       * SMS Reply Monitor (interval-based, checks every N hours)
;       * Weekly Weather Watch (Sunday evening 5-day forecast)
;       * End of Day Summary (completed vs open jobs today)
;     Calls AI-Prowler Python functions directly — zero API cost.
;   - Installs scheduler_engine.py — background daemon thread that wakes
;     every 60 seconds, checks which jobs are due, runs them, and sends
;     HTML email via send_alert(). Personal mode only — server mode GUI
;     guard automatically suppresses the Proactive Alerts panel.
;   - Config stored at: %USERPROFILE%\.ai-prowler\scheduler_config.json
;   - Log stored at:    %USERPROFILE%\.ai-prowler\scheduler_log.txt
;   - Last-run at:      %USERPROFILE%\.ai-prowler\scheduler_last_run.json
;

; COMMON BUSINESS AI ANALYSIS (v8.0.0):
;   - Five analysis buttons in Quick Links tab (personal mode only):
;       * Run Pending Analysis, Analyze My Business, Weekly Business Advisor,
;         Find Problems, Growth Opportunities
;   - Each button opens a Configure popup (806x980, scrollable) with:
;       scope directories, output options, schedule/recurrence, report folder
;   - Prompts are QuickBooks-aware: auto-detect QB MCP connector and use
;     QuickBooks as primary financial source if connected; fall back to
;     read_job_spreadsheet() and get_ar_aging_report() if not
;   - Scheduled tasks advance next_due anchor-based after completion
;   - Server mode: entire section suppressed automatically
;
; OLLAMA INTEGRATION:
;   - Ollama is OPTIONAL — NOT installed or downloaded automatically.
;   - Ollama is available for users who want to run a local LLM for the
;     desktop Ask Questions tab (fully offline use).
;   - Users install Ollama and download models manually via the Settings tab
;     → Browse & Install Model, if they choose to use local AI.
;   - The primary recommended workflow is Claude Desktop (already installed)
;     connected via MCP, or Claude.ai via the HTTP remote access feature.
;   - On uninstall: if Ollama is present, attempts to stop its service and
;     remove its program folder and data folder.
;
; LOGGING SYSTEM:
;   - Full install and uninstall logs stored in:
;       %LocalAppData%\Temp\AI-Prowler\
;   - Logs include:
;       * Return codes
;       * STDOUT and STDERR capture via temp files
;       * Folder existence checks
;       * Uninstaller presence checks
;       * Final uninstall summary
;
; UNINSTALL BEHAVIOR:
;   - Attempts to run Python and Ollama uninstallers if present
;   - Attempts to delete Python, Ollama, and Ollama data folders
;   - Prompts user whether to delete the RAG database folder and
;     index tracking files together (both are user data — one
;     combined prompt, default NO)
;
; SMALL BUSINESS JOB TRACKER:
;   - No Excel spreadsheet is bundled or installed (AI-Prowler_Job_Tracker.xlsx
;     and migrate_spreadsheet.py are gone). The job tracker's data lives in a
;     SQLite database (ai_prowler_jobs.db) that the app creates itself the
;     first time it runs — never shipped by this installer.
;   - Installer still writes default_spreadsheet_path into
;     ~/.ai-prowler/config.json, anchored at %USERPROFILE%\Documents\AI-Prowler.
;     The .xlsx file it names is never created or opened; only its FOLDER is
;     used: the default save location for Export to Excel, and the fallback
;     folder for Restore Job Database on a fresh install. Keep the key.
;   - The database's tables: Customers, Jobs_Schedule, Quotes, Invoices,
;     TimeLog, Route_Planner, Settings, Services_Pricing (the default Settings
;     rows, e.g. Working Days, are added by the app the first time the Settings
;     sheet is opened or saved — not by the installer; until then every reader
;     uses the same default)
;
; CLAUDE DESKTOP:
;   - Checks for an existing Claude_* package folder in %LOCALAPPDATA%\Packages
;   - If not found, downloads and installs Claude Desktop via MSIX package
;     (MSIX is used because the standard EXE installer is broken on Windows 11)
;   - User must sign in to Claude Desktop once after first launch
;   - MCP auto-config runs after install so AI-Prowler is ready immediately
;
;   - Installs ai_prowler_mcp.py alongside the other app files
;   - Installs the 'mcp' Python package (FastMCP) via pip
;   - Automatically writes the AI-Prowler entry into
;       %APPDATA%\Claude\claude_desktop_config.json
;     using PowerShell JSON merge  -  preserves any other MCP servers.
;     If Claude Desktop is not yet installed the file is pre-created
;     so it is ready as soon as the user installs Claude Desktop.
;   - Kills Claude Desktop before writing so changes take effect on
;     next launch  -  user does NOT need to edit any config files.
;   - (2026-10-02: claude_desktop_config_example.json is no longer shipped —
;     it was a manual-repair reference no user could realistically use; the
;     installer writes the real config itself, above.)
;
; NEW FILES IN v8.0.0:
;   custom_tasks_manager.py — Analysis task CRUD and scheduling engine
;   scheduler_jobs.py       — Proactive alert job functions (6 jobs)
;   scheduler_engine.py     — Background scheduler daemon thread
;   sms_backends.py         — SMS provider abstraction (Twilio/SignalWire/Vonage/free gateway)
;   sms_inbox.py            — Local inbound SMS/WhatsApp inbox store
;
; NEW FILES IN v9.1.0:
;   sms_consent.py          — SMS opt-in consent record management (list_sms_consents,
;                             delete_sms_consent MCP tools). Imported by ai_prowler_mcp.py.
;   jobs\                   — Jobs PWA (Progressive Web App) for owner/personal mode.
;                             Field crew job management interface served at /jobs/.
;                             Files: index.html, manifest.json, sw.js, icon-192.png,
;                                    icon-512.png, icon.png
;   remote\                 — Remote PWA for field crew in Business Server mode.
;                             Crew-facing interface served at /remote/.
;                             Files: index.html, manifest.json, sw.js, icon-192.png,
;                                    icon-512.png
;
; FILE ORGANIZATION:
;   - All source files (RAG_RUN.bat, requirements.txt, python installer,
;     ai_prowler_mcp.py) must reside in the same directory as this .iss
;     file at compile time.
;
; NOTES:
;   - Installer requires admin privileges
;   - Installer is fully self-contained and does not require internet
;     except for the optional Tesseract OCR download, Claude Code CLI
;     native installer, and Cloudflare Tunnel
;   - No AI model download during install — Claude Desktop is the primary
;     AI engine; local Ollama models can be added later from within the app
; ============================================================

; ── Version is set here and kept in sync by scripts/release.py ──

; ── Version is read from VERSION file (single source of truth) ──
; NOTE: ReadFileLine is a Pascal Script (runtime) function and is not valid
; inside #define at compile time. Use ISPP's own file-I/O functions instead.
#define VersionFileHandle FileOpen(SourcePath + "VERSION")
#define MyAppVersionRaw FileRead(VersionFileHandle)
#expr FileClose(VersionFileHandle)
#define MyAppVersion Trim(MyAppVersionRaw)

[Setup]
AppName=AI-Prowler
AppVersion={#MyAppVersion}
; AppId pins the upgrade identity so Inno reliably detects prior installations
; of any version and runs only OUR uninstaller — never a mismatched one.
; Must remain constant across all future releases (do NOT change this GUID).
AppId={{A1B2C3D4-E5F6-7890-ABCD-EF1234567890}
DefaultDirName={autopf}\AI-Prowler
DefaultGroupName=AI-Prowler
OutputBaseFilename=AI-Prowler_INSTALL
Compression=lzma
SolidCompression=yes
DisableDirPage=yes
DisableProgramGroupPage=yes
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=admin
UninstallDisplayIcon={app}\rag_icon.ico
LicenseFile=AI-Prowler Setup License.txt

; Azure Artifact Signing (Individual identity: David Vavro) — signs the
; compiled installer as the final build step so Windows SmartScreen/Defender
; sees a valid Authenticode signature instead of an unsigned executable.
; Requires the "azuresign" tool to be configured in Tools > Configure Sign
; Tools in the Inno Setup IDE on this machine (points to signtool.exe with
; Azure.CodeSigning.Dlib.dll + metadata.json referencing the
; aiprowlerdvsigning account / AIProwlerIndividualProfile certificate profile).
SignTool=azuresign

; UsedUserAreasWarning=no — INTENTIONAL, kept for Inno Setup compatibility.
;
; NOTE (v8.0.0 OneDrive fix): All file destinations previously using {userdocs}
; have been replaced with {%USERPROFILE}\Documents to prevent files landing in
; OneDrive\Documents on machines where Windows has redirected the Documents
; known folder to OneDrive sync (common when OneDrive is installed and enabled).
;
; {%USERPROFILE}\Documents always resolves to the LOCAL profile Documents folder
; (e.g. C:\Users\david\Documents\AI-Prowler) regardless of OneDrive configuration.
; {userdocs} would resolve to C:\Users\david\OneDrive\Documents on those machines,
; which is NOT where AI-Prowler data should live.
;
; Admin mode is required solely so the Python MSI and Program Files deployment
; succeed — not for any multi-user deployment scenario.
UsedUserAreasWarning=no

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[InstallDelete]
; 2026-10-02: files earlier versions put in the PROGRAM folder that are no
; longer shipped — removed on upgrade so an older install doesn't keep stale
; copies. Program folder ({app}) only: nothing under Documents (user data) is
; ever touched here. The job data lives in ai_prowler_jobs.db, not these.
Type: files; Name: "{app}\claude_desktop_config_example.json"
Type: files; Name: "{app}\claude_desktop_config_snippet.json"
Type: files; Name: "{app}\AI-Prowler_Job_Tracker.xlsx"
Type: files; Name: "{app}\migrate_spreadsheet.py"
Type: files; Name: "{app}\README.md"
; 2026-10-22: the Jobs app's Claude CLI AI Route (and its per-user Claude
; sign-in) was removed — AI routing is done in any AI chat now.
Type: files; Name: "{app}\cli_signin_relay.py"
Type: files; Name: "{app}\console_inject.py"

[Files]
; --- Application files ---
; VERSION is read at compile time above (line 166) to stamp AppVersion in
; this installer's own Windows metadata, but that read never copied the file
; itself into {app} — rag_gui.py reads VERSION again at runtime to build
; APP_VERSION (title bar, About dialog, update checks), and with no [Files]
; entry for it, that read failed on every v9.0.0 install with
; FileNotFoundError, crashing the GUI before a window could even open.
Source: "VERSION"; DestDir: "{app}"; Flags: ignoreversion
; startup_log.py — the module rag_gui.py imports for startup diagnostics
; (writes %TEMP%\AI-Prowler\startup.log, checks Defender exclusions /
; ChromaDB path / HF cache). Same class of bug as VERSION above:
; referenced by rag_gui.py but never listed here, so it would have failed
; the same way the moment anything called it unconditionally.
; migrate_spreadsheet.py / AI-Prowler_Job_Tracker.xlsx (both the {app}
; reference copy and the Documents\AI-Prowler user-data copy) are
; deliberately NOT installed here as of the SQLite job-tracker migration —
; no production install ever had the spreadsheet-based job tracker
; deployed, so there is no live user data or in-place-migration path
; this ever needs to support. The live job-tracker store is the SQLite
; database ai_prowler_jobs.db, created at runtime, not shipped by the
; installer. See InstallJobTrackerSpreadsheet further down for the
; (still-needed) job-database-folder + config.json bootstrap step this
; used to share space with.
Source: "startup_log.py"; DestDir: "{app}"; Flags: ignoreversion
Source: "rag_gui.py"; DestDir: "{app}"; Flags: ignoreversion
Source: "rag_preprocessor.py"; DestDir: "{app}"; Flags: ignoreversion
Source: "ai_prowler_mcp.py"; DestDir: "{app}"; Flags: ignoreversion
; Added 2026-09-19: the SQLite-backed Job Board data-access layer.
; ai_prowler_mcp.py imports every one of these for the job/customer/
; invoice/quote/route MCP tools (db_access.py connect/transaction
; primitives, db_schema.py table definitions + migrations, plus the
; read/write/route/backup/export op modules) — a fresh install without
; them fails the moment any such tool is called. Same missing-from-
; [Files] bug class already documented elsewhere in this script for
; other modules, just never caught for this one because no fresh
; install had been run against a version that needed the DB layer
; until this was found. See scripts/release.py's MANIFEST_FILES for
; the matching auto-update-manifest fix (this list and that one must
; stay in sync — see that file's own comment).
Source: "db_access.py"; DestDir: "{app}"; Flags: ignoreversion
Source: "db_schema.py"; DestDir: "{app}"; Flags: ignoreversion
Source: "db_read_ops.py"; DestDir: "{app}"; Flags: ignoreversion
Source: "db_write_ops.py"; DestDir: "{app}"; Flags: ignoreversion
Source: "db_route_ops.py"; DestDir: "{app}"; Flags: ignoreversion
; 2026-10-22: Route tab "🗓️ Plan Week" — suggests moving soft jobs so nearby jobs share a day
Source: "week_plan.py"; DestDir: "{app}"; Flags: ignoreversion
; 2026-12-02: the Small Business tab saves as you go (rag_gui imports it)
Source: "gui_autosave.py"; DestDir: "{app}"; Flags: ignoreversion
; 2026-12-03 (v10.0.0): coding tools for Claude/Muse/Grok — apply_patch, run_tests, code search, git (ai_prowler_mcp imports it)
Source: "coding_tools.py"; DestDir: "{app}"; Flags: ignoreversion
Source: "doc_compare.py"; DestDir: "{app}"; Flags: ignoreversion
Source: "doc_compare_addenda.py"; DestDir: "{app}"; Flags: ignoreversion
Source: "doc_compare_media.py"; DestDir: "{app}"; Flags: ignoreversion
Source: "db_backup_ops.py"; DestDir: "{app}"; Flags: ignoreversion
Source: "db_export_ops.py"; DestDir: "{app}"; Flags: ignoreversion
; 2026-10-24: mileage tracker (Jobs app Mileage tab) — also in release.py MANIFEST_FILES
Source: "db_mileage_ops.py"; DestDir: "{app}"; Flags: ignoreversion
Source: "mileage_pdf.py"; DestDir: "{app}"; Flags: ignoreversion
Source: "scope_resolver.py"; DestDir: "{app}"; Flags: ignoreversion
Source: "scope_lookup.py"; DestDir: "{app}"; Flags: ignoreversion
Source: "file_watchdog.py"; DestDir: "{app}"; Flags: ignoreversion
; 2026-12-05: CRM add-on (crm_* MCP tools). ai_prowler_mcp.py loads these from
; {app}\CRM at startup (guarded: a missing/broken CRM never stops the server).
; Also listed in scripts/release.py MANIFEST_FILES. Tests are not shipped.
Source: "crm\crm_schema.py"; DestDir: "{app}\crm"; Flags: ignoreversion
Source: "crm\crm_db.py"; DestDir: "{app}\crm"; Flags: ignoreversion
Source: "crm\crm_timeline.py"; DestDir: "{app}\crm"; Flags: ignoreversion
Source: "crm\crm_service.py"; DestDir: "{app}\crm"; Flags: ignoreversion
Source: "crm\crm_comm_sync.py"; DestDir: "{app}\crm"; Flags: ignoreversion
Source: "crm\crm_messages.py"; DestDir: "{app}\crm"; Flags: ignoreversion
Source: "crm\crm_insights.py"; DestDir: "{app}\crm"; Flags: ignoreversion
Source: "crm\crm_mcp_tools.py"; DestDir: "{app}\crm"; Flags: ignoreversion
Source: "crm\crm_pwa_api.py"; DestDir: "{app}\crm"; Flags: ignoreversion
Source: "crm\crm_sales.py"; DestDir: "{app}\crm"; Flags: ignoreversion
Source: "crm\crm_sales_tools.py"; DestDir: "{app}\crm"; Flags: ignoreversion
Source: "crm\crm_marketing.py"; DestDir: "{app}\crm"; Flags: ignoreversion
Source: "crm\crm_marketing_tools.py"; DestDir: "{app}\crm"; Flags: ignoreversion
Source: "crm\crm_pwa_growth.py"; DestDir: "{app}\crm"; Flags: ignoreversion
Source: "crm\crm_software.py"; DestDir: "{app}\crm"; Flags: ignoreversion
Source: "crm\crm_seasonal.py"; DestDir: "{app}\crm"; Flags: ignoreversion
Source: "crm\crm_pwa_extras.py"; DestDir: "{app}\crm"; Flags: ignoreversion
Source: "crm\crm_customers.py"; DestDir: "{app}\crm"; Flags: ignoreversion
Source: "crm\crm_today.py"; DestDir: "{app}\crm"; Flags: ignoreversion
; 2026-12-09: shared compliance package (licenses, permits, credentials by place) - used by the CRM and the Estimator
Source: "compliance\__init__.py"; DestDir: "{app}\compliance"; Flags: ignoreversion
Source: "compliance\schema.py"; DestDir: "{app}\compliance"; Flags: ignoreversion
Source: "compliance\geo.py"; DestDir: "{app}\compliance"; Flags: ignoreversion
Source: "compliance\rules.py"; DestDir: "{app}\compliance"; Flags: ignoreversion
Source: "compliance\credentials.py"; DestDir: "{app}\compliance"; Flags: ignoreversion
Source: "compliance\check.py"; DestDir: "{app}\compliance"; Flags: ignoreversion
Source: "compliance\seed_florida.py"; DestDir: "{app}\compliance"; Flags: ignoreversion
Source: "compliance\service.py"; DestDir: "{app}\compliance"; Flags: ignoreversion
Source: "compliance\agencies.py"; DestDir: "{app}\compliance"; Flags: ignoreversion
Source: "compliance\ai.py"; DestDir: "{app}\compliance"; Flags: ignoreversion
Source: "compliance\web.py"; DestDir: "{app}\compliance"; Flags: ignoreversion
Source: "compliance\official_pages.py"; DestDir: "{app}\compliance"; Flags: ignoreversion
Source: "compliance\proposals.py"; DestDir: "{app}\compliance"; Flags: ignoreversion
Source: "compliance\research.py"; DestDir: "{app}\compliance"; Flags: ignoreversion
Source: "compliance\watch.py"; DestDir: "{app}\compliance"; Flags: ignoreversion
Source: "compliance\scheduler.py"; DestDir: "{app}\compliance"; Flags: ignoreversion
Source: "compliance\screen.py"; DestDir: "{app}\compliance"; Flags: ignoreversion
Source: "crm\crm_extras_tools.py"; DestDir: "{app}\crm"; Flags: ignoreversion
Source: "crm\crm_compliance_tools.py"; DestDir: "{app}\crm"; Flags: ignoreversion
Source: "crm\crm_lead_intake.py"; DestDir: "{app}\crm"; Flags: ignoreversion
Source: "crm\crm_lead_mail.py"; DestDir: "{app}\crm"; Flags: ignoreversion
Source: "crm\crm_webhooks.py"; DestDir: "{app}\crm"; Flags: ignoreversion
Source: "crm\crm_bids.py"; DestDir: "{app}\crm"; Flags: ignoreversion
Source: "crm\crm_bid_scout.py"; DestDir: "{app}\crm"; Flags: ignoreversion
Source: "crm\crm_bid_mail.py"; DestDir: "{app}\crm"; Flags: ignoreversion
Source: "crm\crm_bid_docs.py"; DestDir: "{app}\crm"; Flags: ignoreversion
; 2026-12-18: were missing - the daily bid clean-up (2026-12-15) and the Small Business tab's
; Licenses, insurance & bonds section (2026-12-16)
Source: "crm\crm_bid_cleanup.py"; DestDir: "{app}\crm"; Flags: ignoreversion
Source: "crm\crm_gui_credentials.py"; DestDir: "{app}\crm"; Flags: ignoreversion
Source: "crm\crm_leads_bids_tools.py"; DestDir: "{app}\crm"; Flags: ignoreversion
Source: "crm\crm_pwa_bids.py"; DestDir: "{app}\crm"; Flags: ignoreversion
Source: "crm\crm_secrets.py"; DestDir: "{app}\crm"; Flags: ignoreversion
Source: "crm\crm_lead_catalog.py"; DestDir: "{app}\crm"; Flags: ignoreversion
Source: "crm\crm_request.py"; DestDir: "{app}\crm"; Flags: ignoreversion
Source: "crm\crm_pwa_leadsources.py"; DestDir: "{app}\crm"; Flags: ignoreversion
Source: "crm\crm_pwa_agent.py"; DestDir: "{app}\crm"; Flags: ignoreversion
Source: "crm\request.html"; DestDir: "{app}\crm"; Flags: ignoreversion
Source: "crm\crm_trials.py"; DestDir: "{app}\crm"; Flags: ignoreversion
Source: "crm\crm_bulk.py"; DestDir: "{app}\crm"; Flags: ignoreversion
; 2026-12-06: Business tab CRM section + the CRM app (PWA) served at /crm/
Source: "crm\crm_gui_links.py"; DestDir: "{app}\crm"; Flags: ignoreversion
Source: "crm\crm_signup.py"; DestDir: "{app}\crm"; Flags: ignoreversion
Source: "crm\signup.html"; DestDir: "{app}\crm"; Flags: ignoreversion
Source: "crm\crm_getstarted.py"; DestDir: "{app}\crm"; Flags: ignoreversion
Source: "crm\crm_lead_drafts.py"; DestDir: "{app}\crm"; Flags: ignoreversion
Source: "crm\crm_inbox.py"; DestDir: "{app}\crm"; Flags: ignoreversion
Source: "crm\crm_helpers.py"; DestDir: "{app}\crm"; Flags: ignoreversion
Source: "crm\crm_calendar.py"; DestDir: "{app}\crm"; Flags: ignoreversion
Source: "crm\crm_settings_phone.py"; DestDir: "{app}\crm"; Flags: ignoreversion
Source: "crm\crm_reminders.py"; DestDir: "{app}\crm"; Flags: ignoreversion
Source: "crm\index.html"; DestDir: "{app}\crm"; Flags: ignoreversion
Source: "crm\manifest.json"; DestDir: "{app}\crm"; Flags: ignoreversion
Source: "crm\sw.js"; DestDir: "{app}\crm"; Flags: ignoreversion
Source: "crm\icon-192.png"; DestDir: "{app}\crm"; Flags: ignoreversion
Source: "crm\icon-512.png"; DestDir: "{app}\crm"; Flags: ignoreversion
; Lexi (Sprint 0/1 + 1.5, 2026-12-19): policy registry, contracts, session
; service, Home card, /lexi/ PWA panel + portrait/loops. Speaking clips
; ship after 540x960 compression; confirmation clip held (viseme retake).
Source: "lexi\__init__.py"; DestDir: "{app}\lexi"; Flags: ignoreversion
Source: "lexi\contracts.py"; DestDir: "{app}\lexi"; Flags: ignoreversion
Source: "lexi\gui_card.py"; DestDir: "{app}\lexi"; Flags: ignoreversion
Source: "lexi\media_manifest.json"; DestDir: "{app}\lexi"; Flags: ignoreversion
Source: "lexi\panel.py"; DestDir: "{app}\lexi"; Flags: ignoreversion
Source: "lexi\policy.py"; DestDir: "{app}\lexi"; Flags: ignoreversion
Source: "lexi\policy_data.json"; DestDir: "{app}\lexi"; Flags: ignoreversion
Source: "lexi\session.py"; DestDir: "{app}\lexi"; Flags: ignoreversion
Source: "lexi\manual.py"; DestDir: "{app}\lexi"; Flags: ignoreversion
Source: "lexi\debug_log.py"; DestDir: "{app}\lexi"; Flags: ignoreversion
Source: "lexi\language.py"; DestDir: "{app}\lexi"; Flags: ignoreversion
Source: "lexi\settings.py"; DestDir: "{app}\lexi"; Flags: ignoreversion
Source: "lexi\speech.py"; DestDir: "{app}\lexi"; Flags: ignoreversion
Source: "lexi\voice_pack.py"; DestDir: "{app}\lexi"; Flags: ignoreversion
Source: "lexi\assistant_keys.py"; DestDir: "{app}\lexi"; Flags: ignoreversion
Source: "lexi\voice\voice_server.py"; DestDir: "{app}\lexi\voice"; Flags: ignoreversion
Source: "lexi\voice\lexi_ref.wav"; DestDir: "{app}\lexi\voice"; Flags: ignoreversion
; 2026-12-30: "Download Lexi's voice" on the Home tab. Its software and models (several GB) are never shipped.
Source: "lexi\voice\install_voice.py"; DestDir: "{app}\lexi\voice"; Flags: ignoreversion
Source: "lexi\voice\voice_requirements.txt"; DestDir: "{app}\lexi\voice"; Flags: ignoreversion
Source: "lexi\voice\lexi_hi.wav"; DestDir: "{app}\lexi\voice"; Flags: ignoreversion
Source: "lexi\voice\lexi_hi.json"; DestDir: "{app}\lexi\voice"; Flags: ignoreversion
; Live Lexi (2026-12-22): only the small programs that download and run it. Ditto itself
; (code + models, several GB) is NEVER shipped; the user downloads it from the Home tab.
Source: "lexi\face_pack.py"; DestDir: "{app}\lexi"; Flags: ignoreversion
Source: "lexi\in_use.py"; DestDir: "{app}\lexi"; Flags: ignoreversion
Source: "lexi\face\face_server.py"; DestDir: "{app}\lexi\face"; Flags: ignoreversion
Source: "lexi\face\install_face.py"; DestDir: "{app}\lexi\face"; Flags: ignoreversion
Source: "lexi\face\home_points.json"; DestDir: "{app}\lexi\face"; Flags: ignoreversion
Source: "lexi\targets.py"; DestDir: "{app}\lexi"; Flags: ignoreversion
Source: "lexi\setup_engine.py"; DestDir: "{app}\lexi"; Flags: ignoreversion
Source: "lexi\server_limits.py"; DestDir: "{app}\lexi"; Flags: ignoreversion
Source: "lexi\summaries.py"; DestDir: "{app}\lexi"; Flags: ignoreversion
Source: "lexi\actions.py"; DestDir: "{app}\lexi"; Flags: ignoreversion
Source: "lexi\open_tab.py"; DestDir: "{app}\lexi"; Flags: ignoreversion
Source: "lexi\key_help.py"; DestDir: "{app}\lexi"; Flags: ignoreversion
Source: "lexi\navigation.py"; DestDir: "{app}\lexi"; Flags: ignoreversion
Source: "lexi\spending.py"; DestDir: "{app}\lexi"; Flags: ignoreversion
Source: "lexi\files.py"; DestDir: "{app}\lexi"; Flags: ignoreversion
Source: "lexi\gui_costs.py"; DestDir: "{app}\lexi"; Flags: ignoreversion
Source: "lexi\page_help.py"; DestDir: "{app}\lexi"; Flags: ignoreversion
Source: "lexi\app_address.py"; DestDir: "{app}\lexi"; Flags: ignoreversion
Source: "lexi\howto_apps.py"; DestDir: "{app}\lexi"; Flags: ignoreversion
Source: "lexi\howto_more.py"; DestDir: "{app}\lexi"; Flags: ignoreversion
Source: "lexi\local_ai.py"; DestDir: "{app}\lexi"; Flags: ignoreversion
Source: "lexi\room.py"; DestDir: "{app}\lexi"; Flags: ignoreversion
Source: "lexi\howto.py"; DestDir: "{app}\lexi"; Flags: ignoreversion
Source: "lexi\howto_form.py"; DestDir: "{app}\lexi"; Flags: ignoreversion
Source: "lexi\answers.py"; DestDir: "{app}\lexi"; Flags: ignoreversion
Source: "lexi\tasks.py"; DestDir: "{app}\lexi"; Flags: ignoreversion
Source: "lexi\audit.py"; DestDir: "{app}\lexi"; Flags: ignoreversion
Source: "lexi\gui_bridge.py"; DestDir: "{app}\lexi"; Flags: ignoreversion
Source: "lexi\gui_help.py"; DestDir: "{app}\lexi"; Flags: ignoreversion
Source: "lexi\gui_tour.py"; DestDir: "{app}\lexi"; Flags: ignoreversion
Source: "lexi\gui_lexi.py"; DestDir: "{app}\lexi"; Flags: ignoreversion
Source: "lexi\local_sign_in.py"; DestDir: "{app}\lexi"; Flags: ignoreversion
Source: "lexi\app_pages.py"; DestDir: "{app}\lexi"; Flags: ignoreversion
Source: "lexi\build_keyshapes_v3.py"; DestDir: "{app}\lexi"; Flags: ignoreversion
Source: "lexi\web\icon-192.png"; DestDir: "{app}\lexi\web"; Flags: ignoreversion
Source: "lexi\web\icon-512.png"; DestDir: "{app}\lexi\web"; Flags: ignoreversion
Source: "lexi\web\index.html"; DestDir: "{app}\lexi\web"; Flags: ignoreversion
Source: "lexi\web\manifest.json"; DestDir: "{app}\lexi\web"; Flags: ignoreversion
Source: "lexi\web\portrait.png"; DestDir: "{app}\lexi\web"; Flags: ignoreversion
Source: "lexi\web\sw.js"; DestDir: "{app}\lexi\web"; Flags: ignoreversion
Source: "lexi\web\media\lexi-listening-loop.mp4"; DestDir: "{app}\lexi\web\media"; Flags: ignoreversion
Source: "lexi\web\media\lexi-thinking-loop.mp4"; DestDir: "{app}\lexi\web\media"; Flags: ignoreversion
Source: "lexi\web\widget.js"; DestDir: "{app}\lexi\web"; Flags: ignoreversion
Source: "lexi\web\window.html"; DestDir: "{app}\lexi\web"; Flags: ignoreversion
Source: "lexi\web\media\lexi-greeting.mp4"; DestDir: "{app}\lexi\web\media"; Flags: ignoreversion
Source: "lexi\web\media\lexi-morning-briefing.mp4"; DestDir: "{app}\lexi\web\media"; Flags: ignoreversion
Source: "lexi\web\media\lexi-onboarding-opener.mp4"; DestDir: "{app}\lexi\web\media"; Flags: ignoreversion
Source: "lexi\web\media\lexi-done-sent.mp4"; DestDir: "{app}\lexi\web\media"; Flags: ignoreversion
Source: "lexi\web\media\lexi-held-nothing-sent.mp4"; DestDir: "{app}\lexi\web\media"; Flags: ignoreversion
Source: "lexi\web\media\lexi-offline-line.mp4"; DestDir: "{app}\lexi\web\media"; Flags: ignoreversion
Source: "lexi\web\tour.js"; DestDir: "{app}\lexi\web"; Flags: ignoreversion
Source: "lexi\web\stage.js"; DestDir: "{app}\lexi\web"; Flags: ignoreversion
Source: "lexi\web\media\lexi-idle-loop.mp4"; DestDir: "{app}\lexi\web\media"; Flags: ignoreversion
Source: "lexi\web\media\lexi-stage-base.jpg"; DestDir: "{app}\lexi\web\media"; Flags: ignoreversion
Source: "lexi\web\media\lexi-viseme-sprite.jpg"; DestDir: "{app}\lexi\web\media"; Flags: ignoreversion
Source: "lexi\web\media\lexi-keyshapes.jpg"; DestDir: "{app}\lexi\web\media"; Flags: ignoreversion
Source: "lexi\web\media\lexi-keyshapes-v3.jpg"; DestDir: "{app}\lexi\web\media"; Flags: ignoreversion
Source: "lexi\web\media\lexi-home-pose.jpg"; DestDir: "{app}\lexi\web\media"; Flags: ignoreversion
Source: "crm\README.md"; DestDir: "{app}\crm"; Flags: ignoreversion
Source: "RAG_RUN.bat"; DestDir: "{app}"; Flags: ignoreversion
Source: "requirements.txt"; DestDir: "{app}"; Flags: ignoreversion
Source: "create_shortcut.py"; DestDir: "{app}"; Flags: ignoreversion
Source: "rag_icon.ico"; DestDir: "{app}"; Flags: ignoreversion
Source: "COMPLETE_USER_GUIDE.md"; DestDir: "{app}"; Flags: ignoreversion
; (2026-10-02: README.md is no longer installed — it's the GitHub project page,
; nothing in AI-Prowler reads it; the in-app help is COMPLETE_USER_GUIDE.md.)
Source: "subscription_instructions.txt"; DestDir: "{app}"; Flags: ignoreversion
Source: "mcp_diagnostics.py"; DestDir: "{app}"; Flags: ignoreversion
Source: "mcp_tool_catalog.py"; DestDir: "{app}"; Flags: ignoreversion
; tool_config_store.py (2026-10-03): the safe-save module behind Settings ->
; MCP Tool Configuration -> Save. rag_gui.py refuses to save without it, so it
; must ship with every install (it was only in update_install*.bat).
Source: "tool_config_store.py"; DestDir: "{app}"; Flags: ignoreversion
; safe_save.py (2026-10-19): crash-safe / reader-safe saves (temp file + atomic
; swap) used by rag_gui, ai_prowler_mcp, rag_preprocessor, the task queue and
; scheduler for settings, allowlists, the task queue, tokens and licences.
Source: "safe_save.py"; DestDir: "{app}"; Flags: ignoreversion
; index_upgrade.py (2026-12-30): moves the search index to a better format in the background.
Source: "index_upgrade.py"; DestDir: "{app}"; Flags: ignoreversion
; open_model.py (2026-12-31): an open AI model that runs on this PC.
Source: "open_model.py"; DestDir: "{app}"; Flags: ignoreversion
Source: "open_model_setup.py"; DestDir: "{app}"; Flags: ignoreversion
Source: "open_model_trial.py"; DestDir: "{app}"; Flags: ignoreversion
; oauth_store.py (2026-10-28): Claude connector sign-ins that survive a restart.
; ai_prowler_mcp imports it when the HTTP server starts - without it the server stops.
Source: "oauth_store.py"; DestDir: "{app}"; Flags: ignoreversion
Source: "self_learning.py"; DestDir: "{app}"; Flags: ignoreversion
Source: "setup_wizard.py"; DestDir: "{app}"; Flags: ignoreversion
Source: "subscription_client.py"; DestDir: "{app}"; Flags: ignoreversion
Source: "mobile_activator.py"; DestDir: "{app}"; Flags: ignoreversion
; cloudflared_service_helper.py — standalone elevated helper launched by
; mobile_activator._install_cloudflared_service() via ShellExecute/runas.
; Runs as Administrator to stop/delete/reinstall the cloudflared Windows
; service with the correct tunnel token. Kept separate so UAC elevation
; can be requested from within the non-elevated AI-Prowler GUI process.
Source: "cloudflared_service_helper.py"; DestDir: "{app}"; Flags: ignoreversion
; v9.5.0 — cloudflared security upgrade (Cloudflare eMudhra advisory, Oct 2026).
; upgrade_cloudflared.ps1 is run by the CLOUDFLARED step below AND by
; cloudflared_upgrade.py (in-app prompt) so both paths share one implementation.
Source: "cloudflared_upgrade.py"; DestDir: "{app}"; Flags: ignoreversion
Source: "upgrade_cloudflared.ps1"; DestDir: "{app}"; Flags: ignoreversion

; --- v8.0.0 SMS backends ---
; sms_backends.py : Provider abstraction layer — Twilio, SignalWire, Vonage, and
;                   free email-to-SMS carrier gateway. Imported by ai_prowler_mcp.py
;                   for all send_sms / send_whatsapp tool calls.
; sms_inbox.py    : Local inbox store for inbound SMS and WhatsApp messages received
;                   via webhook. Imported by ai_prowler_mcp.py for check_sms_replies,
;                   get_sms_thread, list_sms_contacts_with_replies, check_whatsapp_replies.
Source: "sms_backends.py"; DestDir: "{app}"; Flags: ignoreversion
Source: "sms_inbox.py"; DestDir: "{app}"; Flags: ignoreversion

; --- v9.1.0 SMS consent management ---
; sms_consent.py : SMS opt-in consent record management. Provides list_sms_consents
;                  and delete_sms_consent MCP tool implementations. Records are stored
;                  at %USERPROFILE%\.ai-prowler\sms_consents.json and kept in sync
;                  with STOP/START webhook replies automatically.
;                  NOT present before v9.1.0 — fresh installs and in-app updates
;                  both require this file for the consent tools to work.
Source: "sms_consent.py"; DestDir: "{app}"; Flags: ignoreversion

; --- v9.1.0 Jobs PWA (Progressive Web App — owner/personal mode) ---
; Served at /jobs/ by the HTTP MCP server (ai_prowler_mcp.py --transport http).
; Provides a native-app-style field crew interface: live job list, clock in/out,
; photo upload, two-way SMS messaging, spreadsheet viewer, and payment workflows
; (Email Invoice, Text Invoice, Email Receipt, Text Receipt).
; Installable as a home screen app on both iPhone (Safari) and Android (Chrome).
; All files ship into {app}\jobs\ alongside the Python code.
Source: "jobs\index.html"; DestDir: "{app}\jobs"; Flags: ignoreversion
Source: "jobs\manifest.json"; DestDir: "{app}\jobs"; Flags: ignoreversion
Source: "jobs\sw.js"; DestDir: "{app}\jobs"; Flags: ignoreversion
Source: "jobs\icon-192.png"; DestDir: "{app}\jobs"; Flags: ignoreversion
Source: "jobs\icon-512.png"; DestDir: "{app}\jobs"; Flags: ignoreversion
Source: "jobs\icon.png"; DestDir: "{app}\jobs"; Flags: ignoreversion

; --- v9.1.0 Remote PWA (Progressive Web App — field crew / server mode) ---
; Served at /remote/ by the HTTP MCP server when running in Business Server mode.
; Identical layout to the Jobs PWA but scoped per-user: crew members see only
; their own jobs, enforced server-side by read_job_spreadsheet's row filtering.
; Installable as a home screen app on both iPhone and Android.
Source: "remote\index.html"; DestDir: "{app}\remote"; Flags: ignoreversion
Source: "remote\manifest.json"; DestDir: "{app}\remote"; Flags: ignoreversion
Source: "remote\sw.js"; DestDir: "{app}\remote"; Flags: ignoreversion
Source: "remote\icon-192.png"; DestDir: "{app}\remote"; Flags: ignoreversion
Source: "remote\icon-512.png"; DestDir: "{app}\remote"; Flags: ignoreversion
; HR apps (2026-10-11, David) — HR Admin (hr_admin\) + HR Portal (hr_portal\),
; the HR scheduler and the HR data files the code reads. AI-Prowler SERVER
; only and OFF until the owner turns them on (Settings -> MCP Tool
; Configuration -> HR apps); a personal install answers "server only".
; Runtime files only — not the dev/deploy scripts in hr_portal\ or the
; internal .docx specs in hr_portal\docs\.
Source: "hr_scheduler.py"; DestDir: "{app}"; Flags: ignoreversion
Source: "hr_state_rules.json"; DestDir: "{app}"; Flags: ignoreversion
Source: "hr_task_templates.json"; DestDir: "{app}"; Flags: ignoreversion
Source: "hr_forms_library.json"; DestDir: "{app}"; Flags: ignoreversion
Source: "hr_admin\index.html"; DestDir: "{app}\hr_admin"; Flags: ignoreversion
Source: "hr_admin\manifest.json"; DestDir: "{app}\hr_admin"; Flags: ignoreversion
Source: "hr_admin\sw.js"; DestDir: "{app}\hr_admin"; Flags: ignoreversion
Source: "hr_admin\icon-192.png"; DestDir: "{app}\hr_admin"; Flags: ignoreversion
Source: "hr_admin\icon-512.png"; DestDir: "{app}\hr_admin"; Flags: ignoreversion
Source: "hr_portal\index.html"; DestDir: "{app}\hr_portal"; Flags: ignoreversion
Source: "hr_portal\employee_manifest.json"; DestDir: "{app}\hr_portal"; Flags: ignoreversion
Source: "hr_portal\icon-192.png"; DestDir: "{app}\hr_portal"; Flags: ignoreversion
Source: "hr_portal\icon-512.png"; DestDir: "{app}\hr_portal"; Flags: ignoreversion
Source: "hr_portal\docs\*.html"; DestDir: "{app}\hr_portal\docs"; Flags: ignoreversion
Source: "hr_portal\docs\*.pdf"; DestDir: "{app}\hr_portal\docs"; Flags: ignoreversion

; --- Estimator (2026-11-09, Coder 1 Sprint 26) ---
; estimator\ : the whole Estimator package - estimating and pricing
;              engines, trade modules, the plan engine, the Runner and
;              agents, the web app (estimator\api, estimator\ui\web),
;              the desktop tab (estimator\ui) and the MCP tools
;              (estimator\mcp_tools). Same payload install_estimator.py
;              copies for dev installs: every runtime file except
;              __pycache__ and *.bak* backups. ai_prowler_mcp.py (main
;              list above) already carries the Estimator hooks, so a
;              setup install needs no patching. Its Python packages
;              (PyYAML, ezdxf, shapely, pdfplumber, pypdfium2) ride along
;              in requirements.txt above.
Source: "estimator\__init__.py"; DestDir: "{app}\estimator"; Flags: ignoreversion
Source: "estimator\agent_manager\__init__.py"; DestDir: "{app}\estimator\agent_manager"; Flags: ignoreversion
Source: "estimator\agent_manager\configs.py"; DestDir: "{app}\estimator\agent_manager"; Flags: ignoreversion
Source: "estimator\agents\__init__.py"; DestDir: "{app}\estimator\agents"; Flags: ignoreversion
Source: "estimator\agents\prompts\bid_writer.md"; DestDir: "{app}\estimator\agents\prompts"; Flags: ignoreversion
Source: "estimator\agents\prompts\director.md"; DestDir: "{app}\estimator\agents\prompts"; Flags: ignoreversion
Source: "estimator\agents\prompts\estimate_runner.md"; DestDir: "{app}\estimator\agents\prompts"; Flags: ignoreversion
Source: "estimator\agents\prompts\follow_up.md"; DestDir: "{app}\estimator\agents\prompts"; Flags: ignoreversion
Source: "estimator\agents\prompts\intake.md"; DestDir: "{app}\estimator\agents\prompts"; Flags: ignoreversion
Source: "estimator\agents\prompts\plan_reader.md"; DestDir: "{app}\estimator\agents\prompts"; Flags: ignoreversion
Source: "estimator\agents\prompts\pricer.md"; DestDir: "{app}\estimator\agents\prompts"; Flags: ignoreversion
Source: "estimator\agents\prompts\quick_pricer.md"; DestDir: "{app}\estimator\agents\prompts"; Flags: ignoreversion
Source: "estimator\agents\prompts\reviewer.md"; DestDir: "{app}\estimator\agents\prompts"; Flags: ignoreversion
Source: "estimator\agents\prompts\rules.md"; DestDir: "{app}\estimator\agents\prompts"; Flags: ignoreversion
Source: "estimator\agents\prompts\takeoff.md"; DestDir: "{app}\estimator\agents\prompts"; Flags: ignoreversion
Source: "estimator\agents\ai_log.py"; DestDir: "{app}\estimator\agents"; Flags: ignoreversion
Source: "estimator\agents\concrete_autorun.py"; DestDir: "{app}\estimator\agents"; Flags: ignoreversion
Source: "estimator\agents\llm_takeoff_runner.py"; DestDir: "{app}\estimator\agents"; Flags: ignoreversion
Source: "estimator\agents\providers.py"; DestDir: "{app}\estimator\agents"; Flags: ignoreversion
Source: "estimator\agents\queue.py"; DestDir: "{app}\estimator\agents"; Flags: ignoreversion
Source: "estimator\agents\roles.py"; DestDir: "{app}\estimator\agents"; Flags: ignoreversion
Source: "estimator\api\__init__.py"; DestDir: "{app}\estimator\api"; Flags: ignoreversion
Source: "estimator\api\ai_log_api.py"; DestDir: "{app}\estimator\api"; Flags: ignoreversion
Source: "estimator\api\pictures_api.py"; DestDir: "{app}\estimator\api"; Flags: ignoreversion
Source: "estimator\api\asgi_bridge.py"; DestDir: "{app}\estimator\api"; Flags: ignoreversion
Source: "estimator\api\auth.py"; DestDir: "{app}\estimator\api"; Flags: ignoreversion
Source: "estimator\api\autorun_api.py"; DestDir: "{app}\estimator\api"; Flags: ignoreversion
Source: "estimator\api\wiring_api.py"; DestDir: "{app}\estimator\api"; Flags: ignoreversion
Source: "estimator\api\drawings_api.py"; DestDir: "{app}\estimator\api"; Flags: ignoreversion
Source: "estimator\api\design_api.py"; DestDir: "{app}\estimator\api"; Flags: ignoreversion
Source: "estimator\api\estimate_api.py"; DestDir: "{app}\estimator\api"; Flags: ignoreversion
Source: "estimator\api\jobs_board.py"; DestDir: "{app}\estimator\api"; Flags: ignoreversion
Source: "estimator\api\links.py"; DestDir: "{app}\estimator\api"; Flags: ignoreversion
Source: "estimator\api\live.py"; DestDir: "{app}\estimator\api"; Flags: ignoreversion
Source: "estimator\api\mobile_api.py"; DestDir: "{app}\estimator\api"; Flags: ignoreversion
Source: "estimator\api\nav.py"; DestDir: "{app}\estimator\api"; Flags: ignoreversion
Source: "estimator\api\prowler_link.py"; DestDir: "{app}\estimator\api"; Flags: ignoreversion
Source: "estimator\api\quantities_api.py"; DestDir: "{app}\estimator\api"; Flags: ignoreversion
Source: "estimator\api\reports_api.py"; DestDir: "{app}\estimator\api"; Flags: ignoreversion
Source: "estimator\api\settings_api.py"; DestDir: "{app}\estimator\api"; Flags: ignoreversion
Source: "estimator\api\router.py"; DestDir: "{app}\estimator\api"; Flags: ignoreversion
Source: "estimator\api\server.py"; DestDir: "{app}\estimator\api"; Flags: ignoreversion
Source: "estimator\api\staging.py"; DestDir: "{app}\estimator\api"; Flags: ignoreversion
Source: "estimator\api\symbols_api.py"; DestDir: "{app}\estimator\api"; Flags: ignoreversion
Source: "estimator\api\takeoff_api.py"; DestDir: "{app}\estimator\api"; Flags: ignoreversion
Source: "estimator\api\tours_api.py"; DestDir: "{app}\estimator\api"; Flags: ignoreversion
Source: "estimator\bids\__init__.py"; DestDir: "{app}\estimator\bids"; Flags: ignoreversion
Source: "estimator\bids\render.py"; DestDir: "{app}\estimator\bids"; Flags: ignoreversion
Source: "estimator\bids\service.py"; DestDir: "{app}\estimator\bids"; Flags: ignoreversion
Source: "estimator\building\__init__.py"; DestDir: "{app}\estimator\building"; Flags: ignoreversion
Source: "estimator\building\elevations.py"; DestDir: "{app}\estimator\building"; Flags: ignoreversion
Source: "estimator\building\model.py"; DestDir: "{app}\estimator\building"; Flags: ignoreversion
Source: "estimator\building\site.py"; DestDir: "{app}\estimator\building"; Flags: ignoreversion
Source: "estimator\building\trades.py"; DestDir: "{app}\estimator\building"; Flags: ignoreversion
Source: "estimator\config.py"; DestDir: "{app}\estimator"; Flags: ignoreversion
Source: "estimator\context.py"; DestDir: "{app}\estimator"; Flags: ignoreversion
Source: "estimator\project_drawings.py"; DestDir: "{app}\estimator"; Flags: ignoreversion
Source: "estimator\core\__init__.py"; DestDir: "{app}\estimator\core"; Flags: ignoreversion
Source: "estimator\core\dates.py"; DestDir: "{app}\estimator\core"; Flags: ignoreversion
Source: "estimator\core\formula_engine\__init__.py"; DestDir: "{app}\estimator\core\formula_engine"; Flags: ignoreversion
Source: "estimator\core\formula_engine\evaluator.py"; DestDir: "{app}\estimator\core\formula_engine"; Flags: ignoreversion
Source: "estimator\core\units\__init__.py"; DestDir: "{app}\estimator\core\units"; Flags: ignoreversion
Source: "estimator\core\units\money.py"; DestDir: "{app}\estimator\core\units"; Flags: ignoreversion
Source: "estimator\core\units\units.py"; DestDir: "{app}\estimator\core\units"; Flags: ignoreversion
Source: "estimator\data_move.py"; DestDir: "{app}\estimator"; Flags: ignoreversion
Source: "estimator\database\__init__.py"; DestDir: "{app}\estimator\database"; Flags: ignoreversion
Source: "estimator\database\auto_backup.py"; DestDir: "{app}\estimator\database"; Flags: ignoreversion
Source: "estimator\database\backup.py"; DestDir: "{app}\estimator\database"; Flags: ignoreversion
Source: "estimator\database\connection.py"; DestDir: "{app}\estimator\database"; Flags: ignoreversion
Source: "estimator\database\migrations.py"; DestDir: "{app}\estimator\database"; Flags: ignoreversion
Source: "estimator\director\__init__.py"; DestDir: "{app}\estimator\director"; Flags: ignoreversion
Source: "estimator\director\briefing.py"; DestDir: "{app}\estimator\director"; Flags: ignoreversion
Source: "estimator\director\engine.py"; DestDir: "{app}\estimator\director"; Flags: ignoreversion
Source: "estimator\director\page_guide.py"; DestDir: "{app}\estimator\director"; Flags: ignoreversion
Source: "estimator\director\jobs.py"; DestDir: "{app}\estimator\director"; Flags: ignoreversion
Source: "estimator\director\overrides.py"; DestDir: "{app}\estimator\director"; Flags: ignoreversion
Source: "estimator\director\playbooks.py"; DestDir: "{app}\estimator\director"; Flags: ignoreversion
Source: "estimator\director\playbooks\full_takeoff.yaml"; DestDir: "{app}\estimator\director\playbooks"; Flags: ignoreversion
Source: "estimator\director\playbooks\project.yaml"; DestDir: "{app}\estimator\director\playbooks"; Flags: ignoreversion
Source: "estimator\director\playbooks\quick_quote.yaml"; DestDir: "{app}\estimator\director\playbooks"; Flags: ignoreversion
Source: "estimator\director\playbooks\standard_estimate.yaml"; DestDir: "{app}\estimator\director\playbooks"; Flags: ignoreversion
Source: "estimator\director\settings.py"; DestDir: "{app}\estimator\director"; Flags: ignoreversion
Source: "estimator\director\triage.py"; DestDir: "{app}\estimator\director"; Flags: ignoreversion
Source: "estimator\director\watch.py"; DestDir: "{app}\estimator\director"; Flags: ignoreversion
Source: "estimator\drawing_model\__init__.py"; DestDir: "{app}\estimator\drawing_model"; Flags: ignoreversion
Source: "estimator\drawing_model\crops.py"; DestDir: "{app}\estimator\drawing_model"; Flags: ignoreversion
Source: "estimator\drawing_model\engine.py"; DestDir: "{app}\estimator\drawing_model"; Flags: ignoreversion
Source: "estimator\drawing_model\geometry.py"; DestDir: "{app}\estimator\drawing_model"; Flags: ignoreversion
Source: "estimator\drawing_model\revisions.py"; DestDir: "{app}\estimator\drawing_model"; Flags: ignoreversion
Source: "estimator\drawing_model\server_jobs.py"; DestDir: "{app}\estimator\drawing_model"; Flags: ignoreversion
Source: "estimator\drawing_model\store.py"; DestDir: "{app}\estimator\drawing_model"; Flags: ignoreversion
Source: "estimator\drawing_model\sheet_names.py"; DestDir: "{app}\estimator\drawing_model"; Flags: ignoreversion
Source: "estimator\drawing_model\uploads.py"; DestDir: "{app}\estimator\drawing_model"; Flags: ignoreversion
Source: "estimator\errors.py"; DestDir: "{app}\estimator"; Flags: ignoreversion
Source: "estimator\estimating\__init__.py"; DestDir: "{app}\estimator\estimating"; Flags: ignoreversion
Source: "estimator\estimating\assemblies.py"; DestDir: "{app}\estimator\estimating"; Flags: ignoreversion
Source: "estimator\estimating\company_assemblies.py"; DestDir: "{app}\estimator\estimating"; Flags: ignoreversion
Source: "estimator\estimating\assembly_starters.json"; DestDir: "{app}\estimator\estimating"; Flags: ignoreversion
Source: "estimator\api\assemblies_api.py"; DestDir: "{app}\estimator\api"; Flags: ignoreversion
Source: "estimator\api\bid_packages_api.py"; DestDir: "{app}\estimator\api"; Flags: ignoreversion
Source: "estimator\api\spec_check_api.py"; DestDir: "{app}\estimator\api"; Flags: ignoreversion
Source: "estimator\api\workspace_api.py"; DestDir: "{app}\estimator\api"; Flags: ignoreversion
Source: "estimator\api\job_pictures_api.py"; DestDir: "{app}\estimator\api"; Flags: ignoreversion
Source: "estimator\api\sheet_names_api.py"; DestDir: "{app}\estimator\api"; Flags: ignoreversion
Source: "estimator\api\collab_api.py"; DestDir: "{app}\estimator\api"; Flags: ignoreversion
Source: "estimator\estimating\change_orders.py"; DestDir: "{app}\estimator\estimating"; Flags: ignoreversion
Source: "estimator\estimating\inspection_review.py"; DestDir: "{app}\estimator\estimating"; Flags: ignoreversion
Source: "estimator\estimating\bom.py"; DestDir: "{app}\estimator\estimating"; Flags: ignoreversion
Source: "estimator\estimating\project_admin.py"; DestDir: "{app}\estimator\estimating"; Flags: ignoreversion
Source: "estimator\estimating\photo_fill.py"; DestDir: "{app}\estimator\estimating"; Flags: ignoreversion
Source: "estimator\estimating\picture_prices.py"; DestDir: "{app}\estimator\estimating"; Flags: ignoreversion
Source: "estimator\estimating\work_words.py"; DestDir: "{app}\estimator\estimating"; Flags: ignoreversion
Source: "estimator\estimating\job_pictures.py"; DestDir: "{app}\estimator\estimating"; Flags: ignoreversion
Source: "estimator\estimating\aerial.py"; DestDir: "{app}\estimator\estimating"; Flags: ignoreversion
Source: "estimator\estimating\naip.py"; DestDir: "{app}\estimator\estimating"; Flags: ignoreversion
Source: "estimator\estimating\quick.py"; DestDir: "{app}\estimator\estimating"; Flags: ignoreversion
Source: "estimator\estimating\reopen.py"; DestDir: "{app}\estimator\estimating"; Flags: ignoreversion
Source: "estimator\estimating\scenarios.py"; DestDir: "{app}\estimator\estimating"; Flags: ignoreversion
Source: "estimator\estimating\service.py"; DestDir: "{app}\estimator\estimating"; Flags: ignoreversion
Source: "estimator\estimating\setup.py"; DestDir: "{app}\estimator\estimating"; Flags: ignoreversion
Source: "estimator\estimating\tax_refs.py"; DestDir: "{app}\estimator\estimating"; Flags: ignoreversion
Source: "estimator\estimating\tax_review.py"; DestDir: "{app}\estimator\estimating"; Flags: ignoreversion
Source: "estimator\estimating\tax_guide.py"; DestDir: "{app}\estimator\estimating"; Flags: ignoreversion
Source: "estimator\estimating\tax_check_rules.py"; DestDir: "{app}\estimator\estimating"; Flags: ignoreversion
Source: "estimator\estimating\compliance_review.py"; DestDir: "{app}\estimator\estimating"; Flags: ignoreversion
Source: "estimator\estimating\bid_package.py"; DestDir: "{app}\estimator\estimating"; Flags: ignoreversion
Source: "estimator\estimating\spec_check.py"; DestDir: "{app}\estimator\estimating"; Flags: ignoreversion
Source: "estimator\estimating\validate.py"; DestDir: "{app}\estimator\estimating"; Flags: ignoreversion
Source: "estimator\estimating\zip_lookup.py"; DestDir: "{app}\estimator\estimating"; Flags: ignoreversion
Source: "estimator\estimating\inspection_refs.py"; DestDir: "{app}\estimator\estimating"; Flags: ignoreversion
Source: "estimator\exports.py"; DestDir: "{app}\estimator"; Flags: ignoreversion
Source: "estimator\integrations\__init__.py"; DestDir: "{app}\estimator\integrations"; Flags: ignoreversion
Source: "estimator\integrations\host.py"; DestDir: "{app}\estimator\integrations"; Flags: ignoreversion
Source: "estimator\learning\__init__.py"; DestDir: "{app}\estimator\learning"; Flags: ignoreversion
Source: "estimator\learning\history.py"; DestDir: "{app}\estimator\learning"; Flags: ignoreversion
Source: "estimator\mcp_tools\__init__.py"; DestDir: "{app}\estimator\mcp_tools"; Flags: ignoreversion
Source: "estimator\mcp_tools\est_tools.py"; DestDir: "{app}\estimator\mcp_tools"; Flags: ignoreversion
Source: "estimator\mobile\__init__.py"; DestDir: "{app}\estimator\mobile"; Flags: ignoreversion
Source: "estimator\mobile\queue.py"; DestDir: "{app}\estimator\mobile"; Flags: ignoreversion
Source: "estimator\mobile\view.py"; DestDir: "{app}\estimator\mobile"; Flags: ignoreversion
Source: "estimator\modules\__init__.py"; DestDir: "{app}\estimator\modules"; Flags: ignoreversion
Source: "estimator\modules\construction\concrete\manifest.yaml"; DestDir: "{app}\estimator\modules\construction\concrete"; Flags: ignoreversion
Source: "estimator\modules\construction\concrete\pricing_defaults.csv"; DestDir: "{app}\estimator\modules\construction\concrete"; Flags: ignoreversion
Source: "estimator\modules\construction\concrete\tests\golden.yaml"; DestDir: "{app}\estimator\modules\construction\concrete\tests"; Flags: ignoreversion
Source: "estimator\modules\construction\asphalt\manifest.yaml"; DestDir: "{app}\estimator\modules\construction\asphalt"; Flags: ignoreversion
Source: "estimator\modules\construction\asphalt\pricing_defaults.csv"; DestDir: "{app}\estimator\modules\construction\asphalt"; Flags: ignoreversion
Source: "estimator\modules\construction\asphalt\tests\golden.yaml"; DestDir: "{app}\estimator\modules\construction\asphalt\tests"; Flags: ignoreversion
Source: "estimator\modules\construction\excavation\manifest.yaml"; DestDir: "{app}\estimator\modules\construction\excavation"; Flags: ignoreversion
Source: "estimator\modules\construction\excavation\pricing_defaults.csv"; DestDir: "{app}\estimator\modules\construction\excavation"; Flags: ignoreversion
Source: "estimator\modules\construction\excavation\tests\golden.yaml"; DestDir: "{app}\estimator\modules\construction\excavation\tests"; Flags: ignoreversion
Source: "estimator\modules\construction\civil\manifest.yaml"; DestDir: "{app}\estimator\modules\construction\civil"; Flags: ignoreversion
Source: "estimator\modules\construction\civil\pricing_defaults.csv"; DestDir: "{app}\estimator\modules\construction\civil"; Flags: ignoreversion
Source: "estimator\modules\construction\civil\tests\golden.yaml"; DestDir: "{app}\estimator\modules\construction\civil\tests"; Flags: ignoreversion
Source: "estimator\modules\construction\steel\manifest.yaml"; DestDir: "{app}\estimator\modules\construction\steel"; Flags: ignoreversion
Source: "estimator\modules\construction\steel\pricing_defaults.csv"; DestDir: "{app}\estimator\modules\construction\steel"; Flags: ignoreversion
Source: "estimator\modules\construction\steel\tests\golden.yaml"; DestDir: "{app}\estimator\modules\construction\steel\tests"; Flags: ignoreversion
Source: "estimator\modules\construction\masonry\manifest.yaml"; DestDir: "{app}\estimator\modules\construction\masonry"; Flags: ignoreversion
Source: "estimator\modules\construction\masonry\pricing_defaults.csv"; DestDir: "{app}\estimator\modules\construction\masonry"; Flags: ignoreversion
Source: "estimator\modules\construction\masonry\tests\golden.yaml"; DestDir: "{app}\estimator\modules\construction\masonry\tests"; Flags: ignoreversion
Source: "estimator\modules\construction\demolition\manifest.yaml"; DestDir: "{app}\estimator\modules\construction\demolition"; Flags: ignoreversion
Source: "estimator\modules\construction\demolition\pricing_defaults.csv"; DestDir: "{app}\estimator\modules\construction\demolition"; Flags: ignoreversion
Source: "estimator\modules\construction\demolition\tests\golden.yaml"; DestDir: "{app}\estimator\modules\construction\demolition\tests"; Flags: ignoreversion
Source: "estimator\modules\construction\drywall\manifest.yaml"; DestDir: "{app}\estimator\modules\construction\drywall"; Flags: ignoreversion
Source: "estimator\modules\construction\drywall\pricing_defaults.csv"; DestDir: "{app}\estimator\modules\construction\drywall"; Flags: ignoreversion
Source: "estimator\modules\construction\drywall\tests\golden.yaml"; DestDir: "{app}\estimator\modules\construction\drywall\tests"; Flags: ignoreversion
Source: "estimator\modules\construction\electrical\manifest.yaml"; DestDir: "{app}\estimator\modules\construction\electrical"; Flags: ignoreversion
Source: "estimator\modules\construction\electrical\pricing_defaults.csv"; DestDir: "{app}\estimator\modules\construction\electrical"; Flags: ignoreversion
Source: "estimator\modules\construction\electrical\tests\golden.yaml"; DestDir: "{app}\estimator\modules\construction\electrical\tests"; Flags: ignoreversion
Source: "estimator\modules\construction\fencing\manifest.yaml"; DestDir: "{app}\estimator\modules\construction\fencing"; Flags: ignoreversion
Source: "estimator\modules\construction\fencing\pricing_defaults.csv"; DestDir: "{app}\estimator\modules\construction\fencing"; Flags: ignoreversion
Source: "estimator\modules\construction\fencing\tests\golden.yaml"; DestDir: "{app}\estimator\modules\construction\fencing\tests"; Flags: ignoreversion
Source: "estimator\modules\construction\flooring\manifest.yaml"; DestDir: "{app}\estimator\modules\construction\flooring"; Flags: ignoreversion
Source: "estimator\modules\construction\flooring\pricing_defaults.csv"; DestDir: "{app}\estimator\modules\construction\flooring"; Flags: ignoreversion
Source: "estimator\modules\construction\flooring\tests\golden.yaml"; DestDir: "{app}\estimator\modules\construction\flooring\tests"; Flags: ignoreversion
Source: "estimator\modules\construction\framing\manifest.yaml"; DestDir: "{app}\estimator\modules\construction\framing"; Flags: ignoreversion
Source: "estimator\modules\construction\framing\pricing_defaults.csv"; DestDir: "{app}\estimator\modules\construction\framing"; Flags: ignoreversion
Source: "estimator\modules\construction\framing\tests\golden.yaml"; DestDir: "{app}\estimator\modules\construction\framing\tests"; Flags: ignoreversion
Source: "estimator\modules\construction\garage_doors\manifest.yaml"; DestDir: "{app}\estimator\modules\construction\garage_doors"; Flags: ignoreversion
Source: "estimator\modules\construction\garage_doors\pricing_defaults.csv"; DestDir: "{app}\estimator\modules\construction\garage_doors"; Flags: ignoreversion
Source: "estimator\modules\construction\garage_doors\tests\golden.yaml"; DestDir: "{app}\estimator\modules\construction\garage_doors\tests"; Flags: ignoreversion
Source: "estimator\modules\construction\hvac\manifest.yaml"; DestDir: "{app}\estimator\modules\construction\hvac"; Flags: ignoreversion
Source: "estimator\modules\construction\hvac\pricing_defaults.csv"; DestDir: "{app}\estimator\modules\construction\hvac"; Flags: ignoreversion
Source: "estimator\modules\construction\hvac\tests\golden.yaml"; DestDir: "{app}\estimator\modules\construction\hvac\tests"; Flags: ignoreversion
Source: "estimator\modules\construction\insulation\manifest.yaml"; DestDir: "{app}\estimator\modules\construction\insulation"; Flags: ignoreversion
Source: "estimator\modules\construction\insulation\pricing_defaults.csv"; DestDir: "{app}\estimator\modules\construction\insulation"; Flags: ignoreversion
Source: "estimator\modules\construction\insulation\tests\golden.yaml"; DestDir: "{app}\estimator\modules\construction\insulation\tests"; Flags: ignoreversion
Source: "estimator\modules\construction\landscaping\manifest.yaml"; DestDir: "{app}\estimator\modules\construction\landscaping"; Flags: ignoreversion
Source: "estimator\modules\construction\landscaping\pricing_defaults.csv"; DestDir: "{app}\estimator\modules\construction\landscaping"; Flags: ignoreversion
Source: "estimator\modules\construction\landscaping\tests\golden.yaml"; DestDir: "{app}\estimator\modules\construction\landscaping\tests"; Flags: ignoreversion
Source: "estimator\modules\construction\painting\manifest.yaml"; DestDir: "{app}\estimator\modules\construction\painting"; Flags: ignoreversion
Source: "estimator\modules\construction\painting\pricing_defaults.csv"; DestDir: "{app}\estimator\modules\construction\painting"; Flags: ignoreversion
Source: "estimator\modules\construction\painting\tests\golden.yaml"; DestDir: "{app}\estimator\modules\construction\painting\tests"; Flags: ignoreversion
Source: "estimator\modules\construction\plumbing\manifest.yaml"; DestDir: "{app}\estimator\modules\construction\plumbing"; Flags: ignoreversion
Source: "estimator\modules\construction\plumbing\pricing_defaults.csv"; DestDir: "{app}\estimator\modules\construction\plumbing"; Flags: ignoreversion
Source: "estimator\modules\construction\plumbing\tests\golden.yaml"; DestDir: "{app}\estimator\modules\construction\plumbing\tests"; Flags: ignoreversion
Source: "estimator\modules\construction\roofing\manifest.yaml"; DestDir: "{app}\estimator\modules\construction\roofing"; Flags: ignoreversion
Source: "estimator\modules\construction\roofing\pricing_defaults.csv"; DestDir: "{app}\estimator\modules\construction\roofing"; Flags: ignoreversion
Source: "estimator\modules\construction\roofing\tests\golden.yaml"; DestDir: "{app}\estimator\modules\construction\roofing\tests"; Flags: ignoreversion
Source: "estimator\modules\construction\siding\manifest.yaml"; DestDir: "{app}\estimator\modules\construction\siding"; Flags: ignoreversion
Source: "estimator\modules\construction\siding\pricing_defaults.csv"; DestDir: "{app}\estimator\modules\construction\siding"; Flags: ignoreversion
Source: "estimator\modules\construction\siding\tests\golden.yaml"; DestDir: "{app}\estimator\modules\construction\siding\tests"; Flags: ignoreversion
Source: "estimator\modules\construction\windows_doors\manifest.yaml"; DestDir: "{app}\estimator\modules\construction\windows_doors"; Flags: ignoreversion
Source: "estimator\modules\construction\windows_doors\pricing_defaults.csv"; DestDir: "{app}\estimator\modules\construction\windows_doors"; Flags: ignoreversion
Source: "estimator\modules\construction\windows_doors\tests\golden.yaml"; DestDir: "{app}\estimator\modules\construction\windows_doors\tests"; Flags: ignoreversion
Source: "estimator\modules\construction\windows_doors\pictures\ishutter_bifold.svg"; DestDir: "{app}\estimator\modules\construction\windows_doors\pictures"; Flags: ignoreversion
Source: "estimator\modules\construction\windows_doors\pictures\ishutter_bypass.svg"; DestDir: "{app}\estimator\modules\construction\windows_doors\pictures"; Flags: ignoreversion
Source: "estimator\modules\construction\windows_doors\pictures\ishutter_cafe.svg"; DestDir: "{app}\estimator\modules\construction\windows_doors\pictures"; Flags: ignoreversion
Source: "estimator\modules\construction\windows_doors\pictures\ishutter_plantation.svg"; DestDir: "{app}\estimator\modules\construction\windows_doors\pictures"; Flags: ignoreversion
Source: "estimator\modules\construction\windows_doors\pictures\ishutter_specialty.svg"; DestDir: "{app}\estimator\modules\construction\windows_doors\pictures"; Flags: ignoreversion
Source: "estimator\modules\construction\windows_doors\pictures\ishutter_tier_on_tier.svg"; DestDir: "{app}\estimator\modules\construction\windows_doors\pictures"; Flags: ignoreversion
Source: "estimator\modules\construction\windows_doors\pictures\ishutter_traditional.svg"; DestDir: "{app}\estimator\modules\construction\windows_doors\pictures"; Flags: ignoreversion
Source: "estimator\modules\construction\windows_doors\pictures\shutter_accordion.svg"; DestDir: "{app}\estimator\modules\construction\windows_doors\pictures"; Flags: ignoreversion
Source: "estimator\modules\construction\windows_doors\pictures\shutter_bahama.svg"; DestDir: "{app}\estimator\modules\construction\windows_doors\pictures"; Flags: ignoreversion
Source: "estimator\modules\construction\windows_doors\pictures\shutter_colonial.svg"; DestDir: "{app}\estimator\modules\construction\windows_doors\pictures"; Flags: ignoreversion
Source: "estimator\modules\construction\windows_doors\pictures\shutter_roll_down.svg"; DestDir: "{app}\estimator\modules\construction\windows_doors\pictures"; Flags: ignoreversion
Source: "estimator\modules\construction\windows_doors\pictures\shutter_storm_panel.svg"; DestDir: "{app}\estimator\modules\construction\windows_doors\pictures"; Flags: ignoreversion
Source: "estimator\modules\construction\windows_doors\pictures\style_awning.svg"; DestDir: "{app}\estimator\modules\construction\windows_doors\pictures"; Flags: ignoreversion
Source: "estimator\modules\construction\windows_doors\pictures\style_casement.svg"; DestDir: "{app}\estimator\modules\construction\windows_doors\pictures"; Flags: ignoreversion
Source: "estimator\modules\construction\windows_doors\pictures\style_double_hung.svg"; DestDir: "{app}\estimator\modules\construction\windows_doors\pictures"; Flags: ignoreversion
Source: "estimator\modules\construction\windows_doors\pictures\style_entry_door.svg"; DestDir: "{app}\estimator\modules\construction\windows_doors\pictures"; Flags: ignoreversion
Source: "estimator\modules\construction\windows_doors\pictures\style_french_door.svg"; DestDir: "{app}\estimator\modules\construction\windows_doors\pictures"; Flags: ignoreversion
Source: "estimator\modules\construction\windows_doors\pictures\style_patio_slider.svg"; DestDir: "{app}\estimator\modules\construction\windows_doors\pictures"; Flags: ignoreversion
Source: "estimator\modules\construction\windows_doors\pictures\style_picture.svg"; DestDir: "{app}\estimator\modules\construction\windows_doors\pictures"; Flags: ignoreversion
Source: "estimator\modules\construction\windows_doors\pictures\style_quarter_round.svg"; DestDir: "{app}\estimator\modules\construction\windows_doors\pictures"; Flags: ignoreversion
Source: "estimator\modules\construction\windows_doors\pictures\style_half_round.svg"; DestDir: "{app}\estimator\modules\construction\windows_doors\pictures"; Flags: ignoreversion
Source: "estimator\modules\construction\windows_doors\pictures\style_eyebrow.svg"; DestDir: "{app}\estimator\modules\construction\windows_doors\pictures"; Flags: ignoreversion
Source: "estimator\modules\construction\windows_doors\pictures\style_arch_top.svg"; DestDir: "{app}\estimator\modules\construction\windows_doors\pictures"; Flags: ignoreversion
Source: "estimator\modules\construction\windows_doors\pictures\style_circle.svg"; DestDir: "{app}\estimator\modules\construction\windows_doors\pictures"; Flags: ignoreversion
Source: "estimator\modules\construction\windows_doors\pictures\style_octagon.svg"; DestDir: "{app}\estimator\modules\construction\windows_doors\pictures"; Flags: ignoreversion
Source: "estimator\modules\construction\windows_doors\pictures\style_trapezoid.svg"; DestDir: "{app}\estimator\modules\construction\windows_doors\pictures"; Flags: ignoreversion
Source: "estimator\modules\construction\windows_doors\pictures\style_triangle.svg"; DestDir: "{app}\estimator\modules\construction\windows_doors\pictures"; Flags: ignoreversion
; 2026-12-01 (David): door order drawings - swing / handing and glass pattern
Source: "estimator\modules\construction\windows_doors\pictures\swing_left_out.svg"; DestDir: "{app}\estimator\modules\construction\windows_doors\pictures"; Flags: ignoreversion
Source: "estimator\modules\construction\windows_doors\pictures\swing_right_out.svg"; DestDir: "{app}\estimator\modules\construction\windows_doors\pictures"; Flags: ignoreversion
Source: "estimator\modules\construction\windows_doors\pictures\swing_left_in.svg"; DestDir: "{app}\estimator\modules\construction\windows_doors\pictures"; Flags: ignoreversion
Source: "estimator\modules\construction\windows_doors\pictures\swing_right_in.svg"; DestDir: "{app}\estimator\modules\construction\windows_doors\pictures"; Flags: ignoreversion
Source: "estimator\modules\construction\windows_doors\pictures\swing_slide_left.svg"; DestDir: "{app}\estimator\modules\construction\windows_doors\pictures"; Flags: ignoreversion
Source: "estimator\modules\construction\windows_doors\pictures\swing_slide_right.svg"; DestDir: "{app}\estimator\modules\construction\windows_doors\pictures"; Flags: ignoreversion
Source: "estimator\modules\construction\windows_doors\pictures\lites_full.svg"; DestDir: "{app}\estimator\modules\construction\windows_doors\pictures"; Flags: ignoreversion
Source: "estimator\modules\construction\windows_doors\pictures\lites_10.svg"; DestDir: "{app}\estimator\modules\construction\windows_doors\pictures"; Flags: ignoreversion
Source: "estimator\modules\construction\windows_doors\pictures\lites_15.svg"; DestDir: "{app}\estimator\modules\construction\windows_doors\pictures"; Flags: ignoreversion
Source: "estimator\modules\construction\windows_doors\pictures\lites_blinds.svg"; DestDir: "{app}\estimator\modules\construction\windows_doors\pictures"; Flags: ignoreversion
Source: "estimator\modules\construction\windows_doors\pictures\lites_half.svg"; DestDir: "{app}\estimator\modules\construction\windows_doors\pictures"; Flags: ignoreversion
Source: "estimator\modules\construction\windows_doors\pictures\lites_solid.svg"; DestDir: "{app}\estimator\modules\construction\windows_doors\pictures"; Flags: ignoreversion
; 2026-12-01 (David): window blinds and shades
Source: "estimator\modules\construction\windows_doors\pictures\blinds_mini.svg"; DestDir: "{app}\estimator\modules\construction\windows_doors\pictures"; Flags: ignoreversion
Source: "estimator\modules\construction\windows_doors\pictures\blinds_faux.svg"; DestDir: "{app}\estimator\modules\construction\windows_doors\pictures"; Flags: ignoreversion
Source: "estimator\modules\construction\windows_doors\pictures\blinds_wood.svg"; DestDir: "{app}\estimator\modules\construction\windows_doors\pictures"; Flags: ignoreversion
Source: "estimator\modules\construction\windows_doors\pictures\blinds_vertical.svg"; DestDir: "{app}\estimator\modules\construction\windows_doors\pictures"; Flags: ignoreversion
Source: "estimator\modules\construction\windows_doors\pictures\blinds_cellular.svg"; DestDir: "{app}\estimator\modules\construction\windows_doors\pictures"; Flags: ignoreversion
Source: "estimator\modules\construction\windows_doors\pictures\blinds_roller.svg"; DestDir: "{app}\estimator\modules\construction\windows_doors\pictures"; Flags: ignoreversion
Source: "estimator\modules\construction\windows_doors\pictures\style_single_hung.svg"; DestDir: "{app}\estimator\modules\construction\windows_doors\pictures"; Flags: ignoreversion
Source: "estimator\modules\construction\windows_doors\pictures\style_slider.svg"; DestDir: "{app}\estimator\modules\construction\windows_doors\pictures"; Flags: ignoreversion
Source: "estimator\modules\registry.py"; DestDir: "{app}\estimator\modules"; Flags: ignoreversion
Source: "estimator\modules\services\car_detailing\manifest.yaml"; DestDir: "{app}\estimator\modules\services\car_detailing"; Flags: ignoreversion
Source: "estimator\modules\services\car_detailing\pricing_defaults.csv"; DestDir: "{app}\estimator\modules\services\car_detailing"; Flags: ignoreversion
Source: "estimator\modules\services\car_detailing\tests\golden.yaml"; DestDir: "{app}\estimator\modules\services\car_detailing\tests"; Flags: ignoreversion
Source: "estimator\modules\services\carpet_cleaning\manifest.yaml"; DestDir: "{app}\estimator\modules\services\carpet_cleaning"; Flags: ignoreversion
Source: "estimator\modules\services\carpet_cleaning\pricing_defaults.csv"; DestDir: "{app}\estimator\modules\services\carpet_cleaning"; Flags: ignoreversion
Source: "estimator\modules\services\carpet_cleaning\tests\golden.yaml"; DestDir: "{app}\estimator\modules\services\carpet_cleaning\tests"; Flags: ignoreversion
Source: "estimator\modules\services\generic_service\manifest.yaml"; DestDir: "{app}\estimator\modules\services\generic_service"; Flags: ignoreversion
Source: "estimator\modules\services\generic_service\pricing_defaults.csv"; DestDir: "{app}\estimator\modules\services\generic_service"; Flags: ignoreversion
Source: "estimator\modules\services\generic_service\tests\golden.yaml"; DestDir: "{app}\estimator\modules\services\generic_service\tests"; Flags: ignoreversion
Source: "estimator\modules\services\house_cleaning\manifest.yaml"; DestDir: "{app}\estimator\modules\services\house_cleaning"; Flags: ignoreversion
Source: "estimator\modules\services\house_cleaning\pricing_defaults.csv"; DestDir: "{app}\estimator\modules\services\house_cleaning"; Flags: ignoreversion
Source: "estimator\modules\services\house_cleaning\tests\golden.yaml"; DestDir: "{app}\estimator\modules\services\house_cleaning\tests"; Flags: ignoreversion
Source: "estimator\modules\services\junk_removal\manifest.yaml"; DestDir: "{app}\estimator\modules\services\junk_removal"; Flags: ignoreversion
Source: "estimator\modules\services\junk_removal\pricing_defaults.csv"; DestDir: "{app}\estimator\modules\services\junk_removal"; Flags: ignoreversion
Source: "estimator\modules\services\junk_removal\tests\golden.yaml"; DestDir: "{app}\estimator\modules\services\junk_removal\tests"; Flags: ignoreversion
Source: "estimator\modules\services\landscaping_maintenance\manifest.yaml"; DestDir: "{app}\estimator\modules\services\landscaping_maintenance"; Flags: ignoreversion
Source: "estimator\modules\services\landscaping_maintenance\pricing_defaults.csv"; DestDir: "{app}\estimator\modules\services\landscaping_maintenance"; Flags: ignoreversion
Source: "estimator\modules\services\landscaping_maintenance\tests\golden.yaml"; DestDir: "{app}\estimator\modules\services\landscaping_maintenance\tests"; Flags: ignoreversion
Source: "estimator\modules\services\pest_control\manifest.yaml"; DestDir: "{app}\estimator\modules\services\pest_control"; Flags: ignoreversion
Source: "estimator\modules\services\pest_control\pricing_defaults.csv"; DestDir: "{app}\estimator\modules\services\pest_control"; Flags: ignoreversion
Source: "estimator\modules\services\pest_control\tests\golden.yaml"; DestDir: "{app}\estimator\modules\services\pest_control\tests"; Flags: ignoreversion
Source: "estimator\modules\services\pool_service\manifest.yaml"; DestDir: "{app}\estimator\modules\services\pool_service"; Flags: ignoreversion
Source: "estimator\modules\services\pool_service\pricing_defaults.csv"; DestDir: "{app}\estimator\modules\services\pool_service"; Flags: ignoreversion
Source: "estimator\modules\services\pool_service\tests\golden.yaml"; DestDir: "{app}\estimator\modules\services\pool_service\tests"; Flags: ignoreversion
Source: "estimator\modules\services\pressure_washing\manifest.yaml"; DestDir: "{app}\estimator\modules\services\pressure_washing"; Flags: ignoreversion
Source: "estimator\modules\services\pressure_washing\pricing_defaults.csv"; DestDir: "{app}\estimator\modules\services\pressure_washing"; Flags: ignoreversion
Source: "estimator\modules\services\pressure_washing\tests\golden.yaml"; DestDir: "{app}\estimator\modules\services\pressure_washing\tests"; Flags: ignoreversion
Source: "estimator\modules\services\window_cleaning\manifest.yaml"; DestDir: "{app}\estimator\modules\services\window_cleaning"; Flags: ignoreversion
Source: "estimator\modules\services\window_cleaning\pricing_defaults.csv"; DestDir: "{app}\estimator\modules\services\window_cleaning"; Flags: ignoreversion
Source: "estimator\modules\services\window_cleaning\tests\golden.yaml"; DestDir: "{app}\estimator\modules\services\window_cleaning\tests"; Flags: ignoreversion
Source: "estimator\plan_engine\__init__.py"; DestDir: "{app}\estimator\plan_engine"; Flags: ignoreversion
Source: "estimator\plan_engine\dimensions.py"; DestDir: "{app}\estimator\plan_engine"; Flags: ignoreversion
Source: "estimator\plan_engine\dxf_reader.py"; DestDir: "{app}\estimator\plan_engine"; Flags: ignoreversion
Source: "estimator\plan_engine\elevations.py"; DestDir: "{app}\estimator\plan_engine"; Flags: ignoreversion
Source: "estimator\plan_engine\images.py"; DestDir: "{app}\estimator\plan_engine"; Flags: ignoreversion
Source: "estimator\plan_engine\layers.py"; DestDir: "{app}\estimator\plan_engine"; Flags: ignoreversion
Source: "estimator\plan_engine\legends.py"; DestDir: "{app}\estimator\plan_engine"; Flags: ignoreversion
Source: "estimator\plan_engine\ocr.py"; DestDir: "{app}\estimator\plan_engine"; Flags: ignoreversion
Source: "estimator\plan_engine\pdf_objects.py"; DestDir: "{app}\estimator\plan_engine"; Flags: ignoreversion
Source: "estimator\plan_engine\pdf_pages.py"; DestDir: "{app}\estimator\plan_engine"; Flags: ignoreversion
Source: "estimator\plan_engine\corner.py"; DestDir: "{app}\estimator\plan_engine"; Flags: ignoreversion
Source: "estimator\plan_engine\scale_text.py"; DestDir: "{app}\estimator\plan_engine"; Flags: ignoreversion
Source: "estimator\plan_engine\pipe_notes.py"; DestDir: "{app}\estimator\plan_engine"; Flags: ignoreversion
Source: "estimator\plan_engine\structure_notes.py"; DestDir: "{app}\estimator\plan_engine"; Flags: ignoreversion
Source: "estimator\plan_engine\schedules.py"; DestDir: "{app}\estimator\plan_engine"; Flags: ignoreversion
Source: "estimator\plan_engine\roof.py"; DestDir: "{app}\estimator\plan_engine"; Flags: ignoreversion
Source: "estimator\plan_engine\site.py"; DestDir: "{app}\estimator\plan_engine"; Flags: ignoreversion
Source: "estimator\plan_engine\raster.py"; DestDir: "{app}\estimator\plan_engine"; Flags: ignoreversion
Source: "estimator\plan_engine\dwg.py"; DestDir: "{app}\estimator\plan_engine"; Flags: ignoreversion
Source: "estimator\plan_engine\symbol_library.py"; DestDir: "{app}\estimator\plan_engine"; Flags: ignoreversion
Source: "estimator\plan_engine\symbols.py"; DestDir: "{app}\estimator\plan_engine"; Flags: ignoreversion
Source: "estimator\plan_engine\tags.py"; DestDir: "{app}\estimator\plan_engine"; Flags: ignoreversion
Source: "estimator\plan_engine\tiles.py"; DestDir: "{app}\estimator\plan_engine"; Flags: ignoreversion
Source: "estimator\plan_engine\titleblock.py"; DestDir: "{app}\estimator\plan_engine"; Flags: ignoreversion
Source: "estimator\plan_engine\vectors.py"; DestDir: "{app}\estimator\plan_engine"; Flags: ignoreversion
Source: "estimator\plan_engine\viewports.py"; DestDir: "{app}\estimator\plan_engine"; Flags: ignoreversion
Source: "estimator\practice.py"; DestDir: "{app}\estimator"; Flags: ignoreversion
Source: "estimator\project_sync.py"; DestDir: "{app}\estimator"; Flags: ignoreversion
Source: "estimator\pricing\__init__.py"; DestDir: "{app}\estimator\pricing"; Flags: ignoreversion
Source: "estimator\pricing\importer.py"; DestDir: "{app}\estimator\pricing"; Flags: ignoreversion
Source: "estimator\pricing\price_book.py"; DestDir: "{app}\estimator\pricing"; Flags: ignoreversion
Source: "estimator\pricing\pictures.py"; DestDir: "{app}\estimator\pricing"; Flags: ignoreversion
Source: "estimator\pricing\stack.py"; DestDir: "{app}\estimator\pricing"; Flags: ignoreversion
Source: "estimator\runner\__init__.py"; DestDir: "{app}\estimator\runner"; Flags: ignoreversion
Source: "estimator\runner\runner.py"; DestDir: "{app}\estimator\runner"; Flags: ignoreversion
Source: "estimator\symbols\__init__.py"; DestDir: "{app}\estimator\symbols"; Flags: ignoreversion
Source: "estimator\symbols\library.py"; DestDir: "{app}\estimator\symbols"; Flags: ignoreversion
Source: "estimator\symbols\results.py"; DestDir: "{app}\estimator\symbols"; Flags: ignoreversion
Source: "estimator\symbols\review.py"; DestDir: "{app}\estimator\symbols"; Flags: ignoreversion
Source: "estimator\symbols\service.py"; DestDir: "{app}\estimator\symbols"; Flags: ignoreversion
Source: "estimator\takeoff\__init__.py"; DestDir: "{app}\estimator\takeoff"; Flags: ignoreversion
Source: "estimator\takeoff\auto_calibrate.py"; DestDir: "{app}\estimator\takeoff"; Flags: ignoreversion
Source: "estimator\takeoff\find_views.py"; DestDir: "{app}\estimator\takeoff"; Flags: ignoreversion
Source: "estimator\takeoff\trade_board.py"; DestDir: "{app}\estimator\takeoff"; Flags: ignoreversion
Source: "estimator\takeoff\from_plans.py"; DestDir: "{app}\estimator\takeoff"; Flags: ignoreversion
Source: "estimator\takeoff\llm_electrical.py"; DestDir: "{app}\estimator\takeoff"; Flags: ignoreversion
Source: "estimator\takeoff\wiring.py"; DestDir: "{app}\estimator\takeoff"; Flags: ignoreversion
Source: "estimator\takeoff\wiring_schematic.py"; DestDir: "{app}\estimator\takeoff"; Flags: ignoreversion
Source: "estimator\takeoff\wiring_svg.py"; DestDir: "{app}\estimator\takeoff"; Flags: ignoreversion
Source: "estimator\design\__init__.py"; DestDir: "{app}\estimator\design"; Flags: ignoreversion
Source: "estimator\design\building.py"; DestDir: "{app}\estimator\design"; Flags: ignoreversion
Source: "estimator\design\describe.py"; DestDir: "{app}\estimator\design"; Flags: ignoreversion
Source: "estimator\design\draw_electrical.py"; DestDir: "{app}\estimator\design"; Flags: ignoreversion
Source: "estimator\design\draw_plans.py"; DestDir: "{app}\estimator\design"; Flags: ignoreversion
Source: "estimator\design\electrical.py"; DestDir: "{app}\estimator\design"; Flags: ignoreversion
Source: "estimator\design\reference.py"; DestDir: "{app}\estimator\design"; Flags: ignoreversion
Source: "estimator\design\runs.py"; DestDir: "{app}\estimator\design"; Flags: ignoreversion
Source: "estimator\design\trade_answers.py"; DestDir: "{app}\estimator\design"; Flags: ignoreversion
Source: "estimator\takeoff\wiring_run.py"; DestDir: "{app}\estimator\takeoff"; Flags: ignoreversion
Source: "estimator\takeoff\conduit.py"; DestDir: "{app}\estimator\takeoff"; Flags: ignoreversion
Source: "estimator\takeoff\audit.py"; DestDir: "{app}\estimator\takeoff"; Flags: ignoreversion
Source: "estimator\takeoff\llm_demolition.py"; DestDir: "{app}\estimator\takeoff"; Flags: ignoreversion
Source: "estimator\takeoff\llm_drywall.py"; DestDir: "{app}\estimator\takeoff"; Flags: ignoreversion
Source: "estimator\takeoff\llm_fencing.py"; DestDir: "{app}\estimator\takeoff"; Flags: ignoreversion
Source: "estimator\takeoff\llm_civil.py"; DestDir: "{app}\estimator\takeoff"; Flags: ignoreversion
Source: "estimator\takeoff\llm_flooring.py"; DestDir: "{app}\estimator\takeoff"; Flags: ignoreversion
Source: "estimator\takeoff\llm_framing.py"; DestDir: "{app}\estimator\takeoff"; Flags: ignoreversion
Source: "estimator\takeoff\llm_hvac.py"; DestDir: "{app}\estimator\takeoff"; Flags: ignoreversion
Source: "estimator\takeoff\llm_insulation.py"; DestDir: "{app}\estimator\takeoff"; Flags: ignoreversion
Source: "estimator\takeoff\llm_landscaping.py"; DestDir: "{app}\estimator\takeoff"; Flags: ignoreversion
Source: "estimator\takeoff\llm_painting.py"; DestDir: "{app}\estimator\takeoff"; Flags: ignoreversion
Source: "estimator\takeoff\llm_plumbing.py"; DestDir: "{app}\estimator\takeoff"; Flags: ignoreversion
Source: "estimator\takeoff\llm_quantities.py"; DestDir: "{app}\estimator\takeoff"; Flags: ignoreversion
Source: "estimator\takeoff\llm_roofing.py"; DestDir: "{app}\estimator\takeoff"; Flags: ignoreversion
Source: "estimator\takeoff\llm_siding.py"; DestDir: "{app}\estimator\takeoff"; Flags: ignoreversion
Source: "estimator\takeoff\llm_masonry.py"; DestDir: "{app}\estimator\takeoff"; Flags: ignoreversion
Source: "estimator\takeoff\llm_asphalt.py"; DestDir: "{app}\estimator\takeoff"; Flags: ignoreversion
Source: "estimator\takeoff\llm_excavation.py"; DestDir: "{app}\estimator\takeoff"; Flags: ignoreversion
Source: "estimator\takeoff\llm_steel.py"; DestDir: "{app}\estimator\takeoff"; Flags: ignoreversion
Source: "estimator\takeoff\llm_windows_doors.py"; DestDir: "{app}\estimator\takeoff"; Flags: ignoreversion
Source: "estimator\takeoff\llm_takeoff.py"; DestDir: "{app}\estimator\takeoff"; Flags: ignoreversion
Source: "estimator\takeoff\footer_section.py"; DestDir: "{app}\estimator\takeoff"; Flags: ignoreversion
Source: "estimator\takeoff\takeoff_shapes.py"; DestDir: "{app}\estimator\takeoff"; Flags: ignoreversion
Source: "estimator\takeoff\measurements.py"; DestDir: "{app}\estimator\takeoff"; Flags: ignoreversion
Source: "estimator\takeoff\plan_delete.py"; DestDir: "{app}\estimator\takeoff"; Flags: ignoreversion
Source: "estimator\takeoff\reviews.py"; DestDir: "{app}\estimator\takeoff"; Flags: ignoreversion
Source: "estimator\takeoff\sheet_trades.py"; DestDir: "{app}\estimator\takeoff"; Flags: ignoreversion
Source: "estimator\takeoff\slab_find.py"; DestDir: "{app}\estimator\takeoff"; Flags: ignoreversion
Source: "estimator\takeoff\takeoff_import.py"; DestDir: "{app}\estimator\takeoff"; Flags: ignoreversion
Source: "estimator\takeoff\takeoff_report.py"; DestDir: "{app}\estimator\takeoff"; Flags: ignoreversion
Source: "estimator\takeoff\marked_sheets.py"; DestDir: "{app}\estimator\takeoff"; Flags: ignoreversion
Source: "estimator\takeoff\takeoff_checks.py"; DestDir: "{app}\estimator\takeoff"; Flags: ignoreversion
Source: "estimator\team.py"; DestDir: "{app}\estimator"; Flags: ignoreversion
Source: "estimator\collab.py"; DestDir: "{app}\estimator"; Flags: ignoreversion
Source: "estimator\ui\__init__.py"; DestDir: "{app}\estimator\ui"; Flags: ignoreversion
Source: "estimator\ui\agents_flow.py"; DestDir: "{app}\estimator\ui"; Flags: ignoreversion
Source: "estimator\ui\gui_tab.py"; DestDir: "{app}\estimator\ui"; Flags: ignoreversion
Source: "estimator\ui\help\__init__.py"; DestDir: "{app}\estimator\ui\help"; Flags: ignoreversion
Source: "estimator\ui\help\guides\check_an_estimate_against_the_plans.md"; DestDir: "{app}\estimator\ui\help\guides"; Flags: ignoreversion
Source: "estimator\ui\help\guides\check_symbol_counts.md"; DestDir: "{app}\estimator\ui\help\guides"; Flags: ignoreversion
Source: "estimator\ui\help\guides\count_symbols_from_the_legend.md"; DestDir: "{app}\estimator\ui\help\guides"; Flags: ignoreversion
Source: "estimator\ui\help\guides\manage_the_symbol_library.md"; DestDir: "{app}\estimator\ui\help\guides"; Flags: ignoreversion
Source: "estimator\ui\help\guides\manage_trade_agents.md"; DestDir: "{app}\estimator\ui\help\guides"; Flags: ignoreversion
Source: "estimator\ui\help\guides\work_on_an_estimate.md"; DestDir: "{app}\estimator\ui\help\guides"; Flags: ignoreversion
Source: "estimator\ui\help\guides\measure_and_approve_on_the_plans.md"; DestDir: "{app}\estimator\ui\help\guides"; Flags: ignoreversion
Source: "estimator\ui\help\guides\plan_quantities.md"; DestDir: "{app}\estimator\ui\help\guides"; Flags: ignoreversion
Source: "estimator\ui\help\guides\quote_a_service_job.md"; DestDir: "{app}\estimator\ui\help\guides"; Flags: ignoreversion
Source: "estimator\ui\help\guides\review_on_phone.md"; DestDir: "{app}\estimator\ui\help\guides"; Flags: ignoreversion
Source: "estimator\ui\help\guides\run_the_wiring.md"; DestDir: "{app}\estimator\ui\help\guides"; Flags: ignoreversion
Source: "estimator\ui\help\guides\design_with_ai.md"; DestDir: "{app}\estimator\ui\help\guides"; Flags: ignoreversion
Source: "estimator\ui\help\guides\send_and_follow_up_a_quote.md"; DestDir: "{app}\estimator\ui\help\guides"; Flags: ignoreversion
Source: "estimator\ui\help\guides\set_up_your_price_book.md"; DestDir: "{app}\estimator\ui\help\guides"; Flags: ignoreversion
Source: "estimator\ui\help\guides\start_with_the_director.md"; DestDir: "{app}\estimator\ui\help\guides"; Flags: ignoreversion
Source: "estimator\ui\help\guides\turn_a_won_quote_into_a_job.md"; DestDir: "{app}\estimator\ui\help\guides"; Flags: ignoreversion
Source: "estimator\ui\help\guides\upload_plans_and_check_the_scale.md"; DestDir: "{app}\estimator\ui\help\guides"; Flags: ignoreversion
Source: "estimator\ui\help\guides\use_the_jobs_board.md"; DestDir: "{app}\estimator\ui\help\guides"; Flags: ignoreversion
Source: "estimator\ui\help\guides\use_reports.md"; DestDir: "{app}\estimator\ui\help\guides"; Flags: ignoreversion
Source: "estimator\ui\help\guides\compare_plan_revisions.md"; DestDir: "{app}\estimator\ui\help\guides"; Flags: ignoreversion
Source: "estimator\ui\help\guides\change_your_settings.md"; DestDir: "{app}\estimator\ui\help\guides"; Flags: ignoreversion
Source: "estimator\ui\help\guides\manage_your_projects.md"; DestDir: "{app}\estimator\ui\help\guides"; Flags: ignoreversion
Source: "estimator\ui\help\guides\use_the_dashboard.md"; DestDir: "{app}\estimator\ui\help\guides"; Flags: ignoreversion
Source: "estimator\ui\model.py"; DestDir: "{app}\estimator\ui"; Flags: ignoreversion
Source: "estimator\ui\setup_flow.py"; DestDir: "{app}\estimator\ui"; Flags: ignoreversion
Source: "estimator\ui\web\app.css"; DestDir: "{app}\estimator\ui\web"; Flags: ignoreversion
Source: "estimator\ui\web\app.js"; DestDir: "{app}\estimator\ui\web"; Flags: ignoreversion
Source: "estimator\ui\web\ruler.js"; DestDir: "{app}\estimator\ui\web"; Flags: ignoreversion
Source: "estimator\ui\web\estimates.js"; DestDir: "{app}\estimator\ui\web"; Flags: ignoreversion
Source: "estimator\ui\web\manifest.json"; DestDir: "{app}\estimator\ui\web"; Flags: ignoreversion
Source: "estimator\ui\web\icon-192.png"; DestDir: "{app}\estimator\ui\web"; Flags: ignoreversion
Source: "estimator\ui\web\icon-512.png"; DestDir: "{app}\estimator\ui\web"; Flags: ignoreversion
Source: "estimator\ui\web\index.html"; DestDir: "{app}\estimator\ui\web"; Flags: ignoreversion
Source: "estimator\ui\web\mobile.js"; DestDir: "{app}\estimator\ui\web"; Flags: ignoreversion
Source: "estimator\ui\web\quantities.js"; DestDir: "{app}\estimator\ui\web"; Flags: ignoreversion
Source: "estimator\ui\web\reports.js"; DestDir: "{app}\estimator\ui\web"; Flags: ignoreversion
Source: "estimator\ui\web\settings.js"; DestDir: "{app}\estimator\ui\web"; Flags: ignoreversion
Source: "estimator\ui\web\bid_packages.js"; DestDir: "{app}\estimator\ui\web"; Flags: ignoreversion
Source: "estimator\ui\web\spec_check.js"; DestDir: "{app}\estimator\ui\web"; Flags: ignoreversion
Source: "estimator\ui\web\workspace.js"; DestDir: "{app}\estimator\ui\web"; Flags: ignoreversion
Source: "estimator\ui\web\job_pictures.js"; DestDir: "{app}\estimator\ui\web"; Flags: ignoreversion
Source: "estimator\ui\web\picture_viewer.js"; DestDir: "{app}\estimator\ui\web"; Flags: ignoreversion
Source: "estimator\ui\web\tour.js"; DestDir: "{app}\estimator\ui\web"; Flags: ignoreversion
Source: "estimator\ui\web\review.js"; DestDir: "{app}\estimator\ui\web"; Flags: ignoreversion
Source: "estimator\ui\web\verify.js"; DestDir: "{app}\estimator\ui\web"; Flags: ignoreversion
Source: "estimator\ui\web\symbol_art.js"; DestDir: "{app}\estimator\ui\web"; Flags: ignoreversion

; --- v9.6.0 Service Desk (2026-10-27) ---
; desk_*.py : the ticket system (rules, database, per-ticket folders, attachments,
;             tools, /desk-api, customer portal, inbound SMS/email, SLA, routing,
;             reports, export/import, backup, scheduler, AI assist, web push) and,
;             since v9.6.1, the four AI agents on the shared engine (desk_agent.py,
;             desk_agent_providers.py, desk_agent_settings.py, desk_agent_evidence.py,
;             desk_gui_agent.py): Service Desk + Booking, the Jobs agent
;             (desk_jobs_agent.py, desk_agent_store.py) and the HR agent
;             (desk_hr_agent.py, desk_agent_hr_store.py). The wildcard ships them all.
;             2026-11-27 phone assistant (Twilio voice): desk_voice.py, desk_voice_ai.py,
;             desk_voice_http.py, desk_voice_quote.py, desk_voice_relay.py,
;             desk_voice_settings.py, desk_voice_store.py, desk_voicemail.py and
;             desk_transcribe.py (local Whisper via faster-whisper) — also by the wildcard.
;             2026-12-03 Twilio setup wizard: desk_twilio_api.py, desk_twilio_wizard.py,
;             desk_twilio_fake.py (practice mode) and desk_gui_twilio_wizard.py — also by the wildcard.
; desk\     : the Service Desk app (/desk/) and the customer request / status
;             page (/support/). Required by ai_prowler_mcp.py once Service Desk
;             is switched on in Settings -> MCP Tool Configuration.
Source: "desk_*.py"; DestDir: "{app}"; Flags: ignoreversion
; service_link.py (2026-10-29): the "request service" link on invoices and receipts
; (email_invoice / email_receipt / text_invoice / text_receipt import it).
Source: "service_link.py"; DestDir: "{app}"; Flags: ignoreversion
Source: "package_check.py"; DestDir: "{app}"; Flags: ignoreversion
; booking_*.py (2026-10-30, booking-spec.md): service booking — the availability engine
; (booking_slots.py) and its Jobs-database layer (booking_db.py).
Source: "booking_slots.py"; DestDir: "{app}"; Flags: ignoreversion
Source: "booking_db.py"; DestDir: "{app}"; Flags: ignoreversion
Source: "booking_flow.py"; DestDir: "{app}"; Flags: ignoreversion
Source: "booking_calendar.py"; DestDir: "{app}"; Flags: ignoreversion
Source: "booking_followup.py"; DestDir: "{app}"; Flags: ignoreversion
Source: "desk\index.html"; DestDir: "{app}\desk"; Flags: ignoreversion
Source: "desk\support.html"; DestDir: "{app}\desk"; Flags: ignoreversion
Source: "desk\manifest.json"; DestDir: "{app}\desk"; Flags: ignoreversion
Source: "desk\sw.js"; DestDir: "{app}\desk"; Flags: ignoreversion
Source: "desk\icon-192.png"; DestDir: "{app}\desk"; Flags: ignoreversion
Source: "desk\icon-512.png"; DestDir: "{app}\desk"; Flags: ignoreversion

; --- v8.0.0 Analysis Tasks & Scheduling ---
; custom_tasks_manager.py  : My Custom Analyses CRUD, scheduling, due-date logic,
;                            and schedule advancement. Required by ai_prowler_mcp.py
;                            (get_pending_analysis_tasks, complete_analysis_task)
;                            and by rag_gui.py (Custom Analyses tab, DEFAULT_REPORT_FOLDER).
Source: "custom_tasks_manager.py"; DestDir: "{app}"; Flags: ignoreversion

; --- v8.0.0 Proactive Alerts Scheduler ---
; scheduler_jobs.py   : Six proactive alert job functions (morning briefing,
;                       overdue invoice alert, due analysis tasks, SMS reply
;                       monitor, weather watch, end-of-day summary).
;                       Calls AI-Prowler tool functions directly — no API cost.
; scheduler_engine.py : Background daemon thread, config load/save, scheduling
;                       logic, last-run tracking, email delivery via send_alert().
;                       Config stored at: %USERPROFILE%\.ai-prowler\scheduler_config.json
;                       Log stored at:    %USERPROFILE%\.ai-prowler\scheduler_log.txt
;                       Personal mode only — server mode GUI guard prevents loading.
Source: "scheduler_jobs.py"; DestDir: "{app}"; Flags: ignoreversion
Source: "scheduler_engine.py"; DestDir: "{app}"; Flags: ignoreversion
; task_queue_automation.py + task_queue_gui.py — the Autonomous AI Task Queue
; (Search tab). 2026-11-01: API keys only — runs the queued analysis tasks on
; the Agent API Key, scheduled by AI-Prowler itself (no Claude CLI, no Windows
; Scheduled Task). See task_queue_automation.py's module docstring.
Source: "task_queue_automation.py"; DestDir: "{app}"; Flags: ignoreversion
Source: "task_queue_gui.py"; DestDir: "{app}"; Flags: ignoreversion
; v8.1.14: .claude\ ships to {%USERPROFILE}\.ai-prowler\.claude, NOT
; {app}\.claude. It used to go to {app} (this app's own code directory),
; which matches where the wrapper .bat's `cd` needed to point at the time
; (v8.1.10) — but {app} can be a Program-Files-class location requiring
; admin elevation to write to, which then silently broke a LATER fix: the
; audit-log hook's self-heal (task_queue_automation.py's
; _ensure_hook_uses_absolute_python(), which runs as the normal
; non-elevated AI-Prowler process and therefore could never actually write
; there). {%USERPROFILE}\.ai-prowler is where every other piece of
; AI-Prowler's own state already lives (config/tokens/logs/generated MCP
; config) — fully non-elevated and writable by the same user account that
; runs both the GUI and the Scheduled Task — and is exactly where
; build_wrapper_script_content() now `cd`s. See that function's docstring
; for the complete before/after history.
Source: ".claude\settings.json"; DestDir: "{%USERPROFILE}\.ai-prowler\.claude"; Flags: ignoreversion
Source: ".claude\hooks\log_tool_call.py"; DestDir: "{%USERPROFILE}\.ai-prowler\.claude\hooks"; Flags: ignoreversion
Source: ".claude\skills\ai-prowler-tasks\SKILL.md"; DestDir: "{%USERPROFILE}\.ai-prowler\.claude\skills\ai-prowler-tasks"; Flags: ignoreversion

; --- Full Python installer bundled into {app} so Exec() can find it ---
Source: "python-3.11.8-amd64.exe"; DestDir: "{app}"; Flags: ignoreversion
; NOTE: Ollama is downloaded from the internet at install time, not bundled here

; --- Small Business Job Tracker — no template spreadsheet shipped ---
; No production install ever had AI-Prowler_Job_Tracker.xlsx deployed as
; live data, so there is nothing to preserve in place and no [Files] entry
; is needed here. The live job-tracker store is the SQLite database
; ai_prowler_jobs.db, created by the app itself at runtime (not shipped),
; anchored to this same Documents\AI-Prowler folder by the
; default_spreadsheet_path config key — see InstallJobTrackerSpreadsheet.

; --- User Guide — copied to Documents\AI-Prowler so it can be indexed ---
; ignoreversion: always update the guide on reinstall (it's our content, not user data).
; uninsneveruninstall: keep it after uninstall — the user may have bookmarked it.
; The installer also seeds ~/.rag_auto_update_dirs.json to track this file
; automatically, so Claude can answer questions about AI-Prowler out of the box.
Source: "COMPLETE_USER_GUIDE.md"; DestDir: "{%USERPROFILE}\Documents\AI-Prowler"; \
  Flags: ignoreversion uninsneveruninstall

[Icons]
Name: "{commonprograms}\AI-Prowler"; Filename: "{app}\RAG_RUN.bat"; IconFilename: "{app}\rag_icon.ico"
Name: "{commondesktop}\AI-Prowler"; Filename: "{app}\RAG_RUN.bat"; IconFilename: "{app}\rag_icon.ico"

[Run]
Filename: "{app}\RAG_RUN.bat"; Description: "Run AI-Prowler"; Flags: postinstall nowait shellexec skipifsilent

[Code]

// Win32 imports — used to bring the installer window to the foreground.
//
// SetForegroundWindow() alone does NOT work for UAC-elevated processes —
// Windows deliberately blocks it.  The reliable workaround is the
// 'flash topmost' technique:
//   1. SetWindowPos(..., HWND_TOPMOST, ...)   → always-on-top (allowed)
//   2. SetWindowPos(..., HWND_NOTOPMOST, ...) → remove always-on-top
// The window ends up in front without being permanently pinned.
//
// The licence page needs special treatment: Inno Setup's RichEdit control
// inside the licence page grabs focus AFTER CurPageChanged fires, pushing
// the window back down.  We handle this by calling BringToFront twice for
// wpLicense — once immediately, and once via a tiny Sleep to let the
// RichEdit finish initialising before we re-assert the foreground.
function SetWindowPos(hWnd: HWND; hWndInsertAfter: HWND;
                      X, Y, cx, cy: Integer; uFlags: UINT): BOOL;
  external 'SetWindowPos@user32.dll stdcall';

// SendMessageTimeoutA — used to broadcast WM_SETTINGCHANGE to all top-level
// windows (including Explorer) so they pick up new HKCU environment variables
// immediately without requiring a reboot or re-login.
// Without this broadcast, Explorer keeps its login-time environment copy and
// any process it launches (including AI-Prowler via the desktop shortcut) will
// not see env vars written to HKCU\Environment during the install session.
// Note: return type is DWORD rather than LRESULT — Inno Setup Pascal does not
// have LRESULT as a built-in type. DWORD is the correct size on Win32 and we
// do not use the return value here, so this is a safe substitution.
function SendMessageTimeoutA(hWnd: HWND; Msg: UINT; wParam: Integer;
  lParam: AnsiString; fuFlags: UINT; uTimeout: UINT;
  out lpdwResult: DWORD): DWORD;
  external 'SendMessageTimeoutA@user32.dll stdcall';

const
  HWND_TOPMOST    = -1;
  HWND_NOTOPMOST  = -2;
  // HWND_BROADCAST ($FFFF) is a built-in constant in Inno Setup 6.7+
  // — defining it here causes a 'Duplicate identifier' compile error.
  SWP_NOMOVE      = $0002;
  SWP_NOSIZE      = $0001;
  SWP_SHOWWINDOW  = $0040;
  WM_SETTINGCHANGE = $001A;
  SMTO_ABORTIFHUNG = $0002;

procedure BringToFront(hWnd: HWND);
begin
  // Step 1 — set TOPMOST (permitted without the foreground lock)
  SetWindowPos(hWnd, HWND_TOPMOST,   0, 0, 0, 0,
               SWP_NOMOVE or SWP_NOSIZE or SWP_SHOWWINDOW);
  // Step 2 — immediately clear TOPMOST so it isn't permanently on top
  SetWindowPos(hWnd, HWND_NOTOPMOST, 0, 0, 0, 0,
               SWP_NOMOVE or SWP_NOSIZE or SWP_SHOWWINDOW);
end;

const
  // Consolidated with startup_log.py's own log location (see rag_gui.py /
  // startup_log.py) — both now write under {%USERPROFILE}\.ai-prowler\logs,
  // the same folder every other piece of AI-Prowler's persistent state
  // already lives in (config.json, custom_analysis_tasks.json, scheduler
  // state, etc. — see the .ai-prowler references throughout this file).
  // Previously {%LOCALAPPDATA}\Temp\AI-Prowler — a second, separate
  // location the user had to know about on top of ~/.ai-prowler.
  LOG_FOLDER      = '{%USERPROFILE}\.ai-prowler\logs';
  INSTALL_LOG     = '{%USERPROFILE}\.ai-prowler\logs\install_log.txt';
  UNINSTALL_LOG   = '{%USERPROFILE}\.ai-prowler\logs\uninstall_log.txt';

  PY_FOLDER       = '{%LOCALAPPDATA}\Programs\Python\Python311';
  // NOTE: Python's real uninstaller is found via registry at runtime,
  // not at a hardcoded path. See GetPythonUninstallString() below.

  OLLAMA_FOLDER      = '{%LOCALAPPDATA}\Programs\Ollama';
  OLLAMA_UNINSTALLER = '{%LOCALAPPDATA}\Programs\Ollama\unins000.exe';

  // Tesseract installed per-user alongside Ollama and Python  -  no UAC needed.
  TESSERACT_FOLDER   = '{%LOCALAPPDATA}\Programs\Tesseract-OCR';

  OLLAMA_DATA_FOLDER = '{%USERPROFILE}\.ollama';
  RAG_DB_FOLDER      = '{%USERPROFILE}\AI-Prowler\rag_database';

  // Job database folder anchor — Documents\AI-Prowler.
  // No spreadsheet template is bundled or deployed under this name; no
  // production install ever had one. This path still matters though:
  // default_spreadsheet_path (below, written into ~/.ai-prowler/config.json)
  // is a legacy key name that's still load-bearing — the app reads it at
  // runtime to anchor the job database's (ai_prowler_jobs.db) folder, so
  // the Small Business tab's "Default database folder" field shows
  // pre-filled without the user having to browse for it. Using Documents
  // (not Program Files) because:
  //   1. The user needs write access for exports, backups, and the database
  //   2. Program Files is UAC-protected
  //   3. Documents is the natural home for business data files
  SPREADSHEET_DEST_FOLDER = '{%USERPROFILE}\Documents\AI-Prowler';
  SPREADSHEET_DEST_FILE   = '{%USERPROFILE}\Documents\AI-Prowler\AI-Prowler_Job_Tracker.xlsx';
  AI_PROWLER_CFG_FILE     = '{%USERPROFILE}\.ai-prowler\config.json';
  LEARNINGS_FOLDER        = '{%USERPROFILE}\.ai-prowler\learnings';

  // Task Scheduler task name for AI-Prowler auto-start on logon.
  // Flat name (no subfolder) for broadest Windows 10/11 compatibility.
  // /F on create overwrites stale tasks from previous installs cleanly.
  STARTUP_TASK_NAME = 'AI-Prowler-AutoStart';

  OLLAMA_URL     = 'https://ollama.com/download/OllamaSetup.exe';
  TESSERACT_URL  = 'https://github.com/UB-Mannheim/tesseract/releases/download/v5.4.0.20240606/tesseract-ocr-w64-setup-5.4.0.20240606.exe';
  // MSIX is used instead of ClaudeSetup.exe because the EXE installer is
  // currently broken on Windows 11 (redirects to Store and fails silently).
  // The MSIX always installs as a Store app under %LOCALAPPDATA%\Packages\Claude_*
  // which is exactly the path our MCP auto-config already handles.
  CLAUDE_DESKTOP_URL   = 'https://claude.ai/api/desktop/win32/x64/msix/latest/redirect';
  // cloudflared: Cloudflare Tunnel client — provides the public HTTPS URL
  // that lets Claude mobile reach the local HTTP MCP server.
  CLOUDFLARED_URL      = 'https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-windows-amd64.exe';
  // v9.5.0: minimum safe cloudflared (Cloudflare eMudhra advisory, Oct 2026).
  // Keep in sync with DEFAULT_MIN_VERSION in cloudflared_upgrade.py.
  CLOUDFLARED_MIN_VERSION = '2026.10.2';


// ============================================================
// GLOBAL: Installation type selected on the wizard page.
//   'personal' → edition=home,     mode=personal  (Individual / Home)
//   'server'   → edition=business, mode=server    (Business Server)
// Populated by the install-type wizard page before any install step runs.
// ============================================================
var
  InstallTypePage: TInputOptionWizardPage;
  GInstallMode: String;   // 'personal' or 'server'

// ============================================================
// HELPER: BoolToStr
// Inno Setup's Pascal does not have a built-in BoolToStr.
// Used in diagnostic log lines to print YES/NO for file/folder checks.
// ============================================================
function BoolToStr(B: Boolean): String;
begin
  if B then Result := 'YES' else Result := 'NO';
end;

// ============================================================
// FIXED FUNCTION: MakeTempFile (correct line continuation)
// ============================================================
function MakeTempFile(const Prefix: String): String;
begin
  Result := ExpandConstant(LOG_FOLDER) + '\\' + Prefix + '_' +
            IntToStr(Random($7FFFFFFF)) + '.log';
end;

procedure EnsureLogFolder;
var
  Folder: String;
begin
  Folder := ExpandConstant(LOG_FOLDER);
  if not DirExists(Folder) then
    ForceDirectories(Folder);
end;

procedure AppendLog(IsInstall: Boolean; const Line: String);
var
  FileName: String;
  FullLine: String;
begin
  EnsureLogFolder;
  if IsInstall then
    FileName := ExpandConstant(INSTALL_LOG)
  else
    FileName := ExpandConstant(UNINSTALL_LOG);

  FullLine := Line + #13#10;
  SaveStringToFile(FileName, FullLine, True);
end;

procedure AppendInstallLog(const Line: String);
begin
  AppendLog(True, Line);
end;

procedure AppendUninstallLog(const Line: String);
begin
  AppendLog(False, Line);
end;

function ReadFileIfExists(const FileName: String): String;
var
  S: AnsiString;
begin
  Result := '';
  if FileExists(FileName) then
    if LoadStringFromFile(FileName, S) then
      Result := S;
end;

procedure DeleteFileIfExists(const FileName: String);
begin
  if FileExists(FileName) then
    DeleteFile(FileName);
end;

procedure ExecWithLogging(IsInstall: Boolean; const Tag, Command, Params: String);
var
  ResultCode: Integer;
  StdOutFile, StdErrFile, CmdLine, StdOutText, StdErrText: String;
begin
  EnsureLogFolder;

  StdOutFile := MakeTempFile('stdout');
  StdErrFile := MakeTempFile('stderr');

  // Double-outer-quote syntax: cmd /C ""path with spaces\prog.exe" args"
  // This is required when the executable path contains spaces (e.g. Program Files)
  CmdLine := '/C ""' + Command + '" ' + Params + ' >"' + StdOutFile + '" 2>"' + StdErrFile + '""';

  if IsInstall then
    AppendInstallLog(Tag + ' Exec: cmd.exe ' + CmdLine)
  else
    AppendUninstallLog(Tag + ' Exec: cmd.exe ' + CmdLine);

  if Exec(ExpandConstant('{cmd}'), CmdLine, '', SW_HIDE, ewWaitUntilTerminated, ResultCode) then
  begin
    if IsInstall then
    begin
      AppendInstallLog(Tag + ' Return code: ' + IntToStr(ResultCode));
      if ResultCode = 0 then
        AppendInstallLog(Tag + ' Status: SUCCESS')
      else
        AppendInstallLog(Tag + ' Status: FAILURE');
    end
    else
    begin
      AppendUninstallLog(Tag + ' Return code: ' + IntToStr(ResultCode));
      if ResultCode = 0 then
        AppendUninstallLog(Tag + ' Status: SUCCESS')
      else
        AppendUninstallLog(Tag + ' Status: FAILURE');
    end;
  end
  else
  begin
    if IsInstall then
      AppendInstallLog(Tag + ' Exec failed to start.')
    else
      AppendUninstallLog(Tag + ' Exec failed to start.');
  end;

  StdOutText := ReadFileIfExists(StdOutFile);
  StdErrText := ReadFileIfExists(StdErrFile);

  if StdOutText <> '' then
  begin
    if IsInstall then
      AppendInstallLog(Tag + ' STDOUT: ' + StdOutText)
    else
      AppendUninstallLog(Tag + ' STDOUT: ' + StdOutText);
  end;

  if StdErrText <> '' then
  begin
    if IsInstall then
      AppendInstallLog(Tag + ' STDERR: ' + StdErrText)
    else
      AppendUninstallLog(Tag + ' STDERR: ' + StdErrText);
  end;

  DeleteFileIfExists(StdOutFile);
  DeleteFileIfExists(StdErrFile);
end;

procedure LogPythonState;
var
  Folder, RegStr: String;
begin
  Folder := ExpandConstant(PY_FOLDER);

  if DirExists(Folder) then
    AppendUninstallLog('[Python] Program folder exists: ' + Folder)
  else
    AppendUninstallLog('[Python] Program folder NOT found: ' + Folder);

  // Python uninstaller is in registry, not a file on disk
  if RegQueryStringValue(HKCU,
    'Software\Microsoft\Windows\CurrentVersion\Uninstall\Python 3.11.8 (64-bit)',
    'UninstallString', RegStr) then
    AppendUninstallLog('[Python] Registry uninstall entry FOUND: ' + RegStr)
  else
    AppendUninstallLog('[Python] Registry uninstall entry NOT found (already removed or never installed).');
end;

procedure LogOllamaState;
var
  Folder, Uninstaller: String;
begin
  Folder := ExpandConstant(OLLAMA_FOLDER);
  Uninstaller := ExpandConstant(OLLAMA_UNINSTALLER);

  if DirExists(Folder) then
    AppendUninstallLog('[Ollama] Program folder exists: ' + Folder)
  else
    AppendUninstallLog('[Ollama] Program folder NOT found: ' + Folder);

  if FileExists(Uninstaller) then
    AppendUninstallLog('[Ollama] Uninstaller FOUND: ' + Uninstaller)
  else
    AppendUninstallLog('[Ollama] Uninstaller NOT found: ' + Uninstaller);
end;


procedure EnsurePythonRegistryEntry;
// Python's MSI background process sometimes completes file extraction but
// fails to write the HKCU uninstall registry entry before our 180s wait
// expires. This procedure checks for the entry and writes it manually if
// missing, so uninstall can always find and run the Python uninstaller.
// The bundled installer in {app} supports /uninstall to remove Python cleanly.
var
  RegKey, ExistingVal: String;
begin
  RegKey := 'Software\Microsoft\Windows\CurrentVersion\Uninstall\Python 3.11.8 (64-bit)';

  if RegQueryStringValue(HKCU, RegKey, 'UninstallString', ExistingVal) then
  begin
    AppendInstallLog('[Python] Registry uninstall entry already present: ' + ExistingVal);
    Exit;
  end;

  // Entry missing  -  write it manually using the bundled installer path
  AppendInstallLog('[Python] Registry uninstall entry missing  -  writing manually...');
  RegWriteStringValue(HKCU, RegKey, 'DisplayName',     'Python 3.11.8 (64-bit)');
  RegWriteStringValue(HKCU, RegKey, 'DisplayVersion',  '3.11.8');
  RegWriteStringValue(HKCU, RegKey, 'Publisher',       'Python Software Foundation');
  RegWriteStringValue(HKCU, RegKey, 'InstallLocation', ExpandConstant('{%LOCALAPPDATA}\Programs\Python\Python311'));
  // Store bare path ONLY  -  no surrounding quotes, no /uninstall flag.
  // ExecWithLogging wraps the Command in its own double-quote syntax and
  // passes /uninstall /quiet as Params. Pre-baking them here causes
  // triple-quoting which breaks cmd.exe parsing entirely.
  RegWriteStringValue(HKCU, RegKey, 'UninstallString',
    ExpandConstant('{app}') + '\python-3.11.8-amd64.exe');
  RegWriteStringValue(HKCU, RegKey, 'NoModify', '1');
  RegWriteStringValue(HKCU, RegKey, 'NoRepair',  '1');
  AppendInstallLog('[Python] Registry uninstall entry written successfully.');
end;

procedure InitializeWizard;
begin
  // Bring the first installer page to the front using the flash-topmost
  // technique (SetForegroundWindow is blocked for UAC-elevated processes).
  BringToFront(WizardForm.Handle);

  EnsureLogFolder;
  // Delete old log so each install run starts fresh (not appended)
  DeleteFileIfExists(ExpandConstant(INSTALL_LOG));
  AppendInstallLog('=== INSTALL START ===');

  // ── Install-Type selection page ──────────────────────────────────────────
  // Shown immediately after the licence page so the user picks their mode
  // before any files are installed. The choice drives which config.json is
  // written to ~/.ai-prowler/config.json at install time.
  InstallTypePage := CreateInputOptionPage(
    wpLicense,
    'Installation Type',
    'How will AI-Prowler be used on this PC?',
    'Choose the option that describes your intended use. ' +
    'This sets the edition and mode in AI-Prowler''s configuration. ' +
    'You can change it later by editing ~/.ai-prowler/config.json.',
    True,   // exclusive (radio buttons — only one choice allowed)
    False   // not a scrollable list
  );

  InstallTypePage.Add(
    'Personal / Individual  —  One person, one PC.' + #13#10 +
    'Standard home or solo-professional install. ' +
    'Full 81-tool set. One-click Mobile Access subscription with automatic tunnel setup.');

  InstallTypePage.Add(
    'Business Server / Multi-User  —  Shared company server.' + #13#10 +
    'Always-on PC that your whole team connects to via Claude.ai. ' +
    'Server-mode tools with per-user scoped data access. Admin tab for managing employees, roles, and scopes.');

  // Default to Personal (index 0)
  InstallTypePage.Values[0] := True;

  // Initialise GInstallMode to the default so it is always defined
  GInstallMode := 'personal';
end;

// (2026-10-02: HELPER JsonEscapePath removed — its only use was writing
// claude_desktop_config_snippet.json, which the installer no longer does.)

// ============================================================
// HELPER: JsonRemoveKey
// Removes a top-level "key": "value" (or "key": value) pair from a
// flat JSON object string, regardless of whitespace between the
// colon and the value (single space, double space, tabs, etc).
// This is needed because literal StringChange substitutions like
// '"edition": "business"' silently no-op when the source file was
// written with different spacing (e.g. '"edition":  "business"'
// with two spaces), which was the root cause of edition/mode never
// actually updating on reinstall. Scanning for the key name and
// then walking past whatever whitespace/value follows is robust to
// any formatting. Leaves surrounding commas/braces untouched aside
// from removing one trailing or leading comma so the JSON stays valid.
// ============================================================
function JsonRemoveKey(const Json, KeyName: String): String;
var
  S, KeyToken, Before, After: String;
  KeyPos, ColonPos, ValStart, ValEnd, i: Integer;
  InString: Boolean;
begin
  S := Json;
  KeyToken := '"' + KeyName + '"';
  KeyPos := Pos(KeyToken, S);
  if KeyPos = 0 then
  begin
    Result := Json;
    Exit;
  end;

  // Find the colon after the key name (skip any whitespace).
  ColonPos := KeyPos + Length(KeyToken);
  while (ColonPos <= Length(S)) and (S[ColonPos] <> ':') do
    ColonPos := ColonPos + 1;

  // Find the start of the value (skip whitespace after colon).
  ValStart := ColonPos + 1;
  while (ValStart <= Length(S)) and
        ((S[ValStart] = ' ') or (S[ValStart] = #9) or
         (S[ValStart] = #13) or (S[ValStart] = #10)) do
    ValStart := ValStart + 1;

  // Walk the value to find its end: handles quoted strings (with
  // escaped quotes), or bare tokens (true/false/numbers) terminated
  // by a comma, closing brace, or closing bracket.
  ValEnd := ValStart;
  if (ValStart <= Length(S)) and (S[ValStart] = '"') then
  begin
    i := ValStart + 1;
    InString := True;
    while (i <= Length(S)) and InString do
    begin
      if (S[i] = '\') then
        i := i + 1  // skip escaped char
      else if (S[i] = '"') then
        InString := False;
      i := i + 1;
    end;
    ValEnd := i - 1;
  end
  else
  begin
    i := ValStart;
    while (i <= Length(S)) and (S[i] <> ',') and (S[i] <> '}') and (S[i] <> #13) and (S[i] <> #10) do
      i := i + 1;
    ValEnd := i - 1;
  end;

  Before := Copy(S, 1, KeyPos - 1);
  After  := Copy(S, ValEnd + 1, Length(S) - ValEnd);

  // If there's a leading comma (from the previous key) right before
  // this key, consume it so we don't leave ",," or a dangling comma.
  i := Length(Before);
  while (i >= 1) and ((Before[i] = ' ') or (Before[i] = #9) or (Before[i] = #13) or (Before[i] = #10)) do
    i := i - 1;
  if (i >= 1) and (Before[i] = ',') then
    Before := Copy(Before, 1, i - 1)
  else
  begin
    // No leading comma — consume a leading comma in After instead.
    i := 1;
    while (i <= Length(After)) and ((After[i] = ' ') or (After[i] = #9) or (After[i] = #13) or (After[i] = #10)) do
      i := i + 1;
    if (i <= Length(After)) and (After[i] = ',') then
      After := Copy(After, 1, i - 1) + Copy(After, i + 1, Length(After) - i);
  end;

  Result := Before + After;
end;

procedure CurPageChanged(CurPageID: Integer);
begin
  // Bring every page to the front using the flash-topmost technique.
  BringToFront(WizardForm.Handle);

  // Capture install-type selection when the user leaves that page.
  // (NextButtonClick fires too — but CurPageChanged is simpler.)
  if (CurPageID <> InstallTypePage.ID) and (InstallTypePage <> nil) then
  begin
    if InstallTypePage.Values[1] then
      GInstallMode := 'server'
    else
      GInstallMode := 'personal';
    AppendInstallLog('[InstallType] Mode selected: ' + GInstallMode);
  end;

  // Extra handling for the licence/EULA page: Inno Setup's RichEdit
  // control grabs focus AFTER this event fires, which pushes the window
  // back behind.  A short Sleep lets the RichEdit finish initialising
  // so the second BringToFront call wins the focus race.
  if CurPageID = wpLicense then
  begin
    Sleep(150);
    BringToFront(WizardForm.Handle);
  end;
end;

procedure ExecPython(const Tag, PyFolder, Args: String);
// Writes a temporary .cmd file and executes it instead of building an inline
// cmd /C "..." string. This completely eliminates cmd.exe quoting issues that
// arise when combining PYTHONHOME=, quoted exe paths, args, and >redirects
// in a single command line. The .cmd file has no quoting constraints.
var
  ResultCode: Integer;
  CmdFile, StdOutFile, StdErrFile, StdOutText, StdErrText: String;
  CmdContents: String;
begin
  EnsureLogFolder;
  CmdFile    := MakeTempFile('pycmd');
  // Rename extension from .log to .cmd
  CmdFile    := Copy(CmdFile, 1, Length(CmdFile) - 4) + '.cmd';
  StdOutFile := MakeTempFile('stdout');
  StdErrFile := MakeTempFile('stderr');

  // Write a clean batch file - no inline quoting issues
  CmdContents :=
    '@echo off' + #13#10 +
    'set PYTHONHOME=' + PyFolder + #13#10 +
    'set PYTHONPATH=' + #13#10 +
    // PYTHONNOUSERSITE=1: prevents Python from adding Roaming site-packages
    // to sys.path. Without this, old package versions in Roaming show as
    // "already satisfied" and pip skips reinstalling our pinned versions.
    'set PYTHONNOUSERSITE=1' + #13#10 +
    // HF_HUB_CACHE: huggingface_hub reads this at module-import time.
    // Setting it here ensures any pip step that triggers an HF import
    // uses a clean path — no trailing backslash, no Errno 22.
    'set HF_HUB_CACHE=%USERPROFILE%\.cache\huggingface\hub' + #13#10 +
    '"' + PyFolder + '\python.exe" ' + Args +
    ' >"' + StdOutFile + '" 2>"' + StdErrFile + '"' + #13#10;

  SaveStringToFile(CmdFile, CmdContents, False);
  AppendInstallLog(Tag + ' Exec batch: ' + CmdFile);
  AppendInstallLog(Tag + ' Contents: ' + CmdContents);

  if Exec(ExpandConstant('{cmd}'), '/C "' + CmdFile + '"',
      PyFolder, SW_HIDE, ewWaitUntilTerminated, ResultCode) then
  begin
    AppendInstallLog(Tag + ' Return code: ' + IntToStr(ResultCode));
    if ResultCode = 0 then
      AppendInstallLog(Tag + ' Status: SUCCESS')
    else
      AppendInstallLog(Tag + ' Status: FAILURE');
  end
  else
    AppendInstallLog(Tag + ' Exec failed to start.');

  StdOutText := ReadFileIfExists(StdOutFile);
  StdErrText := ReadFileIfExists(StdErrFile);

  if StdOutText <> '' then
    AppendInstallLog(Tag + ' STDOUT: ' + StdOutText);
  if StdErrText <> '' then
    AppendInstallLog(Tag + ' STDERR: ' + StdErrText);

  DeleteFileIfExists(CmdFile);
  DeleteFileIfExists(StdOutFile);
  DeleteFileIfExists(StdErrFile);
end;

procedure SetProgress(Pct: Integer; const Msg: String);
// Manually drives the wizard progress bar and both status labels.
// FilenameLabel is the large prominent label (normally shows current file being copied).
// StatusLabel is the smaller label below it.
// Both are updated so the user always has a clear visual cue of what is happening.
begin
  WizardForm.ProgressGauge.Position :=
    WizardForm.ProgressGauge.Min +
    (WizardForm.ProgressGauge.Max - WizardForm.ProgressGauge.Min) * Pct div 100;
  WizardForm.FilenameLabel.Caption := 'Step: ' + Msg;
  WizardForm.StatusLabel.Caption   := IntToStr(Pct) + '% complete';
  AppendInstallLog('[Progress ' + IntToStr(Pct) + '%] ' + Msg);
end;

procedure WaitForFolderCreation(const Folder: String; const Tag: String; MaxWaitMs: Integer);
// Polls until the folder appears or timeout is reached.
// Used after launching a task-scheduler job to know when NSIS has finished.
var
  Elapsed: Integer;
begin
  Elapsed := 0;
  while not DirExists(Folder) and (Elapsed < MaxWaitMs) do
  begin
    Sleep(500);
    Elapsed := Elapsed + 500;
  end;
  if DirExists(Folder) then
    AppendInstallLog(Tag + ' Folder confirmed created after ~' + IntToStr(Elapsed) + 'ms.')
  else
    AppendInstallLog(Tag + ' Folder NOT found after ' + IntToStr(MaxWaitMs) + 'ms wait: ' + Folder);
end;

procedure WaitForFileCreation(const FilePath: String; const Tag: String; MaxWaitMs: Integer);
// Same as WaitForFolderCreation but for a single file — used after
// launching a task-scheduler job to know when a per-user installer
// (e.g. Claude Code CLI's native installer) has finished writing its
// binary, rather than trusting the scheduled task's own exit code.
var
  Elapsed: Integer;
begin
  Elapsed := 0;
  while not FileExists(FilePath) and (Elapsed < MaxWaitMs) do
  begin
    Sleep(500);
    Elapsed := Elapsed + 500;
  end;
  if FileExists(FilePath) then
    AppendInstallLog(Tag + ' File confirmed created after ~' + IntToStr(Elapsed) + 'ms.')
  else
    AppendInstallLog(Tag + ' File NOT found after ' + IntToStr(MaxWaitMs) + 'ms wait: ' + FilePath);
end;


// ============================================================
// STARTUP TASK: Register AI-Prowler auto-launch on logon
//
// PURPOSE:
//   Windows Update silently restarts the PC overnight, killing all running
//   applications including the HTTP MCP server and Cloudflare Tunnel.
//   This task relaunches AI-Prowler automatically after every reboot/logon
//   so mobile access (Claude.ai) is always restored without user intervention.
//
// DESIGN DECISIONS:
//   - Written to a temp .bat file first to eliminate cmd.exe quoting issues
//     with paths that contain spaces (e.g. C:\Program Files\AI-Prowler).
//   - Task name is flat (no subfolder) for broadest Windows 10/11 compat.
//     Subfolder creation via schtasks is unreliable on some Win10 builds.
//   - /RL HIGHEST ensures the HTTP server and Cloudflare Tunnel can bind
//     their ports correctly, matching the privilege level of a manual launch.
//   - /DELAY 0001:00 waits 1 minute after logon so the network stack,
//     Cloudflare DNS, and the desktop are fully ready before the app starts.
//   - /F overwrites any stale task from a previous install automatically.
//   - Verification query after create confirms the task actually landed.
//   - All steps are logged to install_log.txt for troubleshooting.
// ============================================================

// ============================================================
// JOB DATABASE FOLDER — Post-deploy configuration
//
// The job tracker's live data store is a SQLite database
// (ai_prowler_jobs.db), not a shipped spreadsheet — no template
// file is bundled or copied by this installer anymore. This
// procedure still does real, necessary work:
//   1. Ensures the Documents\AI-Prowler destination folder exists
//      (ForceDirectories) — also home to COMPLETE_USER_GUIDE.md
//      and, once the app runs, the job database itself.
//   2. Writes default_spreadsheet_path into ~/.ai-prowler/config.json
//      — this key name is legacy but still load-bearing: the app
//      reads it at runtime to anchor the job database's folder
//      (see _resolve_job_db_path() in ai_prowler_mcp.py), so the
//      Small Business tab's "Default database folder" field shows
//      pre-filled without the user having to browse for it.
//   3. If the config file already contains a different path (user has
//      customised it), the existing path is preserved — we only write
//      when the key is absent or empty.
//   4. This is also where the rest of a fresh install's config.json
//      gets bootstrapped — edition, mode, telemetry_enabled,
//      debug_logging — and where an existing config gets missing
//      keys merged in on reinstall, so removing this procedure
//      entirely was never an option even though the spreadsheet
//      file deployment it used to also handle is gone.
//   5. All steps are logged to install_log.txt.
// ============================================================
procedure InstallJobTrackerSpreadsheet;
var
  DestFolder, DestFile, CfgFile, CfgDir: String;
  ExistingJson, NewJson, ExistingPath: String;
  ExistingJsonAnsi: AnsiString;   // LoadStringFromFile requires AnsiString
  EditionStr, ModeStr: String;    // set from GInstallMode wizard selection
begin
  AppendInstallLog('[JobDB] === Job database folder setup ===');

  DestFolder := ExpandConstant(SPREADSHEET_DEST_FOLDER);
  DestFile   := ExpandConstant(SPREADSHEET_DEST_FILE);
  CfgFile    := ExpandConstant(AI_PROWLER_CFG_FILE);
  CfgDir     := ExpandConstant('{%USERPROFILE}\.ai-prowler');

  // ── Step 1: Ensure destination folder exists ─────────────────────────────
  // Inno's [Files] section already creates this folder for COMPLETE_USER_GUIDE.md,
  // but ForceDirectories here guarantees it exists regardless of file-copy order.
  if not DirExists(DestFolder) then
  begin
    if ForceDirectories(DestFolder) then
      AppendInstallLog('[JobDB] Created destination folder: ' + DestFolder)
    else
      AppendInstallLog('[JobDB] WARNING: Could not create folder: ' + DestFolder);
  end
  else
    AppendInstallLog('[JobDB] Destination folder already exists: ' + DestFolder);

  // ── Step 2: Write default_spreadsheet_path to ~/.ai-prowler/config.json ──
  // Ensure the config directory exists.
  if not DirExists(CfgDir) then
  begin
    if ForceDirectories(CfgDir) then
      AppendInstallLog('[JobDB] Created config directory: ' + CfgDir)
    else
    begin
      AppendInstallLog('[JobDB] WARNING: Could not create config directory: ' + CfgDir);
      AppendInstallLog('[JobDB]   Skipping config write.');
      Exit;
    end;
  end;

  // Read existing config (may already have settings from a previous run).
  ExistingJson := '';
  if FileExists(CfgFile) then
  begin
    if LoadStringFromFile(CfgFile, ExistingJsonAnsi) then
    begin
      ExistingJson := ExistingJsonAnsi;   // widen AnsiString → String safely
      AppendInstallLog('[JobDB] Loaded existing config: ' + CfgFile)
    end
    else
    begin
      AppendInstallLog('[JobDB] WARNING: Could not read existing config — will create fresh.');
      ExistingJson := '';
    end;
  end
  else
    AppendInstallLog('[JobDB] No existing config — will create.');

  // Do NOT exit early if default_spreadsheet_path already exists.
  // The new merge logic below handles that key — AND also writes edition,
  // mode, and telemetry_enabled if they are missing, which the old early-
  // exit would skip entirely on a reinstall.

  // Build the JSON path string: backslashes must be doubled for JSON.
  ExistingPath := DestFile;
  StringChange(ExistingPath, '\', '\\');

  // Build the JSON for this install.
  // Fresh install: write all keys (edition, mode, telemetry, spreadsheet path).
  // Existing config: only add keys that are missing — never overwrite existing
  // user-configured values (edition, mode, remote_token, license_key, etc.).
  //
  // Config templates (passwords/tokens are intentionally omitted — the user
  // enters them via the Settings tab after install):
  //   Personal:  { "edition": "home",     "mode": "personal", ... }
  //   Server:    { "edition": "business", "mode": "server",   ... }
  //
  // GInstallMode is set by the install-type wizard page in InitializeWizard.
  // Default is 'personal' if the page was somehow skipped.
  if GInstallMode = 'server' then
  begin
    EditionStr := 'business';
    ModeStr    := 'server';
  end
  else
  begin
    EditionStr := 'home';
    ModeStr    := 'personal';
  end;

  if ExistingJson = '' then
  begin
    // Fresh install — write the complete starter config.
      NewJson :=
        '{' + #13#10 +
        '  "edition": "' + EditionStr + '",' + #13#10 +
        '  "mode": "' + ModeStr + '",' + #13#10 +
        '  "telemetry_enabled": true,' + #13#10 +
        '  "debug_logging": false,' + #13#10 +
        '  "default_spreadsheet_path": "' + ExistingPath + '"' + #13#10 +
        '}';
    AppendInstallLog('[Config] Fresh install — writing edition=' + EditionStr +
                     ' mode=' + ModeStr);
  end
  else
  begin
    // Existing config — add only the keys that are missing.
    // This preserves license_key, remote_token, tunnel_domain, tunnel_token, etc.
    NewJson := TrimRight(ExistingJson);
    if (Length(NewJson) > 0) and (NewJson[Length(NewJson)] = '}') then
      NewJson := Copy(NewJson, 1, Length(NewJson) - 1);

    // Always overwrite edition and mode from the installer's GInstallMode
    // selection — never preserve stale values from a previous install of a
    // different type. A personal reinstall on a machine that previously ran
    // server mode must get edition=home/mode=personal, not keep the old
    // edition=business/mode=server. All other keys (license_key,
    // remote_token, tunnel_domain, tunnel_token, etc.) are preserved.
    // NOTE: previously this used literal StringChange substitutions like
    // '"edition": "business"' (single space). That silently no-ops whenever
    // the on-disk JSON uses different spacing around the colon (e.g. the
    // double-space '"edition":  "business"' that some writers produce),
    // leaving the stale value in place — which was the actual root cause
    // of every install ending up as "server" regardless of the wizard
    // selection, once a machine's config.json had ever been written with
    // non-matching whitespace. JsonRemoveKey + re-append is whitespace
    // agnostic, so this now reliably overwrites edition/mode every time.
    if Pos('"edition"', ExistingJson) > 0 then
    begin
      NewJson := JsonRemoveKey(NewJson, 'edition');
      NewJson := TrimRight(NewJson);
      if (Length(NewJson) > 0) and (NewJson[Length(NewJson)] = '}') then
        NewJson := Copy(NewJson, 1, Length(NewJson) - 1);
      NewJson := TrimRight(NewJson);
      if (Length(NewJson) > 0) and (NewJson[Length(NewJson)] <> '{') and (NewJson[Length(NewJson)] <> ',') then
        NewJson := NewJson + ',';
      NewJson := NewJson + #13#10 + '  "edition": "' + EditionStr + '"';
      AppendInstallLog('[Config] Overwrote existing edition=' + EditionStr);
    end
    else
    begin
      NewJson := NewJson + ',' + #13#10 + '  "edition": "' + EditionStr + '"';
      AppendInstallLog('[Config] Added missing edition=' + EditionStr);
    end;

    if Pos('"mode"', ExistingJson) > 0 then
    begin
      NewJson := JsonRemoveKey(NewJson, 'mode');
      NewJson := TrimRight(NewJson);
      if (Length(NewJson) > 0) and (NewJson[Length(NewJson)] = '}') then
        NewJson := Copy(NewJson, 1, Length(NewJson) - 1);
      NewJson := TrimRight(NewJson);
      if (Length(NewJson) > 0) and (NewJson[Length(NewJson)] <> '{') and (NewJson[Length(NewJson)] <> ',') then
        NewJson := NewJson + ',';
      NewJson := NewJson + #13#10 + '  "mode": "' + ModeStr + '"';
      AppendInstallLog('[Config] Overwrote existing mode=' + ModeStr);
    end
    else
    begin
      NewJson := NewJson + ',' + #13#10 + '  "mode": "' + ModeStr + '"';
      AppendInstallLog('[Config] Added missing mode=' + ModeStr);
    end;

      // Add telemetry_enabled if missing
      if Pos('"telemetry_enabled"', ExistingJson) = 0 then
        NewJson := NewJson + ',' + #13#10 + '  "telemetry_enabled": true';

      // Add debug_logging if missing — always false in release builds
      if Pos('"debug_logging"', ExistingJson) = 0 then
        NewJson := NewJson + ',' + #13#10 + '  "debug_logging": false';

    // Add default_spreadsheet_path if missing or empty
    if (Pos('"default_spreadsheet_path"', ExistingJson) = 0) or
       (Pos('"default_spreadsheet_path": ""', ExistingJson) > 0) then
      NewJson := NewJson + ',' + #13#10 +
                 '  "default_spreadsheet_path": "' + ExistingPath + '"';

    NewJson := NewJson + #13#10 + '}';
    AppendInstallLog('[Config] Merged missing keys into existing config.');
  end;

  if SaveStringToFile(CfgFile, NewJson, False) then
  begin
    AppendInstallLog('[JobDB] Wrote default_spreadsheet_path to config:');
    AppendInstallLog('[JobDB]   File:  ' + CfgFile);
    AppendInstallLog('[JobDB]   Path:  ' + DestFile);
  end
  else
    AppendInstallLog('[JobDB] WARNING: Could not write config file: ' + CfgFile);

  AppendInstallLog('[JobDB] === Job Tracker setup complete ===');
end;

procedure SeedUserGuideTracking;
// ============================================================
// SEED USER GUIDE TRACKING
//
// Adds the COMPLETE_USER_GUIDE.md (copied to Documents\AI-Prowler\
// by the [Files] section) to ~/.rag_auto_update_dirs.json so
// AI-Prowler tracks and indexes it automatically on first launch.
//
// Design decisions:
//   - Idempotent: safe to run on reinstall — skips if path already present.
//   - Single-file tracking: the guide is listed as a file path, not a
//     directory, so the smart-scan SKIP_DIRECTORIES filter does not apply.
//   - Backslashes: AI-Prowler normalises all paths to Windows backslashes
//     internally; we store the guide path the same way.
//   - Fresh install (file absent): creates the JSON from scratch.
//   - Existing install (file present): reads, merges, writes back.
// ============================================================
var
  PsFile, PsContents, GuideDest, TrackFile: String;
begin
  AppendInstallLog('[UserGuide] === Seeding user guide tracking ===');

  GuideDest := ExpandConstant('{%USERPROFILE}\Documents\AI-Prowler\COMPLETE_USER_GUIDE.md');
  TrackFile  := ExpandConstant('{%USERPROFILE}\.rag_auto_update_dirs.json');

  AppendInstallLog('[UserGuide] Guide path : ' + GuideDest);
  AppendInstallLog('[UserGuide] Track file : ' + TrackFile);

  PsFile := MakeTempFile('seed_guide');
  PsFile := Copy(PsFile, 1, Length(PsFile) - 4) + '.ps1';

  // Build the PowerShell that safely merges the guide path into the JSON.
  // Uses a Generic List<string> so single-element arrays stay arrays after
  // ConvertFrom-Json (PowerShell collapses a one-element array to a scalar
  // unless you use an explicit typed list).
  PsContents :=
    '$ErrorActionPreference = "Stop"' + #13#10 +
    '$trackFile  = "' + TrackFile  + '"' + #13#10 +
    '$guidePath  = "' + GuideDest  + '"' + #13#10 +
    '' + #13#10 +
    'try {' + #13#10 +
    '  if (Test-Path $trackFile) {' + #13#10 +
    '    $obj  = Get-Content $trackFile -Raw -Encoding UTF8 | ConvertFrom-Json' + #13#10 +
    '    $dirs        = [System.Collections.Generic.List[string]]::new()' + #13#10 +
    '    $dirsNormed  = [System.Collections.Generic.List[string]]::new()' + #13#10 +
    '    if ($obj.directories) { foreach ($d in $obj.directories) { $dirs.Add($d); $dirsNormed.Add($d.Replace("\", "/")) } }' + #13#10 +
    '    if ($dirsNormed.Contains($guidePath)) {' + #13#10 +
    '      Write-Host "User guide already tracked - no change needed."' + #13#10 +
    '    } else {' + #13#10 +
    '      $dirs.Add($guidePath)' + #13#10 +
    '      $json = [pscustomobject]@{ directories = $dirs.ToArray() } | ConvertTo-Json -Compress' + #13#10 +
    '      [System.IO.File]::WriteAllText($trackFile, $json, [System.Text.UTF8Encoding]::new($false))' + #13#10 +
    '      Write-Host "User guide added to tracking list."' + #13#10 +
    '    }' + #13#10 +
    '  } else {' + #13#10 +
    '    $json = @{ directories = @($guidePath) } | ConvertTo-Json -Compress' + #13#10 +
    '    [System.IO.File]::WriteAllText($trackFile, $json, [System.Text.UTF8Encoding]::new($false))' + #13#10 +
    '    Write-Host "Tracking file created with user guide as first entry."' + #13#10 +
    '  }' + #13#10 +
    '} catch {' + #13#10 +
    '  Write-Host "WARNING: Could not seed user guide tracking: $_"' + #13#10 +
    '}' + #13#10;

  SaveStringToFile(PsFile, PsContents, False);
  AppendInstallLog('[UserGuide] Temp script: ' + PsFile);
  ExecWithLogging(True, '[UserGuide]', 'powershell.exe',
    '-NoProfile -ExecutionPolicy Bypass -File "' + PsFile + '"');
  DeleteFileIfExists(PsFile);
  AppendInstallLog('[UserGuide] === User guide tracking seed complete ===');
end;

// v8.1.11: grants "Log on as a batch job" (SeBatchLogonRight) to the
// installing user, so schtasks /RU <username> (without /RP) actually
// produces the S4U logon type it's meant to ("Run whether user is logged
// on or not") rather than silently degrading to Interactive-only —
// real-world confirmed root cause of the Autonomous AI Task Queue's
// QueueRunner task failing to fire during a full logoff even after the
// /RU fix itself was correctly applied. Standard Windows accounts don't
// hold this right by default. The installer already runs elevated, so —
// unlike the equivalent in-app fix in task_queue_automation.py, which has
// to work around AI-Prowler's GUI deliberately running non-elevated via a
// one-time UAC prompt — this can just call the LSA API directly, no
// elevation trickery needed. Writes a marker file on success so the
// in-app fallback (for installs that predate this fix) can detect it was
// already granted here and skip its own UAC prompt entirely.
procedure GrantBatchLogonRight();
var
  PsFile, ResultFile, PsContents, ResultContent, Username: String;
  MarkerFile: String;
  ResultContentAnsi: AnsiString;   // LoadStringFromFile requires AnsiString
begin
  AppendInstallLog('[BatchLogonRight] === Granting Log on as a batch job ===');
  Username := GetEnv('USERNAME');
  PsFile := MakeTempFile('grant_batch_logon');
  PsFile := Copy(PsFile, 1, Length(PsFile) - 4) + '.ps1';
  ResultFile := MakeTempFile('grant_batch_logon_result');
  ResultFile := Copy(ResultFile, 1, Length(ResultFile) - 4) + '.txt';

  // Same LSA policy API approach (LsaAddAccountRights) as the in-app
  // fallback in task_queue_automation.py — kept in sync manually, same
  // rationale as the Skill file / QUEUE_RUNNER_PROMPT relationship
  // elsewhere in this codebase.
  PsContents :=
    '$ErrorActionPreference = ''Stop''' + #13#10 +
    'try {' + #13#10 +
    '  Add-Type @''' + #13#10 +
    'using System;' + #13#10 +
    'using System.Runtime.InteropServices;' + #13#10 +
    '' + #13#10 +
    'public class AiProwlerLsaInstaller {' + #13#10 +
    '    [StructLayout(LayoutKind.Sequential)]' + #13#10 +
    '    private struct LSA_UNICODE_STRING {' + #13#10 +
    '        public ushort Length;' + #13#10 +
    '        public ushort MaximumLength;' + #13#10 +
    '        public IntPtr Buffer;' + #13#10 +
    '    }' + #13#10 +
    '' + #13#10 +
    '    [StructLayout(LayoutKind.Sequential)]' + #13#10 +
    '    private struct LSA_OBJECT_ATTRIBUTES {' + #13#10 +
    '        public int Length;' + #13#10 +
    '        public IntPtr RootDirectory;' + #13#10 +
    '        public IntPtr ObjectName;' + #13#10 +
    '        public int Attributes;' + #13#10 +
    '        public IntPtr SecurityDescriptor;' + #13#10 +
    '        public IntPtr SecurityQualityOfService;' + #13#10 +
    '    }' + #13#10 +
    '' + #13#10 +
    '    [DllImport("advapi32.dll", PreserveSig = true)]' + #13#10 +
    '    private static extern uint LsaOpenPolicy(ref LSA_UNICODE_STRING SystemName, ref LSA_OBJECT_ATTRIBUTES ObjectAttributes, int AccessMask, out IntPtr PolicyHandle);' + #13#10 +
    '' + #13#10 +
    '    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]' + #13#10 +
    '    private static extern uint LsaAddAccountRights(IntPtr PolicyHandle, IntPtr AccountSid, LSA_UNICODE_STRING[] UserRights, int CountOfRights);' + #13#10 +
    '' + #13#10 +
    '    [DllImport("advapi32.dll")]' + #13#10 +
    '    private static extern uint LsaClose(IntPtr ObjectHandle);' + #13#10 +
    '' + #13#10 +
    '    public static void AddPrivilege(string accountName, string privilege) {' + #13#10 +
    '        var sid = (System.Security.Principal.SecurityIdentifier)' + #13#10 +
    '            new System.Security.Principal.NTAccount(accountName)' + #13#10 +
    '                .Translate(typeof(System.Security.Principal.SecurityIdentifier));' + #13#10 +
    '        byte[] sidBytes = new byte[sid.BinaryLength];' + #13#10 +
    '        sid.GetBinaryForm(sidBytes, 0);' + #13#10 +
    '        IntPtr sidPtr = Marshal.AllocHGlobal(sidBytes.Length);' + #13#10 +
    '        Marshal.Copy(sidBytes, 0, sidPtr, sidBytes.Length);' + #13#10 +
    '' + #13#10 +
    '        var oa = new LSA_OBJECT_ATTRIBUTES();' + #13#10 +
    '        var system = new LSA_UNICODE_STRING();' + #13#10 +
    '        IntPtr policyHandle;' + #13#10 +
    '' + #13#10 +
    '        uint openResult = LsaOpenPolicy(ref system, ref oa, 0x0810, out policyHandle);' + #13#10 +
    '        if (openResult != 0) {' + #13#10 +
    '            Marshal.FreeHGlobal(sidPtr);' + #13#10 +
    '            throw new Exception("LsaOpenPolicy failed, NTSTATUS 0x" + openResult.ToString("X"));' + #13#10 +
    '        }' + #13#10 +
    '' + #13#10 +
    '        var rights = new LSA_UNICODE_STRING[1];' + #13#10 +
    '        rights[0] = new LSA_UNICODE_STRING();' + #13#10 +
    '        rights[0].Buffer = Marshal.StringToHGlobalUni(privilege);' + #13#10 +
    '        rights[0].Length = (ushort)(privilege.Length * 2);' + #13#10 +
    '        rights[0].MaximumLength = (ushort)((privilege.Length + 1) * 2);' + #13#10 +
    '' + #13#10 +
    '        uint addResult = LsaAddAccountRights(policyHandle, sidPtr, rights, 1);' + #13#10 +
    '        Marshal.FreeHGlobal(rights[0].Buffer);' + #13#10 +
    '        Marshal.FreeHGlobal(sidPtr);' + #13#10 +
    '        LsaClose(policyHandle);' + #13#10 +
    '' + #13#10 +
    '        if (addResult != 0) {' + #13#10 +
    '            throw new Exception("LsaAddAccountRights failed, NTSTATUS 0x" + addResult.ToString("X"));' + #13#10 +
    '        }' + #13#10 +
    '    }' + #13#10 +
    '}' + #13#10 +
    '''@' + #13#10 +
    '  [AiProwlerLsaInstaller]::AddPrivilege(''' + Username + ''', ''SeBatchLogonRight'')' + #13#10 +
    '  Set-Content -Path ''' + ResultFile + ''' -Value ''OK'' -Encoding UTF8' + #13#10 +
    '} catch {' + #13#10 +
    '  $msg = $_.Exception.Message -replace "[\r\n]+", " "' + #13#10 +
    '  Set-Content -Path ''' + ResultFile + ''' -Value "FAIL: $msg" -Encoding UTF8' + #13#10 +
    '}' + #13#10;

  SaveStringToFile(PsFile, PsContents, False);
  AppendInstallLog('[BatchLogonRight] Temp script: ' + PsFile);
  ExecWithLogging(True, '[BatchLogonRight]', 'powershell.exe',
    '-NoProfile -ExecutionPolicy Bypass -File "' + PsFile + '"');
  DeleteFileIfExists(PsFile);

  if LoadStringFromFile(ResultFile, ResultContentAnsi) then
  begin
    ResultContent := ResultContentAnsi;   // widen AnsiString → String safely
    AppendInstallLog('[BatchLogonRight] Result: ' + ResultContent);
    // v8.1.11 defensive fix: Windows PowerShell 5.1's Set-Content
    // -Encoding UTF8 writes a BOM by default (PowerShell 7+ does not) —
    // confirmed live on the Python side of this same mechanism that a
    // leading BOM byte made a strict "starts at position 1" check fail
    // even though the visible text was correct. Pos(...) > 0 (found
    // anywhere) rather than = 1 (found at the very start) is safe here
    // since 'OK' and 'FAIL' are the only two possible outputs and
    // neither could coincidentally appear elsewhere in a short result.
    if Pos('OK', ResultContent) > 0 then
    begin
      MarkerFile := ExpandConstant('{%USERPROFILE}\.ai-prowler\batch_logon_granted.marker');
      ForceDirectories(ExtractFileDir(MarkerFile));
      SaveStringToFile(MarkerFile,
        'Granted during install for ' + Username + ' — see task_queue_automation.py grant_batch_logon_right() for the in-app fallback this marker lets be skipped.',
        False);
      AppendInstallLog('[BatchLogonRight] Marker written: ' + MarkerFile);
    end;
  end
  else
    AppendInstallLog('[BatchLogonRight] WARNING: no result file — grant may have silently failed.');

  DeleteFileIfExists(ResultFile);
  AppendInstallLog('[BatchLogonRight] === Grant step complete ===');
end;

procedure RegisterStartupTask(const AppDir: String);
var
  BatFile, BatContents, AppBat: String;
  ResultCode: Integer;
begin
  AppendInstallLog('[StartupTask] === Registering logon startup task ===');

  AppBat  := AppDir + '\RAG_RUN.bat';
  BatFile := MakeTempFile('task_create');
  BatFile := Copy(BatFile, 1, Length(BatFile) - 4) + '.bat';

  // Build a clean batch file.
  // Embedding the schtasks command here (instead of in a cmd /C "..." string)
  // avoids the double-quoting problem: the .bat file's own quoting rules are
  // simple and predictable even when AppDir contains spaces.
  //
  // /SC ONLOGON  — trigger: every time THIS user logs on
  // /RU          — run as the current (non-system) user so it can access
  //               the user's AppData, Cloudflare config, and network shares
  // /RL HIGHEST  — elevated token so the HTTP server can bind its port
  // /DELAY 0001:00 — wait 1 minute after logon for network + desktop ready
  // /F           — force-overwrite stale task from any previous install
  BatContents :=
    '@echo off' + #13#10 +
    'schtasks /Create /F' +
    ' /RU "' + GetEnv('USERNAME') + '"' +
    ' /SC ONLOGON' +
    ' /TN "' + STARTUP_TASK_NAME + '"' +
    ' /TR "\"' + AppBat + '\""' +
    ' /RL HIGHEST' +
    ' /DELAY 0001:00' + #13#10;

  SaveStringToFile(BatFile, BatContents, False);
  AppendInstallLog('[StartupTask] Temp batch file: ' + BatFile);
  AppendInstallLog('[StartupTask] Batch contents: ' + BatContents);

  // Execute the batch — Exec passes the .bat directly to cmd so quoting is
  // handled by the batch file itself, not by our string construction.
  Exec(ExpandConstant('{cmd}'), '/C "' + BatFile + '"',
    '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  AppendInstallLog('[StartupTask] schtasks /Create exit code: ' + IntToStr(ResultCode));

  if ResultCode = 0 then
    AppendInstallLog('[StartupTask] SUCCESS - startup task created: ' + STARTUP_TASK_NAME)
  else
    AppendInstallLog('[StartupTask] WARNING: Exit code ' + IntToStr(ResultCode) +
      ' - task may not have been created. Verify manually in Task Scheduler.');

  // --- VERIFICATION ---
  // Query the task back to confirm it actually landed in the scheduler.
  // schtasks /Query returns 0 if found, non-zero if not found.
  Exec(ExpandConstant('{sys}\schtasks.exe'),
    '/Query /TN "' + STARTUP_TASK_NAME + '"',
    '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  if ResultCode = 0 then
    AppendInstallLog('[StartupTask] Verification: task CONFIRMED in Task Scheduler.')
  else
    AppendInstallLog('[StartupTask] Verification: task NOT found after create (code ' +
      IntToStr(ResultCode) + '). ' +
      'If the user declines the UAC prompt for schtasks, the task will not be created. ' +
      'The user can create it manually: ' +
      'schtasks /Create /TN "' + STARTUP_TASK_NAME + '" /SC ONLOGON /TR "' + AppBat + '" /RL HIGHEST');

  DeleteFileIfExists(BatFile);
  AppendInstallLog('[StartupTask] === Startup task registration complete ===');
end;

// ============================================================
// STARTUP TASK: Remove AI-Prowler auto-launch task on uninstall
//
// Called from CurUninstallStepChanged so the Task Scheduler entry
// is always cleaned up when the user removes AI-Prowler.
// A missing task (exit code 1) is treated as success — it means
// the task was already removed or was never created, both fine.
// ============================================================
procedure RemoveStartupTask;
var
  ResultCode: Integer;
begin
  AppendUninstallLog('[StartupTask] === Removing logon startup task ===');
  AppendUninstallLog('[StartupTask] Task name: ' + STARTUP_TASK_NAME);

  Exec(ExpandConstant('{sys}\schtasks.exe'),
    '/Delete /F /TN "' + STARTUP_TASK_NAME + '"',
    '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  AppendUninstallLog('[StartupTask] schtasks /Delete exit code: ' + IntToStr(ResultCode));

  if ResultCode = 0 then
    AppendUninstallLog('[StartupTask] SUCCESS - startup task deleted.')
  else if ResultCode = 1 then
    // Exit code 1 = task not found — already gone, treat as success
    AppendUninstallLog('[StartupTask] Task not found (already removed or never created) - no action needed.')
  else
    AppendUninstallLog('[StartupTask] WARNING: Unexpected exit code ' + IntToStr(ResultCode) +
      '. If task still appears in Task Scheduler, delete "' + STARTUP_TASK_NAME + '" manually.');

  // --- VERIFICATION ---
  // If the query still finds it, something prevented deletion.
  Exec(ExpandConstant('{sys}\schtasks.exe'),
    '/Query /TN "' + STARTUP_TASK_NAME + '"',
    '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  if ResultCode <> 0 then
    AppendUninstallLog('[StartupTask] Verification: task confirmed REMOVED from Task Scheduler.')
  else
    AppendUninstallLog('[StartupTask] WARNING: Task still present after delete. ' +
      'Open Task Scheduler and manually delete "' + STARTUP_TASK_NAME + '".');

  AppendUninstallLog('[StartupTask] === Startup task removal complete ===');
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  PyFolder, ModelPath, TessSetup, TessFolder, TessTask, TessBat, RoamingPython, VCRedistPs: String;
  CfgFile: String;
  PsFile, PsContents: String;
  WaitSeconds, TessElapsed, TessResultCode: Integer;
  // 2026-11-02: the Claude Code CLI install step's variables were removed here — the step itself
  // went when AI-Prowler stopped using the Claude CLI (2026-11-01), and the compiler listed
  // them as "never used".
  // Hardened Tesseract install: retry loop + download validation + a real
  // functional check (tesseract.exe --version), not just folder existence.
  TessAttempt: Integer;
  TessFileSize: Int64;
  TessDownloadOK, TessInstallVerified: Boolean;
  TessExePath, TessVerBat, TessVerOutFile: String;
  // v8.1.14 fix: LoadStringFromFile's second (var) parameter is typed
  // AnsiString in Inno Setup's Pascal Script -- unlike a value parameter,
  // a var parameter requires an EXACT type match, so passing a plain
  // String (Unicode in Inno 6.x) here is a compile-time "Type mismatch".
  // AnsiString still works with Pos/Lowercase/Copy/Trim and concatenation.
  TessVerOutput: AnsiString;
  TessVerResultCode: Integer;
  TessMissingLangs: String;
  // v9.0.2: language pack download variables — used after NSIS install to
  // fetch any packs the base installer didn't include (spa is the main one;
  // eng ships with the NSIS installer but we check and repair it too).
  TessLangPsFile, TessLangPsContents: String;
  TessLangDownloadResult: Integer;
  MsgDummy: DWORD;
  PythonReady: Boolean;
  DefenderPs, DefenderPsFile: String;
  SacState: DWORD;
  SacErrCode: Integer;
begin
  if CurStep = ssPostInstall then
  begin
    // ----------------------------------------------------------
    // WINDOWS SMART APP CONTROL (SAC) DETECTION — warn BEFORE the long
    // Python/dependency install even starts, so a doomed install doesn't
    // waste 10+ minutes before the user finds out.
    //
    // SAC is a SEPARATE mechanism from Windows Defender's real-time
    // antivirus scanner (see the WINDOWS DEFENDER EXCLUSIONS block
    // further below) — Add-MpPreference exclusions have NO effect on it,
    // and this warning is NOT covered by that fix. SAC blocks unsigned/
    // low-reputation binaries by policy, independent of whether they're
    // actually malicious, and — unlike Defender AV — exposes NO
    // supported path-exclusion mechanism at all. Once pip installs
    // hundreds of unsigned compiled .pyd/.dll files from upstream
    // packages (charset_normalizer, numpy, torch, tokenizers, etc.), a
    // SAC-enforced machine will refuse to let Python load them, with a
    // "did not meet the Enterprise signing level requirements" Code
    // Integrity block.
    //
    // Found 2026-08-26 on a real install (Vicki): the popup she saw
    // read "md.cp311-win_amd64.pyd" (charset_normalizer's compiled
    // extension, misheard/reported as "MD.311"). Neither Get-MpThreat
    // nor Get-MpThreatDetection showed anything — this isn't a malware
    // detection, it's a policy block, logged instead as Event IDs
    // 3033/3077/3118 in Microsoft-Windows-CodeIntegrity/Operational.
    // Confirmed via VerifiedAndReputablePolicyState = 1 in the registry
    // (0 = off, 1 = on/enforcing, 2 = evaluation mode).
    //
    // The ONLY supported fix is the user turning SAC off themselves via
    // Windows Security > App & browser control > Smart App Control
    // settings > Off — there is no registry/PowerShell workaround
    // Microsoft supports, so we don't attempt one. On most non-Enterprise
    // Windows installs this is a ONE-WAY switch: once off, SAC cannot be
    // turned back on without a full Windows reset — so we warn clearly
    // and let the user decide, rather than silently working around it or
    // silently letting the install proceed toward a guaranteed failure.
    // Signing every third-party .pyd we ship is impractical (same
    // reasoning as the Defender exclusion block below); a proper
    // long-term fix means re-packaging AI-Prowler as a single signed
    // executable instead of raw pip-installed wheels — out of scope for
    // this release.
    // ----------------------------------------------------------
    begin
      SacState := 0;
      if RegQueryDWordValue(HKLM, 'SYSTEM\CurrentControlSet\Control\CI\Policy',
                             'VerifiedAndReputablePolicyState', SacState) then
      begin
        AppendInstallLog('[SAC] Smart App Control policy state: ' + IntToStr(SacState) +
                          ' (0=off, 1=on/enforcing, 2=evaluation)');
        if SacState = 1 then
        begin
          AppendInstallLog('[SAC] WARNING: Smart App Control is ON and enforcing. ' +
            'AI-Prowler''s Python dependencies (torch, numpy, tokenizers, charset_normalizer, ' +
            'etc.) include unsigned compiled extensions that Smart App Control will very ' +
            'likely block from loading, even though the install itself will appear to succeed.');

          // v9.1.x: offer a one-click deep link straight to the Smart App
          // Control settings page instead of just printing navigation
          // instructions. windowsdefender://smartapp/ is the documented
          // URI Windows Security itself registers for this exact page.
          // We CANNOT and deliberately do not attempt to flip the setting
          // for the user — Smart App Control's registry state is tied to a
          // signed, Secure-Boot-measured Code Integrity policy, and its
          // enforcement is intentionally only changeable through this UI
          // (if any installer could silently disable it, any malware
          // could too — that would defeat the feature's entire purpose).
          // ShellExecAsOriginalUser (not plain ShellExec) is required here:
          // this installer runs elevated (PrivilegesRequired=admin), and
          // UWP-hosted pages like Windows Security generally won't launch
          // correctly under an elevated integrity level — the URI needs to
          // open in the context of the actual logged-in user.
          if MsgBox(
            'Windows Smart App Control is turned on and enforcing on this PC.' + #13#10 + #13#10 +
            'AI-Prowler installs several Python packages (for search and AI features) that ' +
            'include compiled files Microsoft has not yet built up a reputation for. With ' +
            'Smart App Control on, Windows will likely BLOCK these files from running, even ' +
            'though this installer will complete normally.' + #13#10 + #13#10 +
            'Open Smart App Control settings now so you can turn it off before continuing?' + #13#10 + #13#10 +
            'Note: on many PCs a recent Windows update now allows turning it back on later ' +
            'without a full reset — but that capability is still rolling out gradually, so it ' +
            'may still be a one-way switch on this PC. The settings page will tell you more.',
            mbConfirmation, MB_YESNO) = IDYES then
          begin
            AppendInstallLog('[SAC] User chose to open Smart App Control settings.');
            if ShellExecAsOriginalUser('open', 'windowsdefender://smartapp/', '', '',
                                        SW_SHOWNORMAL, ewNoWait, SacErrCode) then
            begin
              AppendInstallLog('[SAC] Opened windowsdefender://smartapp/ for the user.');
              MsgBox(
                'Take your time in the window that just opened.' + #13#10 + #13#10 +
                'Turn Smart App Control off there, then come back and click OK here to ' +
                'continue installing AI-Prowler.',
                mbInformation, MB_OK);
            end
            else
              AppendInstallLog('[SAC] Could not open windowsdefender://smartapp/ (error code ' +
                IntToStr(SacErrCode) + '). User will need to navigate there manually: ' +
                'Windows Security > App & browser control > Smart App Control settings.');
          end
          else
            AppendInstallLog('[SAC] User declined to open Smart App Control settings.');

          if MsgBox(
            'Continue installing AI-Prowler now?' + #13#10 + #13#10 +
            'If Smart App Control is still on, some Python-dependent features may not work ' +
            'until you turn it off and reinstall — but the app itself will install normally.',
            mbConfirmation, MB_YESNO) = IDNO then
          begin
            AppendInstallLog('[SAC] User cancelled install after Smart App Control warning.');
            Abort;
          end;
          AppendInstallLog('[SAC] User chose to continue despite Smart App Control being on.');
        end;
      end
      else
        AppendInstallLog('[SAC] Could not read Smart App Control policy state ' +
          '(older Windows version, or key not present) — skipping check.');
    end;

    // ----------------------------------------------------------
    // PYTHON INSTALL  (progress 10 -> 30)
    // ----------------------------------------------------------
    // IMPORTANT: Assign PyFolder before the install block so the pre-install
    // cleanup check can use it.
    PyFolder := ExpandConstant(PY_FOLDER);

    // ---- PRE-INSTALL STATE CHECK ----
    // If python.exe already exists and the install is complete, skip the
    // installer entirely - no need to reinstall.
    // If the Python folder exists but python.exe is MISSING, a previous install
    // attempt left a broken partial state on disk. The Windows MSI engine sees
    // its own cached database entry, returns exit code 0 instantly without
    // writing any new files, and our wait loop then spins for the full timeout
    // finding nothing. Fix: delete the broken folder so the MSI is forced to
    // perform a genuine fresh installation.
    if FileExists(PyFolder + '\python.exe') and
       FileExists(PyFolder + '\python311.dll') and
       DirExists(PyFolder + '\Lib\encodings') then
    begin
      AppendInstallLog('[Python] Already fully installed at: ' + PyFolder);
      AppendInstallLog('[Python] Skipping installer, proceeding directly to pip steps.');
      EnsurePythonRegistryEntry;
    end
    else
    begin
      if DirExists(PyFolder) then
      begin
        AppendInstallLog('[Python] WARNING: Broken partial install detected at: ' + PyFolder);
        AppendInstallLog('[Python] python.exe present:      ' + BoolToStr(FileExists(PyFolder + '\python.exe')));
        AppendInstallLog('[Python] python311.dll present:   ' + BoolToStr(FileExists(PyFolder + '\python311.dll')));
        AppendInstallLog('[Python] Lib\encodings present:   ' + BoolToStr(DirExists(PyFolder + '\Lib\encodings')));
        AppendInstallLog('[Python] Deleting broken folder to force a clean MSI install...');
        if DelTree(PyFolder, True, True, True) then
          AppendInstallLog('[Python] Broken folder deleted successfully.')
        else
          AppendInstallLog('[Python] WARNING: Could not fully delete broken folder - install may still fail.');
        // Also remove the stale registry uninstall key that made the MSI think
        // Python was already present and return 0 without writing any files.
        if RegKeyExists(HKCU, 'Software\Microsoft\Windows\CurrentVersion\Uninstall\Python 3.11.8 (64-bit)') then
        begin
          RegDeleteKeyIncludingSubkeys(HKCU, 'Software\Microsoft\Windows\CurrentVersion\Uninstall\Python 3.11.8 (64-bit)');
          AppendInstallLog('[Python] Stale registry uninstall key removed from HKCU.');
        end;
      end
      else
        AppendInstallLog('[Python] No existing Python folder found - fresh install.');

      SetProgress(10, 'Installing Python 3.11.8...');
      ExecWithLogging(True, '[Python]',
        ExpandConstant('{app}\python-3.11.8-amd64.exe'),
        '/quiet InstallAllUsers=0 PrependPath=1 Include_pip=1');

    // Poll up to 600s for Python to be fully ready - not just folder present.
    // The MSI background process continues writing Lib\ files after returning.
    // We verify Python can actually execute by checking for python311.dll and
    // the encodings module directory which is the first thing Python loads.
    // 600s (10 min) is required for slow HDDs on older machines — the previous
    // 180s limit caused all pip steps to fail with 'Exec failed to start'
    // because python.exe had not yet appeared on disk when they ran.
    AppendInstallLog('[Python] Waiting for Python installation to fully complete (up to 600s)...');
    PythonReady := False;
    WaitSeconds := 0;
    while (WaitSeconds < 600) and not PythonReady do
    begin
      if DirExists(PyFolder) and
         FileExists(PyFolder + '\python.exe') and
         FileExists(PyFolder + '\python311.dll') and
         DirExists(PyFolder + '\Lib\encodings') then
      begin
        PythonReady := True;
        AppendInstallLog('[Python] Ready after ' + IntToStr(WaitSeconds) + 's - all required files present.');
      end
      else
      begin
        Sleep(1000);
        WaitSeconds := WaitSeconds + 1;
        // Cap progress at 29% so this bar segment never overflows into the
        // pip/requirements segment regardless of how long the wait takes.
        if (10 + (WaitSeconds div 3)) < 29 then
          SetProgress(10 + (WaitSeconds div 3), 'Waiting for Python to finish installing... (' + IntToStr(WaitSeconds) + 's)')
        else
          SetProgress(29, 'Waiting for Python to finish installing... (' + IntToStr(WaitSeconds) + 's)');
      end;
    end;

    if not PythonReady then
    begin
      // Log exactly which files are present/missing to make the next
      // troubleshooting step obvious from the log alone.
      AppendInstallLog('[Python] TIMEOUT - Python not ready after 600s. Diagnosing...');
      AppendInstallLog('[Python]   Folder exists:          ' + BoolToStr(DirExists(PyFolder)));
      AppendInstallLog('[Python]   python.exe present:     ' + BoolToStr(FileExists(PyFolder + '\python.exe')));
      AppendInstallLog('[Python]   python311.dll present:  ' + BoolToStr(FileExists(PyFolder + '\python311.dll')));
      AppendInstallLog('[Python]   Lib\encodings present:  ' + BoolToStr(DirExists(PyFolder + '\Lib\encodings')));
      SetProgress(30, 'Python install timed out after 600s - pip steps may fail.');
    end
    else
    begin
      // Extra 2s buffer for DLL registration to complete after files appear
      Sleep(2000);
      // Ensure the registry uninstall entry exists for clean uninstall
      EnsurePythonRegistryEntry;
    end;
    end; // end install-branch (else block from pre-install check)

    // ----------------------------------------------------------
    // PIP UPGRADE  (progress 30 -> 45)
    // Guard: skip all pip steps if python.exe is still missing after the
    // wait loop. Without this guard every ExecPython call silently reports
    // 'Exec failed to start' with no explanation, which is hard to diagnose.
    // This guard also covers torch and torchvision below.
    // ----------------------------------------------------------
    if not FileExists(PyFolder + '\python.exe') then
    begin
      AppendInstallLog('[Python] python.exe NOT FOUND at: ' + PyFolder + '\python.exe');
      AppendInstallLog('[Python] Skipping pip upgrade, requirements, torch, and torchvision steps.');
      AppendInstallLog('[Python] ACTION REQUIRED: Re-run the installer. The broken Python folder');
      AppendInstallLog('[Python] will be cleaned up automatically on the next install attempt.');
      SetProgress(75, 'Python missing - pip steps skipped. Re-run installer to fix.');
    end
    else
    begin
      SetProgress(30, 'Upgrading pip...');
      ExecPython('[Python] Pip upgrade', PyFolder, '-m pip install --upgrade pip');

      // ----------------------------------------------------------
      // ROAMING PYTHON PACKAGES CLEANUP
      // Old package versions (e.g. huggingface-hub) installed by previous
      // AI-Prowler versions accumulate in %APPDATA%\Roaming\Python\Python311\
      // and survive a full Python uninstall + reinstall because the uninstaller
      // only removes the Local Python folder. Python searches Roaming BEFORE
      // Local in sys.path when PYTHONNOUSERSITE is not set - and even though
      // we set PYTHONNOUSERSITE=1 in the registry and broadcast WM_SETTINGCHANGE,
      // Explorer may not have processed the broadcast before the user first
      // launches the app. Old Roaming packages then override our freshly
      // installed pinned versions, causing the Errno 22 double-backslash bug
      // to reappear on the very first run after a clean reinstall.
      // Deleting the Roaming Python 3.11 folder here removes all stale packages
      // before we install the correct pinned versions to Local site-packages.
      // ----------------------------------------------------------
      RoamingPython := GetEnv('APPDATA') + '\Python\Python311';
      if DirExists(RoamingPython) then
      begin
        AppendInstallLog('[Roaming] Removing stale Roaming Python packages: ' + RoamingPython);
        if DelTree(RoamingPython, True, True, True) then
          AppendInstallLog('[Roaming] Roaming Python packages removed successfully.')
        else
          AppendInstallLog('[Roaming] WARNING: Could not fully remove Roaming Python packages.');
      end
      else
        AppendInstallLog('[Roaming] No Roaming Python packages found - nothing to clean.');

      // ----------------------------------------------------------
      // HUGGINGFACE CACHE CLEANUP  (before requirements install)
      // A corrupted or incompatible cached model from a previous install
      // causes Errno 22 Invalid argument on Windows — huggingface_hub
      // returns a path with a trailing backslash and sentence-transformers
      // appends another one, producing a double-backslash path that Windows
      // rejects. Deleting the cached model here forces a clean re-download
      // using the pinned package versions in requirements.txt.
      // Only the sentence-transformers model subfolder is deleted — the rest
      // of the HuggingFace cache (e.g. other models) is left untouched.
      // ----------------------------------------------------------
      ModelPath := ExpandConstant('{%USERPROFILE}') +
        '\.cache\huggingface\hub\models--sentence-transformers--all-MiniLM-L6-v2';
      if DirExists(ModelPath) then
      begin
        AppendInstallLog('[Cache] Deleting stale HuggingFace model cache: ' + ModelPath);
        if DelTree(ModelPath, True, True, True) then
          AppendInstallLog('[Cache] HuggingFace model cache deleted - will re-download clean copy.')
        else
          AppendInstallLog('[Cache] WARNING: Could not fully delete HuggingFace cache - Errno 22 may persist.');
      end
      else
        AppendInstallLog('[Cache] No stale HuggingFace model cache found - nothing to clean.');

      // ----------------------------------------------------------
      // SET HF_HUB_CACHE USER ENVIRONMENT VARIABLE
      // On some Windows configurations huggingface-hub derives the cache path
      // via string operations that leave a trailing backslash on the snapshot
      // directory. sentence-transformers then appends a filename using
      // os.path.join, producing "...\<hash>\\filename" — the double backslash
      // that Windows rejects with Errno 22 Invalid argument.
      // Setting HF_HUB_CACHE bypasses that code path entirely: huggingface-hub
      // reads the env var directly and uses it as-is, with no home-dir
      // expansion or string concatenation that could introduce a trailing slash.
      // Stored as REG_EXPAND_SZ so %USERPROFILE% expands correctly at runtime.
      // ----------------------------------------------------------
      RegWriteExpandStringValue(HKCU, 'Environment', 'HF_HUB_CACHE',
        '%USERPROFILE%\.cache\huggingface\hub');
      AppendInstallLog('[Cache] Set HF_HUB_CACHE env var -> %USERPROFILE%\.cache\huggingface\hub');

      // ----------------------------------------------------------
      // SET PYTHONNOUSERSITE USER ENVIRONMENT VARIABLE
      // This machine has packages in BOTH Local and Roaming site-packages.
      // Python searches both and Roaming (old pre-existing versions) can
      // silently override the pinned versions we just installed.
      // PYTHONNOUSERSITE=1 tells Python to ignore Roaming site-packages.
      // ----------------------------------------------------------
      RegWriteStringValue(HKCU, 'Environment', 'PYTHONNOUSERSITE', '1');
      AppendInstallLog('[Env] Set PYTHONNOUSERSITE=1 to prevent Roaming site-packages interference.');

      // ----------------------------------------------------------
      // BROADCAST WM_SETTINGCHANGE  (critical - do this after ALL env writes)
      // Env vars written to HKCU\Environment are only picked up by running
      // processes if they receive WM_SETTINGCHANGE. Without this, Explorer
      // keeps its login-time env copy and AI-Prowler launched from the desktop
      // shortcut won't see HF_HUB_CACHE or PYTHONNOUSERSITE until reboot.
      // Inno Setup only auto-broadcasts this for its own PATH changes - NOT
      // for arbitrary env var writes like ours.
      // ----------------------------------------------------------
      SendMessageTimeoutA(HWND_BROADCAST, WM_SETTINGCHANGE, 0,
        'Environment', SMTO_ABORTIFHUNG, 5000, MsgDummy);
      AppendInstallLog('[Env] Broadcast WM_SETTINGCHANGE - running processes will now see new env vars.');

      // ----------------------------------------------------------
      // WINDOWS DEFENDER EXCLUSIONS  (progress 33 — BEFORE dependency install)
      // MOVED HERE 2026-08-26 — was previously the very last step of the
      // whole installer (progress 99), which was too late by the time it
      // mattered. Python pip-installed compiled extensions (.pyd, .dll) are
      // not signed by us — they come from upstream packages like cffi,
      // numpy, torch, onnxruntime, chromadb, Pillow, tokenizers, etc. —
      // and Windows Defender's real-time protection reputation-checks each
      // binary individually, scanning it the moment pip writes it to disk.
      // (This exclusion is specifically for Defender's AV scanner — Smart
      // App Control is a separate mechanism with no exclusion mechanism
      // at all; see the SAC DETECTION block above, added the same day
      // this comment was corrected, for that half of the picture.)
      // Real-time protection can flag and quarantine/delete a file outright,
      // not just delay it; an exclusion added afterward only stops FUTURE
      // scans, it cannot undo a quarantine that already happened. Since the
      // "Installing Python dependencies" step below writes hundreds of
      // files — including torch's ~122 MB wheel — into site-packages, the
      // exclusion has to exist BEFORE that step runs, not after.
      //
      // Confirmed on a real install (Vicki, 2026-08-26): install_log.txt
      // showed this exclusion step completing successfully at its old
      // position, but startup.log showed AI-Prowler dying immediately
      // after "importing rag_preprocessor (ChromaDB + sentence_transformers)
      // ..." — consistent with a torch/onnxruntime/tokenizers native
      // extension having already been quarantined during the earlier,
      // unprotected pip install. Same root-cause class as the documented
      // Tesseract tessdata scan-lock issue elsewhere in this file (search
      // "ROOT CAUSE OF SPA.TRAINEDDATA FAILURE") — that one is handled with
      // a Sleep() since it's only a few large files taking a few seconds to
      // clear; this one needed the exclusion to exist pre-emptively since a
      // full quarantine can't be waited out.
      //
      // Signing thousands of third-party .pyd files is impractical, so
      // we exclude the Python site-packages tree and the AI-Prowler app
      // folder from real-time scanning instead. Both are read-only after
      // install and contain no user data.
      //
      // Add-MpPreference requires elevation — we already run elevated
      // (PrivilegesRequired=admin) so no extra UAC prompt is needed.
      // ----------------------------------------------------------
      SetProgress(33, 'Configuring Windows Defender exclusions...');
      begin
        DefenderPsFile := MakeTempFile('defender_excl');
        DefenderPsFile := Copy(DefenderPsFile, 1, Length(DefenderPsFile) - 4) + '.ps1';
        DefenderPs :=
          '$ErrorActionPreference = "SilentlyContinue"' + #13#10 +
          '$sitePackages = "$env:LOCALAPPDATA\Programs\Python\Python311\Lib\site-packages"' + #13#10 +
          '$appFolder    = "' + ExpandConstant('{app}') + '"' + #13#10 +
          '$stateFolder  = "$env:USERPROFILE\.ai-prowler"' + #13#10 +
          'try {' + #13#10 +
          '    Add-MpPreference -ExclusionPath $sitePackages' + #13#10 +
          '    Add-MpPreference -ExclusionPath $appFolder' + #13#10 +
          '    Add-MpPreference -ExclusionPath $stateFolder' + #13#10 +
          '    Write-Host "Defender exclusions added for: $sitePackages"' + #13#10 +
          '    Write-Host "Defender exclusions added for: $appFolder"' + #13#10 +
          '    Write-Host "Defender exclusions added for: $stateFolder"' + #13#10 +
          '} catch {' + #13#10 +
          '    Write-Host "WARNING: Could not add Defender exclusions: $_"' + #13#10 +
          '    Write-Host "Add these paths manually in Windows Security > Virus & threat protection > Exclusions:"' + #13#10 +
          '    Write-Host "  $sitePackages"' + #13#10 +
          '    Write-Host "  $appFolder"' + #13#10 +
          '}' + #13#10;
        SaveStringToFile(DefenderPsFile, DefenderPs, False);
        ExecWithLogging(True, '[Defender]', 'powershell.exe',
          '-NoProfile -ExecutionPolicy Bypass -File "' + DefenderPsFile + '"');
        DeleteFileIfExists(DefenderPsFile);
        AppendInstallLog('[Defender] Exclusion step complete (added before dependency install this time).');
      end;

      // ----------------------------------------------------------
      // REQUIREMENTS  (progress 45 -> 65)
      // ----------------------------------------------------------
      SetProgress(45, 'Installing Python dependencies...');
      ExecPython('[Python] Requirements', PyFolder,
        '-m pip install -r "' + ExpandConstant('{app}\requirements.txt') + '"');

      // ----------------------------------------------------------
      // EMBEDDING MODEL WARM-UP  (progress 55 -> 60)
      //
      // v8.1.9 fix: the HUGGINGFACE CACHE CLEANUP step above deliberately
      // deletes any existing cached embedding model (to dodge the Errno 22
      // double-backslash bug on Windows) but, before this step, NOTHING
      // ever re-downloaded it during install — every other setup action
      // here (pip installs, PyTorch, Tesseract, Cloudflared) logs an
      // explicit SUCCESS/FAILURE, but the ~90 MB embedding-model download
      // was silently deferred entirely to the FIRST time the running app
      // actually needed it (clicking Update All), with no verification
      // and no visibility here in the install log if that first live
      // attempt failed. A user could complete a "successful" install and
      // still hit an immediate, confusing "Embedding Model Not Ready"
      // wall on first use, with no way to tell from the install log
      // whether that was expected or an actual problem.
      //
      // This step downloads and caches the same model
      // (sentence-transformers/all-MiniLM-L6-v2) the app itself loads via
      // rag_preprocessor.get_chroma_client(), using the exact same
      // ExecPython helper (and therefore the same HF_HUB_CACHE env var)
      // every other Python step here already uses — so a fresh install's
      // very first "Update All" click finds the model already cached
      // in under a second, instead of being the first live download
      // attempt. Deliberately non-fatal: ExecPython logs SUCCESS/FAILURE
      // like every other step but never aborts the installer on failure
      // (a transient network hiccup here shouldn't block installation) —
      // the app's own in-GUI retry (added alongside this fix) is the
      // fallback if this step doesn't complete for any reason.
      // ----------------------------------------------------------
      SetProgress(55, 'Downloading embedding model (used for search)...');
      ExecPython('[Embedding] Model warm-up', PyFolder,
        '-c "from sentence_transformers import SentenceTransformer; ' +
        'SentenceTransformer(''sentence-transformers/all-MiniLM-L6-v2''); ' +
        'print(''Embedding model cached successfully'')"');

      // ----------------------------------------------------------
      // PYTORCH  (progress 65 -> 75)
      // Detect NVIDIA GPU via registry  -  install CUDA build if found,
      // CPU-only build otherwise. This keeps the install lean on machines
      // without a GPU while still giving CUDA acceleration where available.
        // ----------------------------------------------------------
        // VISUAL C++ REDISTRIBUTABLE  (before PyTorch, progress 63 -> 65)
        //
        // PyTorch (torch\lib\c10.dll) requires the Microsoft Visual C++
        // 2019/2022 x64 Runtime. On fresh Windows installs - especially
        // headless server boxes with no other software - this runtime is
        // absent and torch fails at startup with WinError 1114:
        //   'DLL initialization routine failed. Error loading c10.dll'
        //
        // Detection: VC++ 2022 x64 runtime writes a registry key at
        //   HKLM\SOFTWARE\Microsoft\VisualStudio\14.0\VC\Runtimes\x64
        // If absent, download and silently install via PowerShell.
        // If already present (common on desktop machines), skip silently.
        // ----------------------------------------------------------
        SetProgress(63, 'Checking Visual C++ 2022 runtime (required by PyTorch)...');
        AppendInstallLog('[VCRedist] === Checking Visual C++ 2022 x64 runtime ===');
        if not RegKeyExists(HKLM, 'SOFTWARE\Microsoft\VisualStudio\14.0\VC\Runtimes\x64') then
        begin
          AppendInstallLog('[VCRedist] Runtime NOT found - downloading and installing silently...');
          SetProgress(64, 'Downloading Visual C++ 2022 runtime...');
          VCRedistPs := MakeTempFile('vcredist');
          VCRedistPs := Copy(VCRedistPs, 1, Length(VCRedistPs) - 4) + '.ps1';
          SaveStringToFile(VCRedistPs,
            '$ErrorActionPreference = "Stop"' + #13#10 +
            'try {' + #13#10 +
            '  $out = "$env:TEMP\vc_redist.x64.exe"' + #13#10 +
            '  Invoke-WebRequest -Uri "https://aka.ms/vs/17/release/vc_redist.x64.exe" -OutFile $out -UseBasicParsing' + #13#10 +
            '  Start-Process -FilePath $out -ArgumentList @("/install","/quiet","/norestart") -Wait' + #13#10 +
            '  Remove-Item $out -Force -ErrorAction SilentlyContinue' + #13#10 +
            '  Write-Host "VC++ 2022 runtime installed successfully."' + #13#10 +
            '} catch {' + #13#10 +
            '  Write-Host "WARNING: VC++ runtime install failed: $_"' + #13#10 +
            '}' + #13#10,
            False);
          ExecWithLogging(True, '[VCRedist]', 'powershell.exe',
            '-NoProfile -ExecutionPolicy Bypass -File "' + VCRedistPs + '"');
          DeleteFileIfExists(VCRedistPs);
          if RegKeyExists(HKLM, 'SOFTWARE\Microsoft\VisualStudio\14.0\VC\Runtimes\x64') then
            AppendInstallLog('[VCRedist] SUCCESS - VC++ 2022 x64 runtime installed.')
          else
            AppendInstallLog('[VCRedist] WARNING: Runtime registry key still absent. ' +
              'PyTorch may fail with WinError 1114. ' +
              'Manual fix: https://aka.ms/vs/17/release/vc_redist.x64.exe');
        end
        else
          AppendInstallLog('[VCRedist] VC++ 2022 x64 runtime already present - skipping.');

      // ----------------------------------------------------------
      if RegKeyExists(HKLM, 'SOFTWARE\NVIDIA Corporation\Global') or
         RegKeyExists(HKLM, 'SYSTEM\CurrentControlSet\Services\nvlddmkm') then
      begin
        AppendInstallLog('[Torch] NVIDIA GPU detected - installing CUDA 12.8 build (cu128)...');
        SetProgress(65, 'NVIDIA GPU detected - installing PyTorch (CUDA 12.8)...');
        ExecPython('[Python] Torch', PyFolder,
          '-m pip install torch --index-url https://download.pytorch.org/whl/cu128 --force-reinstall --no-deps');
        // pytesseract pulls torchvision in via sentence-transformers deps.
        // That PyPI build is compiled against a different torch version and
        // causes 'Entry Point Not Found' (torchvision\_C.pyd) on launch.
        // Force-reinstall from the same CUDA 12.8 index so both match.
        // cu128 also provides full Blackwell (RTX 50xx) kernel support.
        AppendInstallLog('[Torch] Reinstalling torchvision from CUDA 12.8 index to match torch...');
        SetProgress(70, 'Reinstalling torchvision to match CUDA 12.8 PyTorch...');
        ExecPython('[Python] Torchvision', PyFolder,
          '-m pip install torchvision --index-url https://download.pytorch.org/whl/cu128 --force-reinstall --no-deps');
      end
      else
      begin
        AppendInstallLog('[Torch] No NVIDIA GPU detected - installing CPU build...');
        SetProgress(65, 'No GPU detected - installing PyTorch (CPU)...');
        ExecPython('[Python] Torch', PyFolder,
          '-m pip install torch');
        // Reinstall torchvision to ensure it matches the CPU torch version.
        AppendInstallLog('[Torch] Reinstalling torchvision to match CPU torch...');
        SetProgress(70, 'Reinstalling torchvision to match CPU PyTorch...');
        ExecPython('[Python] Torchvision', PyFolder,
          '-m pip install torchvision --force-reinstall --no-deps');
      end;

      // ----------------------------------------------------------
      // MCP SDK  (progress 76)
      // Install the FastMCP package so ai_prowler_mcp.py can run as an
      // MCP server for Claude Desktop.  The package is small (~a few MB)
      // and installs quickly.  Skipped automatically if already present.
      // ----------------------------------------------------------
      SetProgress(76, 'Installing MCP SDK for Claude Desktop integration...');
      AppendInstallLog('[MCP] Installing mcp package (FastMCP)...');
      ExecPython('[MCP] pip install mcp', PyFolder, '-m pip install mcp');

      // uvicorn: ASGI server for the HTTP MCP transport (Remote Access feature)
      AppendInstallLog('[Remote] Installing uvicorn for HTTP MCP transport...');
      ExecPython('[Remote] pip install uvicorn', PyFolder, '-m pip install uvicorn>=0.29.0');

      // ----------------------------------------------------------
      // EXCEL SUPPORT
      // openpyxl handles modern .xlsx files (Excel 2007+).
      // xlrd handles legacy .xls files (BIFF8, Excel 97-2003).
      // Both are required for proper spreadsheet indexing.
      // Without them, Excel files produce unreadable binary garbage.
      // ----------------------------------------------------------
      SetProgress(77, 'Installing Excel support (openpyxl, xlrd)...');
      AppendInstallLog('[Excel] Installing openpyxl for .xlsx support...');
      ExecPython('[Excel] pip install openpyxl', PyFolder, '-m pip install openpyxl>=3.1.0');
      AppendInstallLog('[Excel] Installing xlrd for .xls support...');
      ExecPython('[Excel] pip install xlrd', PyFolder, '-m pip install xlrd>=2.0.1');

      // ----------------------------------------------------------
      // DOCUMENT FORMAT SUPPORT
      // python-pptx : modern .pptx PowerPoint files
      // beautifulsoup4: strips HTML tags for clean .html indexing
      // striprtf      : removes RTF control codes from .rtf files
      // odfpy         : extracts text from .odt OpenDocument files
      // Without these, the above formats produce unreadable garbage
      // or heavy noise that degrades search quality.
      // ----------------------------------------------------------
      SetProgress(78, 'Installing document format support (pptx, html, rtf, odt)...');
      AppendInstallLog('[Formats] Installing python-pptx for .pptx support...');
      ExecPython('[Formats] pip install python-pptx', PyFolder, '-m pip install python-pptx>=0.6.21');
      AppendInstallLog('[Formats] Installing beautifulsoup4 for .html support...');
      ExecPython('[Formats] pip install beautifulsoup4', PyFolder, '-m pip install beautifulsoup4>=4.12.0');
      AppendInstallLog('[Formats] Installing striprtf for .rtf support...');
      ExecPython('[Formats] pip install striprtf', PyFolder, '-m pip install striprtf>=0.0.26');
      AppendInstallLog('[Formats] Installing odfpy for .odt support...');
      ExecPython('[Formats] pip install odfpy', PyFolder, '-m pip install odfpy>=1.4.1');

      // ----------------------------------------------------------
      // ACTION TOOLS — FIELD SERVICE AUTOMATION
      // Free tools (weather, routing, maps URL) need no extra packages.
      // Spreadsheet tools use openpyxl (installed via requirements.txt).
      // ----------------------------------------------------------

      // (2026-10-02: the step that wrote claude_desktop_config_snippet.json —
      // a copy-and-paste repair aid nobody could realistically use — was
      // removed. The AUTO-CONFIGURE step below writes the real Claude Desktop
      // config itself, and [InstallDelete] removes an old snippet on upgrade.)

      // ----------------------------------------------------------
      // AUTO-CONFIGURE CLAUDE DESKTOP  (progress 77)
      // Uses PowerShell JSON merge to write the AI-Prowler entry
      // directly into %APPDATA%\Claude\claude_desktop_config.json.
      // Handles all cases safely:
      //   - Config file doesn't exist yet  -> creates it
      //   - Config has no mcpServers key   -> adds it
      //   - Config has other MCP servers   -> preserves them
      //   - AI-Prowler entry already there -> updates paths in place
      // Kills Claude Desktop first so it can't overwrite our edits
      // on exit.  User just (re)launches Claude Desktop once to activate.
      // ----------------------------------------------------------
      SetProgress(77, 'Configuring Claude Desktop MCP integration...');
      AppendInstallLog('[MCP] Writing AI-Prowler entry into Claude Desktop config...');

      PsFile := MakeTempFile('mcp_config');
      PsFile := Copy(PsFile, 1, Length(PsFile) - 4) + '.ps1';

      PsContents :=
        '$ErrorActionPreference = "Continue"' + #13#10 +
        '# Stop Claude Desktop so our config edit takes effect on next launch' + #13#10 +
        'Get-Process -Name "Claude" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue' + #13#10 +
        'Start-Sleep -Milliseconds 500' + #13#10 +
        '$configDir  = [Environment]::GetFolderPath("ApplicationData") + "\Claude"' + #13#10 +
        '$configFile = $configDir + "\claude_desktop_config.json"' + #13#10 +
        '$pythonExe  = "' + PyFolder + '\python.exe"' + #13#10 +
        '$scriptArg  = "' + ExpandConstant('{app}') + '\ai_prowler_mcp.py"' + #13#10 +
        'if (-not (Test-Path $configDir)) {' + #13#10 +
        '    New-Item -ItemType Directory -Path $configDir -Force | Out-Null' + #13#10 +
        '    Write-Host "Created Claude config directory." }' + #13#10 +
        'if (Test-Path $configFile) {' + #13#10 +
        '    try   { $config = Get-Content $configFile -Raw -Encoding UTF8 | ConvertFrom-Json' + #13#10 +
        '            Write-Host "Loaded existing Claude Desktop config." }' + #13#10 +
        '    catch { Write-Host "WARNING: Could not parse existing config - creating fresh."' + #13#10 +
        '            $config = [PSCustomObject]@{} }' + #13#10 +
        '} else {' + #13#10 +
        '    $config = [PSCustomObject]@{}' + #13#10 +
        '    Write-Host "No existing config - creating new." }' + #13#10 +
        'if (-not $config.PSObject.Properties["mcpServers"]) {' + #13#10 +
        '    Add-Member -InputObject $config -NotePropertyName "mcpServers" -NotePropertyValue ([PSCustomObject]@{}) }' + #13#10 +
        '$entry = [PSCustomObject]@{' + #13#10 +
        '    command = $pythonExe' + #13#10 +
        '    args    = @($scriptArg)' + #13#10 +
        '    env     = [PSCustomObject]@{ PYTHONNOUSERSITE = "1"; PYTHONIOENCODING = "utf-8" } }' + #13#10 +
        'if ($config.mcpServers.PSObject.Properties["AI-Prowler"]) {' + #13#10 +
        '    $config.mcpServers."AI-Prowler" = $entry' + #13#10 +
        '    Write-Host "Updated existing AI-Prowler MCP entry." }' + #13#10 +
        'else {' + #13#10 +
        '    Add-Member -InputObject $config.mcpServers -NotePropertyName "AI-Prowler" -NotePropertyValue $entry' + #13#10 +
        '    Write-Host "Added new AI-Prowler MCP entry." }' + #13#10 +
        '$output = $config | ConvertTo-Json -Depth 10' + #13#10 +
        '$utf8NoBom = New-Object System.Text.UTF8Encoding $false' + #13#10 +
        '[System.IO.File]::WriteAllText($configFile, $output, $utf8NoBom)' + #13#10 +
        'Write-Host "Claude Desktop config updated: $configFile"' + #13#10;

      SaveStringToFile(PsFile, PsContents, False);
      AppendInstallLog('[MCP] Auto-config script: ' + PsFile);
      ExecWithLogging(True, '[MCP] Auto-config', 'powershell.exe',
        '-NoProfile -ExecutionPolicy Bypass -File "' + PsFile + '"');
      DeleteFileIfExists(PsFile);

    end; // end python.exe guard (pip + requirements + torch + torchvision + mcp)

    // ----------------------------------------------------------
    // CLAUDE DESKTOP  (progress 78 -> 82)
    // Downloads and installs Claude Desktop via MSIX if not already
    // present.  The MSIX is the only reliable silent install on
    // Windows 11 — the EXE installer is currently broken (redirects
    // to Store and fails).  MSIX installs as a Store app under
    // %LOCALAPPDATA%\Packages\Claude_* which our MCP auto-config
    // already handles.  Skipped if any Claude_* package folder exists.
    // NOTE: User must sign in to Claude Desktop once after first launch.
    // ----------------------------------------------------------
      begin
        PsFile := MakeTempFile('claude_check');
        PsFile := Copy(PsFile, 1, Length(PsFile) - 4) + '.ps1';
        PsContents :=
          '$found = Get-ChildItem "$env:LOCALAPPDATA\Packages" -Directory -Filter "Claude_*"' +
            ' -ErrorAction SilentlyContinue | Select-Object -First 1' + #13#10 +
          'if ($found) { Write-Host "FOUND" } else { Write-Host "NOT_FOUND" }' + #13#10;
        SaveStringToFile(PsFile, PsContents, False);
        // Script is created here but run later; delete it after the installer
        // is fully done with it to avoid accumulating stale .ps1 files in logs/.
        DeleteFileIfExists(PsFile);
      end;

    begin
      // Run the check script and read its output to decide whether to install
      // We re-use the ExecPython pattern but via cmd so we can capture output
      // Use a simple file-existence check instead: if any Claude_* folder exists skip
      if not DirExists(ExpandConstant('{%LOCALAPPDATA}') + '\Packages') then
        AppendInstallLog('[ClaudeDesktop] Packages folder not found - assuming fresh Windows, will install.')
      else
        AppendInstallLog('[ClaudeDesktop] Packages folder found - checking for Claude_* ...');
    end;

    // Use Pascal to check for any Claude_* subfolder
    begin
      // FindFirst across Packages\Claude_* — if anything found, skip install
      // Inno Setup Pascal doesn't have glob FindFirst so we check via a PS one-liner
      // that writes a flag file we can test
      PsFile := MakeTempFile('claude_detect');
      PsFile := Copy(PsFile, 1, Length(PsFile) - 4) + '.ps1';
      PsContents :=
        '$pkg = Get-ChildItem "$env:LOCALAPPDATA\Packages" -Directory -Filter "Claude_*"' +
          ' -ErrorAction SilentlyContinue | Select-Object -First 1' + #13#10 +
        'if ($pkg) {' + #13#10 +
        '    Write-Host "Claude Desktop already installed: $($pkg.FullName)"' + #13#10 +
        '    exit 0 }' + #13#10 +
        'Write-Host "Claude Desktop not found - installing via MSIX..."' + #13#10 +
        '$msix = [System.IO.Path]::GetTempFileName() -replace "\.tmp$",".msix"' + #13#10 +
        '[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12' + #13#10 +
        'try {' + #13#10 +
        '    $wc = New-Object System.Net.WebClient' + #13#10 +
        '    Write-Host "Downloading Claude Desktop MSIX..."' + #13#10 +
        '    $wc.DownloadFile("' + CLAUDE_DESKTOP_URL + '", $msix)' + #13#10 +
        '    Write-Host "Download complete: $msix ($([math]::Round((Get-Item $msix).Length/1MB,1)) MB)"' + #13#10 +
        '} catch {' + #13#10 +
        '    Write-Host "WARNING: Download failed: $_"' + #13#10 +
        '    exit 1 }' + #13#10 +
        'try {' + #13#10 +
        '    Write-Host "Installing MSIX package..."' + #13#10 +
        '    Add-AppxPackage -Path $msix -ErrorAction Stop' + #13#10 +
        '    Write-Host "Claude Desktop installed successfully."' + #13#10 +
        '} catch {' + #13#10 +
        '    Write-Host "WARNING: MSIX install failed: $_"' + #13#10 +
        '    Write-Host "User can install Claude Desktop manually from https://claude.ai/download"' + #13#10 +
        '} finally {' + #13#10 +
        '    Remove-Item $msix -ErrorAction SilentlyContinue }' + #13#10;

      SaveStringToFile(PsFile, PsContents, False);
      SetProgress(78, 'Installing Claude Desktop...');
      AppendInstallLog('[ClaudeDesktop] Running install script: ' + PsFile);
      ExecWithLogging(True, '[ClaudeDesktop]', 'powershell.exe',
        '-NoProfile -ExecutionPolicy Bypass -File "' + PsFile + '"');
      DeleteFileIfExists(PsFile);
      SetProgress(82, 'Claude Desktop ready.');

      // ----------------------------------------------------------
      // CLAUDE DESKTOP SHORTCUT
      // MSIX installs only add to Start Menu — no desktop shortcut.
      // This PS step finds Claude.exe dynamically inside the Packages
      // folder and creates a desktop shortcut for the current user.
      // Also pins to taskbar via the shell verb (best-effort — Windows
      // removed the reliable pin API in Win10 1809 so we use the
      // shell verb fallback which works on most machines).
      // ----------------------------------------------------------
      AppendInstallLog('[ClaudeDesktop] Creating desktop shortcut...');
      PsFile := MakeTempFile('claude_shortcut');
      PsFile := Copy(PsFile, 1, Length(PsFile) - 4) + '.ps1';
      PsContents :=
        '$ErrorActionPreference = "Continue"' + #13#10 +
        '# Find Claude.exe inside the Store package folder' + #13#10 +
        '$pkg = Get-ChildItem "$env:LOCALAPPDATA\Packages" -Directory -Filter "Claude_*"' +
          ' -ErrorAction SilentlyContinue | Select-Object -First 1' + #13#10 +
        'if (-not $pkg) { Write-Host "Claude package folder not found - skipping shortcut."; exit 0 }' + #13#10 +
        '$claudeExe = Get-ChildItem $pkg.FullName -Recurse -Filter "Claude.exe"' +
          ' -ErrorAction SilentlyContinue | Select-Object -First 1' + #13#10 +
        'if (-not $claudeExe) { Write-Host "Claude.exe not found in package - skipping shortcut."; exit 0 }' + #13#10 +
        'Write-Host "Found Claude.exe: $($claudeExe.FullName)"' + #13#10 +
        '# Create desktop shortcut' + #13#10 +
        '$desktop  = [Environment]::GetFolderPath("Desktop")' + #13#10 +
        '$shortcut = "$desktop\Claude.lnk"' + #13#10 +
        '$wsh = New-Object -ComObject WScript.Shell' + #13#10 +
        '$lnk = $wsh.CreateShortcut($shortcut)' + #13#10 +
        '$lnk.TargetPath      = $claudeExe.FullName' + #13#10 +
        '$lnk.WorkingDirectory = $claudeExe.DirectoryName' + #13#10 +
        '$lnk.Description     = "Claude Desktop"' + #13#10 +
        '$lnk.Save()' + #13#10 +
        'Write-Host "Desktop shortcut created: $shortcut"' + #13#10;

      SaveStringToFile(PsFile, PsContents, False);
      AppendInstallLog('[ClaudeDesktop] Shortcut script: ' + PsFile);
      ExecWithLogging(True, '[ClaudeDesktop] Shortcut', 'powershell.exe',
        '-NoProfile -ExecutionPolicy Bypass -File "' + PsFile + '"');
      DeleteFileIfExists(PsFile);
    end;

    // ----------------------------------------------------------
    // TESSERACT OCR  (progress 83 -> 87)  —  HARDENED (v8.1.13)
    // Download and silently install UB-Mannheim Tesseract 5.x.
    // Required for OCR of scanned PDFs and image files.
    // Skipped if already installed (registry key check).
    //
    // HARDENING (this install was previously "hit or miss" — a single
    // network hiccup or AV scan delay meant no retry, and the only
    // detection was a scan of the folder existing, not the binary
    // actually working):
    //   1. Up to 3 attempts, with a short backoff between them.
    //   2. Download size is validated (>= 30 MB) before running the
    //      installer — a truncated/blocked download (e.g. an HTML
    //      error page saved as .exe by a captive portal) is caught
    //      here instead of silently failing the NSIS install later.
    //   3. Success is now "tesseract.exe exists AND runs and prints a
    //      version string" — not just "the folder exists". A partial
    //      extraction (folder created, binary missing or corrupt) no
    //      longer gets reported as a successful install.
    //   4. Failed attempts clean up their partial folder before
    //      retrying, so attempt 2 starts from a clean slate.
    //   5. If OCR still isn't ready after this step (all 3 attempts
    //      failed, or the user's firewall/AV blocks it entirely), the
    //      running app has its own repair path: Index Docs tab ->
    //      "Install / Repair OCR" button, which redoes this same
    //      download+verify from inside AI-Prowler with no reinstall
    //      needed. This log points the user there.
    // ----------------------------------------------------------
    if not RegKeyExists(HKCU, 'SOFTWARE\Tesseract-OCR') and
       not RegKeyExists(HKLM, 'SOFTWARE\Tesseract-OCR') and
       not RegKeyExists(HKLM, 'SOFTWARE\WOW6432Node\Tesseract-OCR') then
    begin
      TessFolder   := ExpandConstant(TESSERACT_FOLDER);
      TessExePath  := TessFolder + '\tesseract.exe';
      TessInstallVerified := False;

      for TessAttempt := 1 to 3 do
      begin
        if TessInstallVerified then continue;

        AppendInstallLog('[Tesseract] --- Attempt ' + IntToStr(TessAttempt) + ' of 3 ---');
        SetProgress(83, 'Downloading Tesseract OCR (attempt ' + IntToStr(TessAttempt) + '/3)...');
        TessSetup := ExpandConstant('{tmp}\tesseract-setup.exe');
        DeleteFileIfExists(TessSetup);

        Exec('powershell.exe',
          '-NoProfile -Command "' +
            '[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; ' +
            '$wc = New-Object System.Net.WebClient; ' +
            '$task = $wc.DownloadFileTaskAsync(''' + TESSERACT_URL + ''', ''' + TessSetup + '''); ' +
            'while (-not $task.IsCompleted) { Start-Sleep -Milliseconds 300 }; ' +
            'Write-Host ''Tesseract download complete.''"'  ,
          '', SW_HIDE, ewWaitUntilTerminated, TessElapsed);
        AppendInstallLog('[Tesseract] Download exit code: ' + IntToStr(TessElapsed));

        // Validate the download actually landed and isn't a truncated /
        // blocked partial file before trusting it to an installer.
        TessDownloadOK := False;
        TessFileSize := 0;
        if FileExists(TessSetup) then
        begin
          FileSize64(TessSetup, TessFileSize);
          if TessFileSize >= 30000000 then
            TessDownloadOK := True
          else
            AppendInstallLog('[Tesseract] Download too small ('
              + IntToStr(TessFileSize) + ' bytes, expected 30MB+) '
              + '-  likely blocked or truncated.');
        end
        else
          AppendInstallLog('[Tesseract] Download FAILED  -  file not found.');

        if not TessDownloadOK then
        begin
          DeleteFileIfExists(TessSetup);
          if TessAttempt < 3 then
          begin
            AppendInstallLog('[Tesseract] Retrying in ' + IntToStr(TessAttempt * 3) + 's...');
            Sleep(TessAttempt * 3000);
          end;
          continue;
        end;

        AppendInstallLog('[Tesseract] Download OK ('
          + IntToStr(TessFileSize div 1024 div 1024) + ' MB).');
        SetProgress(85, 'Installing Tesseract OCR (attempt ' + IntToStr(TessAttempt) + '/3)...');
        AppendInstallLog('[Tesseract] Running installer silently...');
        // NSIS silent install flags:
        //   /S       = fully silent  -  suppresses ALL pages including license
        //              and install location dialogs
        //   /D=path  = destination directory  -  MUST be the last argument
        //              and MUST NOT be quoted (NSIS requirement)
        // The old Inno flags (/VERYSILENT /NORESTART /SP- /COMPONENTS) were
        // silently ignored by NSIS, which is why both the license agreement
        // and 'Choose Install Location' dialogs appeared and the install
        // fell back to C:\Program Files.
        // ROOT CAUSE FIX: Do NOT use Exec/ExecWithLogging here.
        // This installer runs elevated (PrivilegesRequired=admin).  NSIS
        // detects an elevated parent and silently ignores /D= paths pointing
        // into C:\Users\..., falling back to C:\Program Files every time.
        // Solution: use Task Scheduler to launch the NSIS installer under the
        // original non-elevated user token.  Without /RL HIGHEST the task runs
        // at the user's normal privilege level, so NSIS respects /D=.
        TessTask   := 'AI-Prowler-TesseractInstall';
        TessBat    := ExpandConstant('{tmp}') + '\tess_install.bat';

        // Clean slate: if a previous failed attempt left a partial folder,
        // remove it first so this attempt's success check can't be fooled
        // by leftover files from the last try.
        if DirExists(TessFolder) then
          DelTree(TessFolder, True, True, True);

        // Write a batch file that sets __COMPAT_LAYER=RunAsInvoker before
        // launching the NSIS installer.  This shim tells Windows to ignore
        // the manifest's RequestExecutionLevel=admin declaration and run the
        // process at the current (non-elevated) token -- no UAC prompt, and
        // NSIS sees a non-elevated parent so it honours /D= and installs to
        // LocalAppData instead of C:\Program Files.
        SaveStringToFile(TessBat,
          '@echo off' + #13#10 +
          'set __COMPAT_LAYER=RunAsInvoker' + #13#10 +
          'start /wait "" "' + TessSetup + '" /S /D=' + TessFolder + #13#10,
          False);
        AppendInstallLog('[Tesseract] Wrote RunAsInvoker batch: ' + TessBat);

        // Register a one-shot scheduled task to run the batch as the current
        // user WITHOUT /RL HIGHEST  ->  non-elevated token.
        Exec(ExpandConstant('{sys}\schtasks.exe'),
          '/Create /F /RU "' + GetEnv('USERNAME') + '"' +
          ' /SC ONCE /TN "' + TessTask + '"' +
          ' /ST 00:00' +
          ' /TR "cmd /C \"' + TessBat + '\""',
          '', SW_HIDE, ewWaitUntilTerminated, TessResultCode);
        AppendInstallLog('[Tesseract] schtasks /Create exit code: ' + IntToStr(TessResultCode));

        // Trigger immediately
        Exec(ExpandConstant('{sys}\schtasks.exe'),
          '/Run /TN "' + TessTask + '"',
          '', SW_HIDE, ewWaitUntilTerminated, TessResultCode);
        AppendInstallLog('[Tesseract] schtasks /Run exit code: ' + IntToStr(TessResultCode));

        // Poll until the Tesseract folder appears (NSIS has finished extracting)
        WaitForFolderCreation(TessFolder, '[Tesseract]', 120000);

        // Clean up scheduled task and temp batch regardless of outcome.
        Exec(ExpandConstant('{sys}\schtasks.exe'),
          '/Delete /F /TN "' + TessTask + '"',
          '', SW_HIDE, ewWaitUntilTerminated, TessResultCode);
        AppendInstallLog('[Tesseract] schtasks /Delete exit code: ' + IntToStr(TessResultCode));
        DeleteFile(TessBat);
        DeleteFileIfExists(TessSetup);

        // Success is folder existence AND the actual binary being present
        // AND that binary actually running -- not just DirExists, which a
        // partial/interrupted extraction can satisfy without a working
        // tesseract.exe (e.g. NSIS killed mid-extraction by AV scanning).
        if DirExists(TessFolder) and FileExists(TessExePath) then
        begin
          TessVerOutFile := ExpandConstant('{tmp}\tess_ver.txt');
          TessVerBat := ExpandConstant('{tmp}\tess_ver.bat');
          DeleteFileIfExists(TessVerOutFile);
          SaveStringToFile(TessVerBat,
            '@echo off' + #13#10 +
            '"' + TessExePath + '" --version > "' + TessVerOutFile + '" 2>&1' + #13#10,
            False);
          Exec(ExpandConstant('{cmd}'), '/C "' + TessVerBat + '"', '',
            SW_HIDE, ewWaitUntilTerminated, TessVerResultCode);
          TessVerOutput := '';
          if FileExists(TessVerOutFile) then
            LoadStringFromFile(TessVerOutFile, TessVerOutput);
          DeleteFileIfExists(TessVerBat);
          DeleteFileIfExists(TessVerOutFile);

          if Pos('tesseract', Lowercase(TessVerOutput)) > 0 then
          begin
            AppendInstallLog('[Tesseract] Functional check OK: '
              + Copy(TessVerOutput, 1, 60));
            TessInstallVerified := True;
          end
          else
          begin
            AppendInstallLog('[Tesseract] Binary present but did not report a '
              + 'version string when run (output: "' + TessVerOutput + '") '
              + '-  treating this attempt as failed.');
          end;
        end
        else
          AppendInstallLog('[Tesseract] FAILED - folder or tesseract.exe never '
            + 'appeared after 120s wait.');

        if not TessInstallVerified and (TessAttempt < 3) then
        begin
          AppendInstallLog('[Tesseract] Attempt ' + IntToStr(TessAttempt)
            + ' unsuccessful. Cleaning up and retrying...');
          if DirExists(TessFolder) then
            DelTree(TessFolder, True, True, True);
          Sleep(TessAttempt * 3000);
        end;
      end;  // for TessAttempt

      if TessInstallVerified then
      begin
        // Add Tesseract to user PATH so pytesseract finds it without
        // a hardcoded path  -  same pattern as Python's own installer.
        RegWriteExpandStringValue(HKCU, 'Environment', 'Path',
          ExpandConstant(TESSERACT_FOLDER) + ';%Path%');
        AppendInstallLog('[Tesseract] Added to user PATH: '
          + ExpandConstant(TESSERACT_FOLDER));

        // Broadcast WM_SETTINGCHANGE again, here (separately from the one
        // earlier in this procedure at ~30% progress) so a freshly-opened
        // terminal sees Tesseract on PATH immediately, no logoff/logon
        // required.
        SendMessageTimeoutA(HWND_BROADCAST, WM_SETTINGCHANGE, 0,
          'Environment', SMTO_ABORTIFHUNG, 5000, MsgDummy);
        AppendInstallLog('[Tesseract] Broadcast WM_SETTINGCHANGE - '
          + 'new terminals will see Tesseract on PATH immediately.');

          // v9.0.2: Language pack download — active, not just a log note.
          //
          // The UB-Mannheim base NSIS installer only bundles English (eng) by
          // default when run silently with /S. Spanish (spa) and any other
          // packs are optional components that the silent /S flag skips.
          // Previously AI-Prowler only checked for missing packs and logged a
          // note pointing to the user guide — every fresh install therefore
          // silently landed without spa, and OCR of Spanish documents would
          // fail or produce garbage without any obvious error.
          //
          // Fix: after NSIS succeeds, check each required pack and download
          // any that are missing directly from the official tessdata GitHub
          // repo — the same URLs the runtime "Install / Repair OCR" button
          // in rag_gui.py already uses. Best-effort: a download failure is
          // logged but never blocks the rest of the install.
          //
          // URLs (stable raw GitHub links, same as rag_gui.py):
          //   eng: https://github.com/tesseract-ocr/tessdata/raw/main/eng.traineddata
          //   spa: https://github.com/tesseract-ocr/tessdata/raw/main/spa.traineddata

          // Wait for Windows Defender to finish scanning the freshly-extracted
          // Tesseract files before attempting to write lang packs into tessdata\.
          //
          // ROOT CAUSE OF SPA.TRAINEDDATA FAILURE: NSIS extracts eng.traineddata
          // and other bundled files into tessdata\ as part of its silent install.
          // Defender Real-Time Protection scans every new file as it lands, and
          // large binary files (.traineddata ~17 MB each) take several seconds
          // to clear. While Defender holds a scan lock on tessdata\, any write
          // to that directory fails with rc=1 — exactly the symptom seen on two
          // consecutive installs. The Repair OCR button and manual download always
          // succeed because they run minutes after install, well past this window.
          //
          // Fix: sleep 15s here to let Defender finish. Conservative — Defender
          // typically clears in 5-10s, but this gives margin for slower machines
          // and third-party AV. The retry loop on the download itself is a second
          // safety net if 15s is still not enough on a particularly slow machine.
          AppendInstallLog('[Tesseract] Pausing 15s for Defender to release tessdata scan lock...');
          SetProgress(87, 'Waiting for antivirus scan to complete...');
          Sleep(15000);
          AppendInstallLog('[Tesseract] Pause complete — proceeding with lang pack downloads.');

          SetProgress(87, 'Downloading Tesseract language packs (eng + spa)...');

          TessMissingLangs := '';

          // --- eng ---
          if not FileExists(TessFolder + '\tessdata\eng.traineddata') then
          begin
            TessMissingLangs := TessMissingLangs + 'eng ';
            AppendInstallLog('[Tesseract] eng.traineddata missing after NSIS install - downloading...');
            TessLangPsFile := ExpandConstant('{tmp}\tess_lang_eng.ps1');
            TessLangPsContents :=
              '[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12;' + #13#10 +
              'try {' + #13#10 +
              '  $wc = New-Object System.Net.WebClient;' + #13#10 +
              '  $wc.Headers["User-Agent"] = "AI-Prowler-OCR-Installer";' + #13#10 +
              '  $wc.DownloadFile(''https://github.com/tesseract-ocr/tessdata/raw/main/eng.traineddata'', ' +
              '''' + TessFolder + '\tessdata\eng.traineddata'');' + #13#10 +
              '  Write-Host "eng OK"' + #13#10 +
              '} catch { Write-Host "eng FAILED: $_"; exit 1 }';
            SaveStringToFile(TessLangPsFile, TessLangPsContents, False);
            Exec('powershell.exe',
              '-NoProfile -ExecutionPolicy Bypass -File "' + TessLangPsFile + '"',
              '', SW_HIDE, ewWaitUntilTerminated, TessLangDownloadResult);
            DeleteFileIfExists(TessLangPsFile);
            if FileExists(TessFolder + '\tessdata\eng.traineddata') then
              AppendInstallLog('[Tesseract] eng.traineddata downloaded OK.')
            else
              AppendInstallLog('[Tesseract] eng.traineddata download FAILED (rc='
                + IntToStr(TessLangDownloadResult) + '). Use Install/Repair OCR in the app.');
          end
          else
            AppendInstallLog('[Tesseract] eng.traineddata present - skipping download.');

            // --- spa ---
            // Retry loop: 3 attempts with 5s delay between each, plus a size
            // check (>1 MB) to catch truncated downloads. The previous single-
            // shot WebClient.DownloadFile() failed silently on two consecutive
            // installs due to transient GitHub CDN connection resets, leaving
            // spa.traineddata absent and breaking all OCR (pytesseract fails
            // if ANY requested lang is missing, even for English documents).
            if not FileExists(TessFolder + '\tessdata\spa.traineddata') then
            begin
              TessMissingLangs := TessMissingLangs + 'spa ';
              AppendInstallLog('[Tesseract] spa.traineddata not present - downloading (up to 3 attempts)...');
              TessLangPsFile := ExpandConstant('{tmp}\tess_lang_spa.ps1');
              TessLangPsContents :=
                '[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12;' + #13#10 +
                '$dest = ''' + TessFolder + '\tessdata\spa.traineddata'';' + #13#10 +
                '$url  = ''https://github.com/tesseract-ocr/tessdata/raw/main/spa.traineddata'';' + #13#10 +
                '$ok   = $false;' + #13#10 +
                'for ($i = 1; $i -le 3; $i++) {' + #13#10 +
                '  try {' + #13#10 +
                '    Write-Host "spa attempt $i of 3...";' + #13#10 +
                '    $wc = New-Object System.Net.WebClient;' + #13#10 +
                '    $wc.Headers["User-Agent"] = "AI-Prowler-OCR-Installer";' + #13#10 +
                '    $wc.DownloadFile($url, $dest);' + #13#10 +
                '    if ((Test-Path $dest) -and (Get-Item $dest).Length -gt 1MB) {' + #13#10 +
                '      Write-Host "spa OK on attempt $i"; $ok = $true; break' + #13#10 +
                '    } else { Write-Host "spa attempt $i: file missing or too small" }' + #13#10 +
                '  } catch { Write-Host "spa attempt $i failed: $_" }' + #13#10 +
                '  if ($i -lt 3) { Start-Sleep -Seconds 5 }' + #13#10 +
                '}' + #13#10 +
                'if (-not $ok) { Write-Host "spa FAILED after 3 attempts"; exit 1 }';
              SaveStringToFile(TessLangPsFile, TessLangPsContents, False);
              Exec('powershell.exe',
                '-NoProfile -ExecutionPolicy Bypass -File "' + TessLangPsFile + '"',
                '', SW_HIDE, ewWaitUntilTerminated, TessLangDownloadResult);
              DeleteFileIfExists(TessLangPsFile);
              if FileExists(TessFolder + '\tessdata\spa.traineddata') then
                AppendInstallLog('[Tesseract] spa.traineddata downloaded OK.')
              else
                AppendInstallLog('[Tesseract] spa.traineddata download FAILED after 3 attempts (rc='
                  + IntToStr(TessLangDownloadResult) + '). Use Install/Repair OCR in the app.');
            end
            else
              AppendInstallLog('[Tesseract] spa.traineddata present - skipping download.');

          if TessMissingLangs <> '' then
            AppendInstallLog('[Tesseract] Lang packs missing after NSIS and download attempted: '
              + TessMissingLangs)
          else
            AppendInstallLog('[Tesseract] All required language packs present (eng + spa).');

        AppendInstallLog('[Tesseract] Install complete and verified working.');
        SetProgress(87, 'Tesseract OCR installed and verified.');
      end
      else
      begin
        AppendInstallLog('[Tesseract] FAILED after 3 attempts. OCR of scanned '
          + 'PDFs and image files will be unavailable.');
        AppendInstallLog('[Tesseract] This is usually a firewall/antivirus '
          + 'blocking github.com, or a slow/unstable connection during setup.');
        AppendInstallLog('[Tesseract] EASIEST FIX: open AI-Prowler, go to the '
          + '"Index Docs" tab, and click "Install / Repair OCR" -- it redoes '
          + 'this same download and install from inside the running app, with '
          + 'a live red/green status check, no reinstall needed.');
        AppendInstallLog('[Tesseract] Manual alternative: download and run '
          + 'this installer yourself, choosing "' + TessFolder
          + '" as the install folder:');
        AppendInstallLog('[Tesseract]   ' + TESSERACT_URL);
        SetProgress(87, 'Tesseract install failed after 3 attempts - '
          + 'use Index Docs tab to repair. See install_log.txt.');
      end;
    end
    else
    begin
      AppendInstallLog('[Tesseract] Already installed  -  skipping.');
      SetProgress(87, 'Tesseract already installed  -  skipping...');
    end;



    // ----------------------------------------------------------
    // CLAUDE CODE CLI — no longer installed (2026-11-01, David: "Remove CLI
    // everywhere"). The Autonomous AI Task Queue and the agents run only on
    // API keys (Agent API Key at the top of the Small Business tab); nothing
    // in AI-Prowler uses the Claude CLI or its setup-token any more.
    // ----------------------------------------------------------
    AppendInstallLog('[Claude Code] Not installed - AI-Prowler uses API keys only (Agent API Key).');
    SetProgress(89, 'Skipping Claude Code CLI (not needed)...');

    // ----------------------------------------------------------
    // OLLAMA — NOT installed automatically.
    // Ollama is optional. Users who want local AI for the desktop
    // Ask Questions tab can install it from Settings → Browse & Install Model.
    // The primary workflow is Claude Desktop (MCP) or Claude.ai (HTTP MCP).
    // ----------------------------------------------------------
    AppendInstallLog('[Ollama] Skipping automatic Ollama install - optional component.');
    SetProgress(90, 'Configuring AI-Prowler...');

    // ----------------------------------------------------------
    // ----------------------------------------------------------
    // WRITE DEFAULT CONFIG  (first-install only)
    // Write ~/.rag_config.json with auto_start_ollama=true so the
    // GUI starts Ollama automatically on first launch.  We only
    // write this if the file doesn't already exist (preserves any
    // existing user settings on reinstall).
    // ----------------------------------------------------------
    begin
      CfgFile := ExpandConstant('{%USERPROFILE}\.rag_config.json');
      if not FileExists(CfgFile) then
      begin
        SaveStringToFile(CfgFile,
          '{"auto_start_ollama": false}',
          False);
        AppendInstallLog('[Config] Wrote default config (Ollama auto-start disabled - user choice): ' + CfgFile);
      end
      else
        AppendInstallLog('[Config] Config already exists, skipping default write: ' + CfgFile);
    end;

    // Model pull removed — no automatic model download.
    // Users choose and install models from Settings → Browse & Install Model.
    AppendInstallLog('[Ollama] Model auto-pull disabled. User installs models manually.');

    // ----------------------------------------------------------
    // JOB DATABASE FOLDER  (progress 97)
    // No spreadsheet template is deployed — the job tracker's live
    // store is a SQLite database created by the app at runtime. This
    // step ensures the Documents\AI-Prowler folder exists and writes
    // default_spreadsheet_path into ~/.ai-prowler/config.json so the
    // Small Business tab's "Default database folder" field shows
    // pre-filled without user action.
    // ----------------------------------------------------------
    SetProgress(97, 'Setting up job database folder...');
    InstallJobTrackerSpreadsheet;

    // ----------------------------------------------------------
    // USER GUIDE TRACKING  (progress 97 -> 98)
    // Seed ~/.rag_auto_update_dirs.json with the user guide path
    // so AI-Prowler indexes it automatically on first launch.
    // The guide was already copied to Documents\AI-Prowler\ by
    // the [Files] section above — we just register it for tracking.
    // ----------------------------------------------------------
    SetProgress(97, 'Registering user guide for automatic indexing...');
    SeedUserGuideTracking;

    // ----------------------------------------------------------
    // STARTUP TASK  (progress 98)
    // Register a Task Scheduler logon task so AI-Prowler restarts
    // automatically after Windows Update forced reboots. Without this,
    // the HTTP MCP server and Cloudflare Tunnel stay down until the user
    // manually relaunches the app after every unattended system restart.
    // See RegisterStartupTask procedure for full design notes.
    // ----------------------------------------------------------
    SetProgress(98, 'Registering startup task (auto-launch after reboot)...');
    RegisterStartupTask(ExpandConstant('{app}'));

    // ----------------------------------------------------------
    // BATCH LOGON RIGHT — no longer granted (2026-11-01). It was only for the
    // old Task Queue's Windows Scheduled Task; the queue is now run by
    // AI-Prowler's own scheduler on the Agent API Key. GrantBatchLogonRight
    // is kept below only for reference and is not called.
    // ----------------------------------------------------------

    // ----------------------------------------------------------
    // WINDOWS DEFENDER EXCLUSIONS — MOVED 2026-08-26.
    // This step used to live here, at progress 99 (the very last thing the
    // installer does). That was too late: pip installs torch, onnxruntime,
    // chromadb, tokenizers, etc. — hundreds of files including unsigned
    // compiled .pyd/.dll binaries that are classic Defender real-time-scan
    // false-positive targets — at progress 45, a full 54 percentage points
    // (and, on a slow machine, several minutes) BEFORE the exclusion
    // existed. Defender's real-time protection scans every file as pip
    // writes it; if it flags and quarantines/deletes something during that
    // window, adding the exclusion afterward does nothing to undo it — an
    // exclusion only stops FUTURE scans, it doesn't restore an already-
    // quarantined file. Confirmed on a real install (Vicki, 2026-08-26):
    // install_log.txt showed the exclusion step completing successfully,
    // but startup.log showed AI-Prowler dying immediately after
    // "importing rag_preprocessor (ChromaDB + sentence_transformers)..." —
    // consistent with a torch/onnxruntime/tokenizers native extension
    // having already been quarantined during the earlier, unprotected pip
    // install. Moved to run BEFORE the "Installing Python dependencies"
    // step (see the REQUIREMENTS section above) so site-packages is
    // excluded before pip ever writes a single file into it. Same root-
    // cause class as the documented Tesseract tessdata scan-lock issue
    // below (search for "ROOT CAUSE OF SPA.TRAINEDDATA FAILURE") — that
    // one is handled with a Sleep() since it's just a few large files
    // taking a few seconds to clear; this one needed the exclusion to
    // exist pre-emptively since a full quarantine can't be waited out.
    // ----------------------------------------------------------

    SetProgress(99, 'AI-Prowler ready.');

  end
  else if CurStep = ssDone then
  begin
    // ----------------------------------------------------------
    // CLOUDFLARED  (progress 93 -> 95)
    // Download the Cloudflare Tunnel client into the app folder.
    // Used by the Remote Access feature to expose the HTTP MCP
    // server via a permanent public HTTPS URL without opening
    // firewall ports.  Skipped if already present and same size.
    // ----------------------------------------------------------
    begin
      AppendInstallLog('[Cloudflared] Checking for cloudflared.exe...');
      SetProgress(93, 'Downloading Cloudflare Tunnel client...');

      PsFile := MakeTempFile('cf_download');
      PsFile := Copy(PsFile, 1, Length(PsFile) - 4) + '.ps1';
      PsContents :=
        '$ErrorActionPreference = "Continue"' + #13#10 +
        '$dest = "' + ExpandConstant('{app}') + '\cloudflared.exe"' + #13#10 +
        'if (Test-Path $dest) {' + #13#10 +
        '    Write-Host "cloudflared.exe already present - skipping download."' + #13#10 +
        '    exit 0 }' + #13#10 +
        'Write-Host "Downloading cloudflared.exe..."' + #13#10 +
        '[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12' + #13#10 +
        'try {' + #13#10 +
        '    $wc = New-Object System.Net.WebClient' + #13#10 +
        '    $wc.DownloadFile("' + CLOUDFLARED_URL + '", $dest)' + #13#10 +
        '    $sz = [math]::Round((Get-Item $dest).Length / 1MB, 1)' + #13#10 +
        '    Write-Host "cloudflared.exe downloaded ($sz MB)"' + #13#10 +
        '} catch {' + #13#10 +
        '    Write-Host "WARNING: cloudflared download failed: $_"' + #13#10 +
        '    Write-Host "Remote Access will not work until cloudflared.exe is present."' + #13#10 +
        '    Write-Host "Download manually from: https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/"' + #13#10 +
        '}' + #13#10;
      SaveStringToFile(PsFile, PsContents, False);
      AppendInstallLog('[Cloudflared] Download script: ' + PsFile);
      ExecWithLogging(True, '[Cloudflared]', 'powershell.exe',
        '-NoProfile -ExecutionPolicy Bypass -File "' + PsFile + '"');
      DeleteFileIfExists(PsFile);

      // v9.5.0: the step above SKIPS when cloudflared.exe already exists, so
      // an upgrade install kept whatever old version was there. Bring it up
      // to CLOUDFLARED_MIN_VERSION with the shared upgrade script: verifies
      // the Cloudflare signature + version, stops/restarts the tunnel service
      // only if it runs this exe, rolls back on failure. No-op when current.
      // Best-effort like the rest of this step - never blocks the install.
      if FileExists(ExpandConstant('{app}\upgrade_cloudflared.ps1')) then
      begin
        SetProgress(94, 'Checking Cloudflare Tunnel client version...');
        AppendInstallLog('[Cloudflared] Ensuring version >= ' + CLOUDFLARED_MIN_VERSION);
        ExecWithLogging(True, '[Cloudflared-Upgrade]', 'powershell.exe',
          '-NoProfile -ExecutionPolicy Bypass -File "' +
          ExpandConstant('{app}\upgrade_cloudflared.ps1') + '"' +
          ' -Dest "' + ExpandConstant('{app}\cloudflared.exe') + '"' +
          ' -MinVersion "' + CLOUDFLARED_MIN_VERSION + '"');
      end;
      SetProgress(95, 'Cloudflare Tunnel client ready.');
    end;

    SetProgress(100, 'Installation complete.');
    AppendInstallLog('=== INSTALL FINISHED ===');
  end;
end;

function InitializeUninstall: Boolean;
begin
  EnsureLogFolder;
  // Delete old log so each uninstall run starts fresh (not appended)
  DeleteFileIfExists(ExpandConstant(UNINSTALL_LOG));
  AppendUninstallLog('=== UNINSTALL START ===');
  Result := True;
end;

function SanitizeUninstallPath(const Raw: String): String;
// The UninstallString in the registry may have been written by an older
// installer as:  "C:\path\python.exe" /uninstall
// ExecWithLogging expects a bare path with no surrounding quotes and no
// flags (flags go in Params). This function strips both so the caller
// always gets a clean exe path regardless of how the entry was written.
var
  S: String;
begin
  S := Trim(Raw);
  // Strip leading quote if present
  if (Length(S) > 0) and (S[1] = '"') then
    Delete(S, 1, 1);
  // Strip everything from the closing quote onwards (removes " /uninstall etc.)
  if Pos('"', S) > 0 then
    S := Copy(S, 1, Pos('"', S) - 1);
  // If no quotes were present, strip any trailing flags after a space
  // e.g. "C:\path\python.exe /uninstall" written without outer quotes
  if Pos(' /', S) > 0 then
    S := Copy(S, 1, Pos(' /', S) - 1);
  Result := Trim(S);
end;

function GetPythonUninstallString: String;
// Python does NOT have an uninstall.exe in its folder.
// Its real uninstaller is registered in the Windows registry as:
//   HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\Python 3.11.8 (64-bit)
// Returns a sanitized bare exe path suitable for passing to ExecWithLogging.
var
  UninstallStr: String;
begin
  Result := '';
  // Try current user first (InstallAllUsers=0 registers under HKCU)
  if RegQueryStringValue(HKCU,
    'Software\Microsoft\Windows\CurrentVersion\Uninstall\Python 3.11.8 (64-bit)',
    'UninstallString', UninstallStr) then
  begin
    AppendUninstallLog('[Python] Registry uninstall string found (HKCU): ' + UninstallStr);
    Result := SanitizeUninstallPath(UninstallStr);
    AppendUninstallLog('[Python] Sanitized path: ' + Result);
    Exit;
  end;
  // Fall back to HKLM in case it was installed system-wide
  if RegQueryStringValue(HKLM,
    'Software\Microsoft\Windows\CurrentVersion\Uninstall\Python 3.11.8 (64-bit)',
    'UninstallString', UninstallStr) then
  begin
    AppendUninstallLog('[Python] Registry uninstall string found (HKLM): ' + UninstallStr);
    Result := SanitizeUninstallPath(UninstallStr);
    AppendUninstallLog('[Python] Sanitized path: ' + Result);
    Exit;
  end;
  AppendUninstallLog('[Python] Registry uninstall string NOT found in HKCU or HKLM.');
end;

procedure WaitForFolderRemoval(const Folder: String; const Tag: String; MaxWaitMs: Integer);
// Polls until the folder is gone or timeout is reached.
// Handles the race condition where uninstallers return before actually finishing.
var
  Elapsed: Integer;
begin
  Elapsed := 0;
  while DirExists(Folder) and (Elapsed < MaxWaitMs) do
  begin
    Sleep(500);
    Elapsed := Elapsed + 500;
  end;
  if DirExists(Folder) then
    AppendUninstallLog(Tag + ' Folder still present after ' + IntToStr(MaxWaitMs) + 'ms wait: ' + Folder)
  else
    AppendUninstallLog(Tag + ' Folder confirmed removed after ~' + IntToStr(Elapsed) + 'ms.');
end;


procedure DeferredDeleteFolder(const Folder: String);
// {app} contains unins000.exe which is Inno Setup's own uninstaller binary.
// Windows holds a handle on this file (and therefore the folder) until the
// uninstaller process fully exits  -  so DelTree always fails synchronously
// even in usPostUninstall. Fix: write a tiny batch file to {tmp} and launch
// it with ewNoWait. By the time it wakes up the uninstaller has fully exited.
var
  BatFile, BatContents: String;
  ResultCode: Integer;
begin
  BatFile := ExpandConstant('{tmp}') + '\prowler_cleanup.bat';
  BatContents :=
    '@echo off' + #13#10 +
    // ping -n 8 gives ~7 second delay without needing timeout.exe
    'ping -n 8 127.0.0.1 > nul' + #13#10 +
    'rd /s /q "' + Folder + '"' + #13#10 +
    'del "%~f0"' + #13#10;
  SaveStringToFile(BatFile, BatContents, False);
  AppendUninstallLog('[App] Spawning deferred cleanup for: ' + Folder);
  Exec(ExpandConstant('{cmd}'), '/C "' + BatFile + '"', '', SW_HIDE, ewNoWait, ResultCode);
  AppendUninstallLog('[App] Deferred cleanup launched (will run after uninstaller exits).');
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  Folder: String;
  DeleteRagDB: Boolean;
  PyUninstallStr: String;
  TessUninstaller: String;
  CurrentPath: String;
  PsFile, PsContents: String;
  PsFileXl, PsContentsXl: String;
  TaskQueryCode: Integer;
begin
  if CurUninstallStep = usUninstall then
  begin
    LogOllamaState;
    LogPythonState;

    // ----------------------------------------------------------------
    // MCP: Remove AI-Prowler entry from Claude Desktop config
    // Preserves any other MCP servers the user may have registered.
    // ----------------------------------------------------------------
    AppendUninstallLog('[MCP] Removing AI-Prowler from Claude Desktop config...');
    PsFile := MakeTempFile('mcp_unconfig');
    PsFile := Copy(PsFile, 1, Length(PsFile) - 4) + '.ps1';
    PsContents :=
      '$ErrorActionPreference = "Continue"' + #13#10 +
      '$configFile = [Environment]::GetFolderPath("ApplicationData") + "\Claude\claude_desktop_config.json"' + #13#10 +
      'if (Test-Path $configFile) {' + #13#10 +
      '    try {' + #13#10 +
      '        $config = Get-Content $configFile -Raw -Encoding UTF8 | ConvertFrom-Json' + #13#10 +
      '        if ($config.PSObject.Properties["mcpServers"] -and $config.mcpServers.PSObject.Properties["AI-Prowler"]) {' + #13#10 +
      '            $config.mcpServers.PSObject.Properties.Remove("AI-Prowler")' + #13#10 +
      '            $output = $config | ConvertTo-Json -Depth 10' + #13#10 +
      '            $utf8NoBom = New-Object System.Text.UTF8Encoding $false' + #13#10 +
      '            [System.IO.File]::WriteAllText($configFile, $output, $utf8NoBom)' + #13#10 +
      '            Write-Host "AI-Prowler entry removed from Claude Desktop config." }' + #13#10 +
      '        else { Write-Host "AI-Prowler entry not found - nothing to remove." }' + #13#10 +
      '    } catch { Write-Host "WARNING: Could not update Claude Desktop config: $_" }' + #13#10 +
      '} else { Write-Host "Claude Desktop config not found - nothing to remove." }' + #13#10;
    SaveStringToFile(PsFile, PsContents, False);
    AppendUninstallLog('[MCP] Unconfig script: ' + PsFile);
    ExecWithLogging(False, '[MCP] Unconfig', 'powershell.exe',
      '-NoProfile -ExecutionPolicy Bypass -File "' + PsFile + '"');
    DeleteFileIfExists(PsFile);

    // ----------------------------------------------------------------
    // OLLAMA: Force-kill process first, then stop service, then uninstall
    // Fix: sc stop is best-effort; taskkill /F ensures the process
    // is actually dead before the uninstaller tries to remove locked files.
    // ----------------------------------------------------------------
    AppendUninstallLog('[Ollama] Force-killing ollama.exe process...');
    ExecWithLogging(False, '[Ollama] taskkill', 'taskkill', '/F /IM ollama.exe');
    Sleep(2000); // Wait for process to fully die before stopping service

    ExecWithLogging(False, '[Ollama] sc stop', 'sc', 'stop ollama');
    Sleep(2000); // Give the service time to stop before deleting it
    ExecWithLogging(False, '[Ollama] sc delete', 'sc', 'delete ollama');
    Sleep(1000);

    if FileExists(ExpandConstant(OLLAMA_UNINSTALLER)) then
    begin
      AppendUninstallLog('[Ollama] Running uninstaller...');
      ExecWithLogging(False, '[Ollama] Uninstaller', ExpandConstant(OLLAMA_UNINSTALLER), '/SILENT');
      // Fix: /SILENT uninstallers spawn child processes and return immediately.
      // Poll up to 30 seconds for the folder to actually disappear.
      AppendUninstallLog('[Ollama] Waiting for uninstaller to complete...');
      WaitForFolderRemoval(ExpandConstant(OLLAMA_FOLDER), '[Ollama]', 30000);
    end
    else
      AppendUninstallLog('[Ollama] Uninstaller not found, skipping unins000.exe run.');

    // Force-delete any remnants the uninstaller left behind
    Folder := ExpandConstant(OLLAMA_FOLDER);
    if DirExists(Folder) then
    begin
      AppendUninstallLog('[Ollama] Remnants found, force-deleting: ' + Folder);
      if DelTree(Folder, True, True, True) then
        AppendUninstallLog('[Ollama] DelTree succeeded.')
      else
        AppendUninstallLog('[Ollama] DelTree returned FALSE for: ' + Folder);
    end
    else
      AppendUninstallLog('[Ollama] Folder clean after uninstaller: ' + Folder);

    if DirExists(Folder) then
      AppendUninstallLog('[Ollama] Folder still exists after all delete attempts.')
    else
      AppendUninstallLog('[Ollama] Folder successfully removed.');

    // ----------------------------------------------------------------
    // PYTHON: Force-kill processes, then uninstall via registry string
    // The real Python uninstaller is found in the registry, not at a
    // hardcoded path. Running it properly cleans up registry entries
    // so Settings > Apps stays consistent after uninstall.
    // ----------------------------------------------------------------
    LogPythonState;
    AppendUninstallLog('[Python] Force-killing python.exe processes...');
    ExecWithLogging(False, '[Python] taskkill', 'taskkill', '/F /IM python.exe');
    ExecWithLogging(False, '[Python] taskkill pythonw', 'taskkill', '/F /IM pythonw.exe');
    Sleep(2000);

    PyUninstallStr := GetPythonUninstallString;
    if PyUninstallStr <> '' then
    begin
      AppendUninstallLog('[Python] Running uninstaller from registry: ' + PyUninstallStr);
      // /uninstall flag triggers silent removal; /quiet suppresses MSI UI
      ExecWithLogging(False, '[Python] Uninstaller', PyUninstallStr, '/uninstall /quiet');
      AppendUninstallLog('[Python] Waiting for uninstaller to complete...');
      WaitForFolderRemoval(ExpandConstant(PY_FOLDER), '[Python]', 60000);
    end
    else
      AppendUninstallLog('[Python] No registry uninstall string found, skipping clean uninstall.');

    // Force-delete any remnants the Python uninstaller left behind
    Folder := ExpandConstant(PY_FOLDER);
    if DirExists(Folder) then
    begin
      AppendUninstallLog('[Python] Remnants found, force-deleting: ' + Folder);
      if DelTree(Folder, True, True, True) then
        AppendUninstallLog('[Python] DelTree succeeded.')
      else
        AppendUninstallLog('[Python] DelTree returned FALSE for: ' + Folder);
    end
    else
      AppendUninstallLog('[Python] Folder clean after uninstaller: ' + Folder);

    if DirExists(Folder) then
      AppendUninstallLog('[Python] Folder still exists after all delete attempts.')
    else
      AppendUninstallLog('[Python] Folder successfully removed.');

    // ----------------------------------------------------------------
    // TESSERACT: Remove binary, PATH entry, and registry key.
    // Mirrors the Ollama uninstall pattern exactly.
    // ----------------------------------------------------------------
    TessUninstaller := ExpandConstant(TESSERACT_FOLDER) + '\unins000.exe';
    AppendUninstallLog('[Tesseract] Uninstaller path: ' + TessUninstaller);

    if FileExists(TessUninstaller) then
    begin
      AppendUninstallLog('[Tesseract] Running uninstaller...');
      ExecWithLogging(False, '[Tesseract] Uninstaller',
        TessUninstaller, '/S');
      AppendUninstallLog('[Tesseract] Waiting for uninstaller to complete...');
      WaitForFolderRemoval(ExpandConstant(TESSERACT_FOLDER), '[Tesseract]', 30000);
    end
    else
      AppendUninstallLog('[Tesseract] unins000.exe not found  -  skipping.');

    // Force-delete any remnants the uninstaller left behind
    Folder := ExpandConstant(TESSERACT_FOLDER);
    if DirExists(Folder) then
    begin
      AppendUninstallLog('[Tesseract] Remnants found, force-deleting: ' + Folder);
      if DelTree(Folder, True, True, True) then
        AppendUninstallLog('[Tesseract] DelTree succeeded.')
      else
        AppendUninstallLog('[Tesseract] DelTree returned FALSE for: ' + Folder);
    end
    else
      AppendUninstallLog('[Tesseract] Folder clean after uninstaller.');

    // Remove Tesseract from user PATH
    if RegQueryStringValue(HKCU, 'Environment', 'Path', CurrentPath) then
    begin
      StringChangeEx(CurrentPath,
        ExpandConstant(TESSERACT_FOLDER) + ';', '', True);
      StringChangeEx(CurrentPath,
        ';' + ExpandConstant(TESSERACT_FOLDER), '', True);
      RegWriteExpandStringValue(HKCU, 'Environment', 'Path', CurrentPath);
      AppendUninstallLog('[Tesseract] Removed from user PATH.');
    end
    else
      AppendUninstallLog('[Tesseract] PATH entry not found  -  nothing to remove.');

    // Remove HKCU registry key (written by per-user install)
    if RegKeyExists(HKCU, 'SOFTWARE\Tesseract-OCR') then
    begin
      if RegDeleteKeyIncludingSubkeys(HKCU, 'SOFTWARE\Tesseract-OCR') then
        AppendUninstallLog('[Tesseract] HKCU registry key removed.')
      else
        AppendUninstallLog('[Tesseract] Failed to remove HKCU registry key.');
    end
    else
      AppendUninstallLog('[Tesseract] HKCU registry key not found (already clean).');

    // ----------------------------------------------------------------
    // REGISTRY CLEANUP: Remove Python and AI-Prowler uninstall entries.
    // The Python MSI uninstaller does not know about our manually-written
    // HKCU key so it leaves it behind. AI-Prowler's own Inno key may also
    // linger if {app} was forcibly deleted. Clean both here explicitly.
    // ----------------------------------------------------------------

    // Python 3.11.8 uninstall key (written manually by EnsurePythonRegistryEntry)
    if RegKeyExists(HKCU, 'Software\Microsoft\Windows\CurrentVersion\Uninstall\Python 3.11.8 (64-bit)') then
    begin
      if RegDeleteKeyIncludingSubkeys(HKCU, 'Software\Microsoft\Windows\CurrentVersion\Uninstall\Python 3.11.8 (64-bit)') then
        AppendUninstallLog('[Registry] Python 3.11.8 uninstall key removed from HKCU.')
      else
        AppendUninstallLog('[Registry] Failed to remove Python 3.11.8 key from HKCU.');
    end
    else
      AppendUninstallLog('[Registry] Python 3.11.8 key not found in HKCU (already clean).');

    // Also check HKLM in case it was installed system-wide
    if RegKeyExists(HKLM, 'Software\Microsoft\Windows\CurrentVersion\Uninstall\Python 3.11.8 (64-bit)') then
    begin
      if RegDeleteKeyIncludingSubkeys(HKLM, 'Software\Microsoft\Windows\CurrentVersion\Uninstall\Python 3.11.8 (64-bit)') then
        AppendUninstallLog('[Registry] Python 3.11.8 uninstall key removed from HKLM.')
      else
        AppendUninstallLog('[Registry] Failed to remove Python 3.11.8 key from HKLM (may need elevation).');
    end;

    // AI-Prowler uninstall keys  -  Inno writes these under both the app GUID and name.
    // Check all common patterns to catch any version that was ever installed.
    if RegDeleteKeyIncludingSubkeys(HKCU, 'Software\Microsoft\Windows\CurrentVersion\Uninstall\AI-Prowler_is1') then
      AppendUninstallLog('[Registry] AI-Prowler HKCU key (is1) removed.')
    else if RegKeyExists(HKCU, 'Software\Microsoft\Windows\CurrentVersion\Uninstall\AI-Prowler_is1') then
      AppendUninstallLog('[Registry] AI-Prowler HKCU key (is1) could not be removed.');

    if RegDeleteKeyIncludingSubkeys(HKLM, 'Software\Microsoft\Windows\CurrentVersion\Uninstall\AI-Prowler_is1') then
      AppendUninstallLog('[Registry] AI-Prowler HKLM key (is1) removed.')
    else if RegKeyExists(HKLM, 'Software\Microsoft\Windows\CurrentVersion\Uninstall\AI-Prowler_is1') then
      AppendUninstallLog('[Registry] AI-Prowler HKLM key (is1) could not be removed.');

    // WOW6432Node variants (32-bit view on 64-bit Windows)
    if RegDeleteKeyIncludingSubkeys(HKLM, 'Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\AI-Prowler_is1') then
      AppendUninstallLog('[Registry] AI-Prowler WOW6432Node key removed.');

    Folder := ExpandConstant(OLLAMA_DATA_FOLDER);
    if DirExists(Folder) then
    begin
      AppendUninstallLog('[Data] Deleting: ' + Folder);
      if DelTree(Folder, True, True, True) then
        AppendUninstallLog('[Data] Ollama data delete requested.')
      else
        AppendUninstallLog('[Data] DelTree returned FALSE for: ' + Folder);
    end
    else
      AppendUninstallLog('[Data] Ollama data folder not found: ' + Folder);

    // ----------------------------------------------------------------
    // SETTINGS CONFIG  -  always delete on uninstall.
    // This is the file that causes the 'wrong model on reinstall' bug.
    // It must never survive into a fresh install.
    // ----------------------------------------------------------------
    DeleteFileIfExists(ExpandConstant('{%USERPROFILE}\.rag_config.json'));
    AppendUninstallLog('[Config] Deleted .rag_config.json (always removed)');

    DeleteFileIfExists(ExpandConstant('{%USERPROFILE}\.rag_license.key'));
    AppendUninstallLog('[Config] Deleted .rag_license.key (always removed)');

    // ----------------------------------------------------------------
    // RAG DATABASE + TRACKING FILES
    // Ask the user.  If they keep the database, the tracking files
    // (.rag_file_tracking.json, .rag_email_index.json,
    //  .rag_auto_update_dirs.json) are also kept  -  they record which
    // files are already indexed and which folders are watched, so
    // after reinstall the app knows the database is already up to date
    // and does not re-index everything from scratch.
    // If they delete the database, those files are meaningless and go too.
    // (No spreadsheet to ask about here — nothing is ever deployed under
    // that name; see [Files] section and InstallJobTrackerSpreadsheet.)
    //
    // SILENT MODE GUARD: When Inno runs our uninstaller automatically
    // during an upgrade it passes /SILENT, which suppresses MsgBox.
    // In that case we always KEEP the data — never silently destroy it.
    // ----------------------------------------------------------------
    if UninstallSilent then
    begin
      DeleteRagDB := False;
      AppendUninstallLog('[RAG] Silent uninstall detected — keeping all user data (safe upgrade default).');
    end
    else
    DeleteRagDB := MsgBox(
      'Delete AI-Prowler data files?' + #13#10 +
      '' + #13#10 +
      'This includes:' + #13#10 +
      '  - RAG vector database (re-indexing required after reinstall)' + #13#10 +
      '  - Index tracking files (.rag_file_tracking.json, etc.)' + #13#10 +
      '  - Self-Learning knowledge base (all recorded learnings)' + #13#10 +
      '' + #13#10 +
      'YES - delete all data files (clean slate - your data will be lost)' + #13#10 +
      'NO  - keep all data files (safe for reinstall - your data is preserved)' + #13#10 +
      '' + #13#10 +
      'RAG database:       ' + ExpandConstant(RAG_DB_FOLDER) + #13#10 +
      'Learnings folder:   ' + ExpandConstant(LEARNINGS_FOLDER),
      mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES;

    if DeleteRagDB then
    begin
      // Delete the vector database
      // The index may live in rag_database_v2 (index_upgrade.py); both go.
      DelTree(ExpandConstant(RAG_DB_FOLDER) + '_v2', True, True, True);
      DelTree(ExpandConstant(RAG_DB_FOLDER) + '_old_remove', True, True, True);
      DeleteFile(ExpandConstant('{%USERPROFILE}\AI-Prowler\rag_index.json'));
      DeleteFile(ExpandConstant('{%USERPROFILE}\AI-Prowler\rag_index_status.json'));
      DeleteFile(ExpandConstant('{%USERPROFILE}\AI-Prowler\rag_index_build.lock'));
      Folder := ExpandConstant(RAG_DB_FOLDER);
      if DirExists(Folder) then
      begin
        AppendUninstallLog('[RAG] Deleting database: ' + Folder);
        if DelTree(Folder, True, True, True) then
          AppendUninstallLog('[RAG] Database deleted.')
        else
          AppendUninstallLog('[RAG] DelTree returned FALSE for: ' + Folder);
      end
      else
        AppendUninstallLog('[RAG] Database folder not found: ' + Folder);

      // Delete tracking files  -  useless without the database
      DeleteFileIfExists(ExpandConstant('{%USERPROFILE}\.rag_file_tracking.json'));
      AppendUninstallLog('[RAG] Deleted .rag_file_tracking.json');
      DeleteFileIfExists(ExpandConstant('{%USERPROFILE}\.rag_email_index.json'));
      AppendUninstallLog('[RAG] Deleted .rag_email_index.json');
      DeleteFileIfExists(ExpandConstant('{%USERPROFILE}\.rag_auto_update_dirs.json'));
      AppendUninstallLog('[RAG] Deleted .rag_auto_update_dirs.json');

      // ── Self-Learning knowledge base ──────────────────────────────────────
      // The learnings JSON file and folder live under ~/.ai-prowler/learnings/
      // Deleting this removes all recorded learnings (facts, business lessons,
      // project insights, etc.) — the ChromaDB learnings collection in the RAG
      // database folder is already handled by the database deletion above.
      Folder := ExpandConstant(LEARNINGS_FOLDER);
      if DirExists(Folder) then
      begin
        AppendUninstallLog('[Learnings] Deleting learnings folder: ' + Folder);
        if DelTree(Folder, True, True, True) then
          AppendUninstallLog('[Learnings] Learnings folder deleted.')
        else
          AppendUninstallLog('[Learnings] DelTree returned FALSE for: ' + Folder);
      end
      else
        AppendUninstallLog('[Learnings] Learnings folder not found: ' + Folder);

      // Job database folder anchor — no spreadsheet file to delete here.
      // No production install ever had AI-Prowler_Job_Tracker.xlsx deployed
      // (see [Files] section), so there is nothing on disk under this name
      // to clean up. default_spreadsheet_path in config.json is still a
      // real, load-bearing key though — it anchors the job database's
      // folder at runtime — so it's still cleared below as part of a
      // clean-slate delete-all-data choice.
      // Remove default_spreadsheet_path from ~/.ai-prowler/config.json
      // We do this with a PowerShell one-liner to avoid hand-rolling JSON
      // manipulation in Pascal for the uninstall path.
      PsFileXl := MakeTempFile('xl_uncfg');
      PsFileXl := Copy(PsFileXl, 1, Length(PsFileXl) - 4) + '.ps1';
      PsContentsXl :=
        '$ErrorActionPreference = "Continue"' + #13#10 +
        '$cfg = "' + ExpandConstant(AI_PROWLER_CFG_FILE) + '"' + #13#10 +
        'if (Test-Path $cfg) {' + #13#10 +
        '    try {' + #13#10 +
        '        $j = Get-Content $cfg -Raw | ConvertFrom-Json' + #13#10 +
        '        $j.PSObject.Properties.Remove("default_spreadsheet_path")' + #13#10 +
        '        $j | ConvertTo-Json -Depth 10 | Set-Content $cfg -Encoding UTF8' + #13#10 +
        '        Write-Host "Removed default_spreadsheet_path from config." }' + #13#10 +
        '    catch { Write-Host "Could not update config: $_" }' + #13#10 +
        '} else { Write-Host "Config not found — nothing to update." }' + #13#10;
      SaveStringToFile(PsFileXl, PsContentsXl, False);
      ExecWithLogging(False, '[JobDB] RemoveCfgPath', 'powershell.exe',
        '-NoProfile -ExecutionPolicy Bypass -File "' + PsFileXl + '"');
      DeleteFileIfExists(PsFileXl);
    end
    else
    begin
      AppendUninstallLog('[RAG] User chose to keep data files.');
      AppendUninstallLog('[RAG]   Kept: ' + ExpandConstant(RAG_DB_FOLDER));
      AppendUninstallLog('[RAG]   Kept: .rag_file_tracking.json');
      AppendUninstallLog('[RAG]   Kept: .rag_email_index.json');
      AppendUninstallLog('[RAG]   Kept: .rag_auto_update_dirs.json');
      AppendUninstallLog('[Learnings]   Kept: ' + ExpandConstant(LEARNINGS_FOLDER));
    end;

    // ----------------------------------------------------------------
    // STARTUP TASK: Remove logon task so no broken task is left behind
    // after uninstall. A stale task pointing at a deleted RAG_RUN.bat
    // would show an error every time the user logs on.
    // ----------------------------------------------------------------
    RemoveStartupTask;

    AppendUninstallLog('=== UNINSTALL SUMMARY ===');

    if DirExists(ExpandConstant(OLLAMA_FOLDER)) then
      AppendUninstallLog('[Summary] Ollama folder: STILL PRESENT')
    else
      AppendUninstallLog('[Summary] Ollama folder: REMOVED');

    if DirExists(ExpandConstant(PY_FOLDER)) then
      AppendUninstallLog('[Summary] Python folder: STILL PRESENT')
    else
      AppendUninstallLog('[Summary] Python folder: REMOVED');

    if DirExists(ExpandConstant(OLLAMA_DATA_FOLDER)) then
      AppendUninstallLog('[Summary] Ollama data folder: STILL PRESENT')
    else
      AppendUninstallLog('[Summary] Ollama data folder: REMOVED');

    if DirExists(ExpandConstant(TESSERACT_FOLDER)) then
      AppendUninstallLog('[Summary] Tesseract folder: STILL PRESENT')
    else
      AppendUninstallLog('[Summary] Tesseract folder: REMOVED');

    if DirExists(ExpandConstant(RAG_DB_FOLDER)) then
      AppendUninstallLog('[Summary] RAG database folder: STILL PRESENT')
    else
      AppendUninstallLog('[Summary] RAG database folder: REMOVED or NOT FOUND');

    if DirExists(ExpandConstant(LEARNINGS_FOLDER)) then
      AppendUninstallLog('[Summary] Learnings folder: STILL PRESENT')
    else
      AppendUninstallLog('[Summary] Learnings folder: REMOVED or NOT FOUND');

    // Registry summary
    if RegKeyExists(HKCU, 'Software\Microsoft\Windows\CurrentVersion\Uninstall\Python 3.11.8 (64-bit)') then
      AppendUninstallLog('[Summary] Python registry key: STILL PRESENT')
    else
      AppendUninstallLog('[Summary] Python registry key: REMOVED');

    if RegKeyExists(HKCU, 'Software\Microsoft\Windows\CurrentVersion\Uninstall\AI-Prowler_is1') or
       RegKeyExists(HKLM, 'Software\Microsoft\Windows\CurrentVersion\Uninstall\AI-Prowler_is1') then
      AppendUninstallLog('[Summary] AI-Prowler registry key: STILL PRESENT')
    else
      AppendUninstallLog('[Summary] AI-Prowler registry key: REMOVED');

    // Startup task summary — query task to confirm it was removed
    Exec(ExpandConstant('{sys}\schtasks.exe'),
      '/Query /TN "' + STARTUP_TASK_NAME + '"',
      '', SW_HIDE, ewWaitUntilTerminated, TaskQueryCode);
    if TaskQueryCode <> 0 then
      AppendUninstallLog('[Summary] Startup task (' + STARTUP_TASK_NAME + '): REMOVED')
    else
      AppendUninstallLog('[Summary] Startup task (' + STARTUP_TASK_NAME + '): STILL PRESENT - remove manually via Task Scheduler');

    // (No spreadsheet summary — nothing is ever deployed under that name;
    // see [Files] section and InstallJobTrackerSpreadsheet.)
    AppendUninstallLog('=== UNINSTALL FINISHED ===');
  end
  else if CurUninstallStep = usPostUninstall then
  begin
    // ----------------------------------------------------------------
    // POST-UNINSTALL: Remove {app} folder using a deferred batch file.
    // Cannot use DelTree here  -  unins000.exe lives in {app} and Windows
    // holds a handle on the folder until the uninstaller process exits.
    // DeferredDeleteFolder launches a batch with ewNoWait that wakes up
    // ~7 seconds later (after full process exit) and runs rd /s /q.
    // ----------------------------------------------------------------
    Folder := ExpandConstant('{app}');
    if DirExists(Folder) then
      DeferredDeleteFolder(Folder)
    else
      AppendUninstallLog('[App] App folder already clean.');
  end;
end;