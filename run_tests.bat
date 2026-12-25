@echo off
echo [run_tests] Loading token...
if not defined AIPROWLER_JOBS_TOKEN for /f "delims=" %%T in ('powershell -NoProfile -ExecutionPolicy Bypass -Command "(Get-Content $env:USERPROFILE\.ai-prowler\config.json | ConvertFrom-Json).remote_token"') do set AIPROWLER_JOBS_TOKEN=%%T
REM Load AIPROWLER_JOBS_TOKEN from config.json if not set
if not defined AIPROWLER_JOBS_TOKEN (
    for /f "delims=" %%T in ('powershell -NoProfile -ExecutionPolicy Bypass -Command "$p=$env:APPDATA+'\AI-Prowler\config.json'; (Get-Content $p | ConvertFrom-Json).bearer_token"') do set AIPROWLER_JOBS_TOKEN=%%T
)
REM =====================================================================
REM  run_tests.bat — AI-Prowler test runner
REM
REM  Uses "python -m pytest" instead of "pytest" directly to avoid the
REM  common Windows PATH issue where pytest.exe is not found even after
REM  install (Scripts folder not on PATH, Windows Store Python alias
REM  conflicts, etc.).
REM
REM  DEFAULT RUN (safe — no real Cloudflare tunnels or live Worker):
REM    run_tests.bat                                        — run all safe tests
REM    run_tests.bat tests\gui\                             — run GUI tests only
REM    run_tests.bat tests\mcp_tests\                             — run MCP tests only
REM    run_tests.bat tests\unit\                            — run unit tests only
REM    run_tests.bat tests\subscription\                    — subscription mocks only
REM    run_tests.bat tests\analysis\                        — AI analysis tests
REM    run_tests.bat tests\unit\messaging\                  — SMS/WhatsApp tests
REM    run_tests.bat tests\ -k encoding                     — keyword filter
REM    run_tests.bat tests\ -m "not slow"                   — skip slow tests
REM
REM  *** EXCLUDED FROM DEFAULT RUN (tests\pytest.ini's -m list: e2e, live_worker, live_api_cost,
REM      job_sheet_e2e, mcp_tool_e2e, live_remote, live_pwa, live_db, manual and the live browser suites;
REM      tests\unit\test_regression_excludes_live_tests.py keeps that list complete) ***
REM
REM    e2e — the one that MINTS A REAL LICENSE + CREATES A REAL CLOUDFLARE TUNNEL
REM    (tests\test_tunnel_ingress_e2e.py TestProvisioningE2E) also needs
REM    AIPROWLER_ALLOW_REAL_PROVISIONING=1 (2026-12-18), so "-m e2e" alone never runs it.
REM    NEVER run by accident — pollutes Cloudflare tunnel list and KV store.
REM
REM      set AIPROWLER_ALLOW_REAL_PROVISIONING=1 ^& run_tests.bat tests\test_tunnel_ingress_e2e.py -m e2e -v
REM      run_tests.bat tests\e2e\ -m e2e -v
REM
REM    live_worker — hits the LIVE production Worker at api.ai-prowler.com.
REM    Only run when explicitly validating the Worker API contract.
REM
REM      run_tests.bat tests\subscription\test_worker_api.py -v -m live_worker
REM =====================================================================
setlocal

REM ── PAID live agent cost tests (2026-11-03, David) ───────────────────────────
REM   run_tests.bat live-api-cost                  all five, asks before each, browser on
REM   run_tests.bat live-api-cost -k jobs          just one (tickets/bookings/jobs/hr/task)
REM   run_tests.bat live-api-cost --yes            don't ask (already agreed)
REM   run_tests.bat live-api-cost --no-human       no browser
REM They spend REAL API credits on the Agent API Key and work on the REAL install
REM (practice mode, test records removed afterwards) — never part of a normal run.
REM Results: tests\live_api_cost\results\live_cost_<PC>_<time>.md
if /i "%~1"=="live-api-cost" goto :live_api_cost

REM ── Agents GUI suite, $0 API cost (2026-11-03, David) ───────────────────────────
REM   run_tests.bat agents-gui                 human mode: visible browser, slowed clicks, key-by-key typing
REM   run_tests.bat agents-gui --fast          headless, full speed
REM   run_tests.bat agents-gui -k smoke        one group
REM Throwaway sandbox servers only (tests\gui_agents_e2e\ag_server.py); every AI call is answered by the
REM stand-in AI inside the sandbox — never a paid API, never the real install. Never part of a normal run.
REM Spec: tests\gui_agents_e2e\AGENTS_GUI_E2E_TEST_SPEC.md   Logs: tests\gui_agents_e2e\results\run_<time>\
if /i "%~1"=="agents-gui" goto :agents_gui

REM -- Lexi browser E2E (2026-12-19 greeting regression) --
REM   run_tests.bat lexi-browser            headless Playwright suite
REM   run_tests.bat lexi-browser --human    visible browser, slowed down
REM Sandbox only (tmp settings/DBs, fake identity, no keys/spend); see
REM tests\lexi\browser\conftest.py. Logs: test_logs\lexi_e2e_*.log
if /i "%~1"=="lexi-browser" goto :lexi_browser

REM ── Database sandbox ──────────────────────────────────────────────────────────
REM AIPROWLER_TEST_STATE_DIR is read by rag_preprocessor.py at module import
REM time to redirect CHROMA_DB_PATH away from ~/AI-Prowler/rag_database to a
REM throwaway temp directory.  Without this, any test that bypasses isolated_env
REM (or that loses the monkeypatch through a subprocess boundary) writes to the
REM real production database and can corrupt it via the ChromaDB HNSW cold-init
REM race condition (v9.0.1 — see rag_preprocessor.get_chroma_client() docstring).
set AIPROWLER_TEST_STATE_DIR=%TEMP%\ai_prowler_test_%RANDOM%
echo [run_tests] Sandbox DB: %AIPROWLER_TEST_STATE_DIR%

set PYTHON=%LocalAppData%\Programs\Python\Python311\python.exe

REM Fall back to "python" on PATH only if the explicit path doesn't exist.
REM Using the explicit path avoids the Windows Store Python alias and
REM any PATH ordering issues entirely.
if not exist "%PYTHON%" (
    echo WARNING: Python not found at %PYTHON%
    echo Trying python on PATH...
    set PYTHON=python
)

REM Auto-install pytest and pyflakes if missing (gets uninstalled with AI-Prowler).
"%PYTHON%" -c "import pytest" 2>nul || "%PYTHON%" -m pip install pytest pytest-mock pytest-asyncio pyflakes --quiet
REM Auto-install Playwright for the GUI E2E suites (separate check: pytest may
REM already be installed while playwright is not). --quiet keeps the log clean.
"%PYTHON%" -c "import playwright" 2>nul || "%PYTHON%" -m pip install playwright pytest-playwright --quiet
REM Auto-install the time-machine plugin (2026-10-21). The HR / Jobs time-machine
REM tests need its `time_machine` fixture; an AI-Prowler uninstall removes it and
REM the pytest check above only reinstalls pytest itself, so tests\mcp_tests\
REM test_hr_timemachine_flow.py ERRORed ("fixture 'time_machine' not found") and
REM the GUI time-machine suites silently skipped. Same packages as
REM tests\install_gui_jobs_e2e_deps.bat.
"%PYTHON%" -c "import time_machine" 2>nul || "%PYTHON%" -m pip install time-machine pytest-html pytest-rerunfailures --quiet

REM ── Personal Jobs app E2E in a throwaway sandbox (2026-10-13, David) ───────
REM   run_tests.bat jobs-sandbox --human                 watch it, test date = today
REM   run_tests.bat jobs-sandbox --human -k CAL          just the calendar tests
REM   run_tests.bat jobs-sandbox --human --date 2026-11-02   another test date
REM Runs ALL personal Jobs-app tests against the time machine's throwaway copy
REM of AI-Prowler (empty database, email/SMS caught, server and browser clocks
REM on the test date) — the real install and its jobs are never touched.
REM Results: tests\gui_jobs_e2e\artifacts\latest\SUMMARY.txt
if /i "%~1"=="jobs-sandbox" goto :jobs_sandbox

REM Default to tests\ with verbose output if no args given.
REM Deliberately NOT passing an explicit -m here — pytest.ini's own addopts
REM already carries the full, current exclusion list (e2e, manual,
REM live_remote, live_pwa, live_db, job_sheet_e2e, mcp_tool_e2e). A second
REM hardcoded -m HERE used to override that list on the command line
REM (pytest takes the last -m it sees), and this one had drifted stale —
REM missing job_sheet_e2e and mcp_tool_e2e entirely, so real-API-cost /
REM real-state MCP tool E2E tests silently ran every time run_tests.bat
REM was invoked with no arguments, alongside AIPROWLER_TEST_STATE_DIR
REM sandboxing that makes those specific tests hang instead of failing
REM cleanly. Single source of truth for the exclusion list is now
REM pytest.ini alone — update it there, never re-add an -m here.
REM ── Log file (2026-09-24) ────────────────────────────────────────────────
REM Screen output was the ONLY record of a test run — closed the window or
REM scrolled past it and it was gone. Every run now ALSO writes a full copy
REM to test_logs\ next to this script, timestamped so runs don't overwrite
REM each other. %~dp0 (this script's own directory) is used rather than a
REM hardcoded path so this works identically whether run from the dev
REM working copy or a real install — it never needs its own entry in
REM update_install.bat/MANIFEST_FILES/AI-Prowler-Setup.iss the way an
REM app source file would, since it's a dev-only tool, not something an
REM end-user install ships (see run_tests.bat's absence from those three
REM lists — deliberate, not an oversight of the kind mcp_tool_catalog.py
REM was).
REM
REM Piped through PowerShell's Tee-Object for simultaneous screen+file
REM output (cmd.exe has no built-in tee). This is NOT a naive
REM "pytest | powershell" pipe, which would silently lose pytest's real
REM exit code (a plain pipe's errorlevel reflects the LAST stage, i.e.
REM Tee-Object's, not pytest's) — that would be a serious regression,
REM since release_gate.bat's Suite 4 calls this script and reads
REM %ERRORLEVEL% immediately after to decide pass/fail. Instead, a single
REM PowerShell invocation runs pytest itself via the native call operator
REM (&), pipes ITS OWN output to Tee-Object, then explicitly
REM "exit $LASTEXITCODE". $LASTEXITCODE is only ever set by a native
REM executable (pytest.exe/python.exe here) — Tee-Object is a cmdlet and
REM never touches it — so it still holds pytest's real exit code right up
REM until powershell.exe exits with it, which is exactly the value
REM run_tests.bat's own caller sees in %ERRORLEVEL% afterward. Verified
REM against release_gate.bat's own Suite 4 usage before shipping this.
set "LOGDIR=%~dp0test_logs"
if not exist "%LOGDIR%" mkdir "%LOGDIR%" >nul 2>&1
set "STAMP=%date:~-4%%date:~4,2%%date:~7,2%_%time:~0,2%%time:~3,2%%time:~6,2%"
set "STAMP=%STAMP: =0%"
set "LOGFILE=%LOGDIR%\test_run_%STAMP%.log"

REM 2026-09-24, second fix: the ForEach-Object + per-line Add-Content
REM approach above (kept here in this comment for the record) turned out to
REM have a real problem on a full, verbose, 5000+-test run: Add-Content
REM opens, seeks-to-end, writes, and closes the file EVERY SINGLE LINE —
REM for thousands of lines that's thousands of file-handle round trips,
REM slow enough that the run appeared to never print its final summary at
REM all (reported directly: "did not print the end result"). Tee-Object
REM keeps ONE file handle open for the whole pipeline — dramatically
REM cheaper — so it's back in use for the live tee; its missing -Encoding
REM parameter (confirmed absent on this machine's PowerShell, see the
REM earlier comment in git history) is instead solved by a single,
REM one-time UTF-16LE -> UTF-8 conversion pass AFTER the run finishes,
REM rather than per-line during it.
set "LOGFILE_RAW=%LOGFILE%.rawutf16"
if "%~1"=="" (
    powershell -NoProfile -ExecutionPolicy Bypass -Command "& '%PYTHON%' -m pytest tests\ -v --ignore=tests/e2e --ignore=tests/gui_remote_e2e 2>&1 | Tee-Object -FilePath '%LOGFILE_RAW%'; exit $LASTEXITCODE"
) else (
    powershell -NoProfile -ExecutionPolicy Bypass -Command "& '%PYTHON%' -m pytest %* 2>&1 | Tee-Object -FilePath '%LOGFILE_RAW%'; exit $LASTEXITCODE"
)
set "TEST_RC=%ERRORLEVEL%"

powershell -NoProfile -ExecutionPolicy Bypass -Command "(Get-Content -Path '%LOGFILE_RAW%' -Encoding Unicode) | Set-Content -Path '%LOGFILE%' -Encoding utf8" >nul 2>&1
del "%LOGFILE_RAW%" >nul 2>&1

echo.
echo [run_tests] Full log saved to: %LOGFILE%

endlocal & exit /b %TEST_RC%

:live_api_cost
set "PYTHON=%LocalAppData%\Programs\Python\Python311\python.exe"
if not exist "%PYTHON%" set PYTHON=python
set "AIPROWLER_LIVE_API_COST=1"
set "AIPROWLER_TEST_STATE_DIR="
set "LC_YES="
set "LC_HUMAN=--live-human"
set "LC_REST="
:lc_loop
shift
if "%~1"=="" goto :lc_go
if /i "%~1"=="--yes" (set "LC_YES=--live-yes"& goto :lc_loop)
if /i "%~1"=="--no-human" (set "LC_HUMAN="& goto :lc_loop)
if /i "%~1"=="--human" goto :lc_loop
if /i "%~1"=="--dry" (set "LC_YES=--live-dry"& set "LC_HUMAN="& goto :lc_loop)
set "LC_REST=%LC_REST% %1"
goto :lc_loop
:lc_go
"%PYTHON%" -c "import pytest" 2>nul || "%PYTHON%" -m pip install pytest --quiet
"%PYTHON%" -c "import playwright" 2>nul || "%PYTHON%" -m pip install playwright --quiet
echo [run_tests] PAID live agent cost tests on this PC's real AI-Prowler (practice mode, test data removed)
"%PYTHON%" -m pytest "%~dp0tests\live_api_cost" -m live_api_cost -s -v -p no:cacheprovider --rootdir "%~dp0." %LC_YES% %LC_HUMAN% %LC_REST%
set "TEST_RC=%ERRORLEVEL%"
endlocal & exit /b %TEST_RC%

:agents_gui
set "PYTHON=%LocalAppData%\Programs\Python\Python311\python.exe"
if not exist "%PYTHON%" set PYTHON=python
set "AIPROWLER_AGENTS_GUI=1"
set "AIPROWLER_TEST_STATE_DIR="
set "AG_FAST="
set "AG_REST="
:ag_loop
shift
if "%~1"=="" goto :ag_go
if /i "%~1"=="--fast" (set "AG_FAST=1"& goto :ag_loop)
if /i "%~1"=="--human" goto :ag_loop
set "AG_REST=%AG_REST% %1"
goto :ag_loop
:ag_go
"%PYTHON%" -c "import playwright, time_machine" 2>nul || "%PYTHON%" -m pip install playwright time-machine --quiet
if defined AG_FAST (echo [run_tests] Agents GUI suite - headless, full speed) else (echo [run_tests] Agents GUI suite - HUMAN MODE: watch the browser windows)
"%PYTHON%" -m pytest "%~dp0tests\gui_agents_e2e" -s -v -p no:cacheprovider --rootdir "%~dp0." %AG_REST%
set "TEST_RC=%ERRORLEVEL%"
endlocal & exit /b %TEST_RC%

:lexi_browser
set "LX_REST="
:lx_loop
shift
if "%~1"=="" goto :lx_go
set "LX_REST=%LX_REST% %1"
goto :lx_loop
:lx_go
call "%~dp0run_tests_lexi_e2e.bat" %LX_REST%
set "TEST_RC=%ERRORLEVEL%"
endlocal & exit /b %TEST_RC%

:jobs_sandbox
set "RT_REST="
for /f "tokens=1,*" %%a in ("%*") do set "RT_REST=%%b"
echo [run_tests] Personal Jobs app E2E in the time machine sandbox: %RT_REST%
"%PYTHON%" "%~dp0tests\run_gui_jobs_e2e.py" --sandbox --no-open %RT_REST%
set "TEST_RC=%ERRORLEVEL%"
endlocal & exit /b %TEST_RC%
