@echo off
REM =====================================================================
REM  run_tests_lexi_e2e.bat - Lexi Playwright E2E runner (2026-12-19)
REM
REM  USAGE
REM    run_tests_lexi_e2e.bat             headless, full speed
REM    run_tests_lexi_e2e.bat --human     visible browser, slowed down,
REM                                       to watch Lexi like a person
REM    run_tests_lexi_e2e.bat --fast      headless (same as no argument)
REM    run_tests_lexi_e2e.bat --fidelity  real Edge (channel msedge),
REM                                       persistent profile, service
REM                                       workers allowed, real autoplay
REM                                       policy, no simulated seam;
REM                                       runs test_lexi_fidelity.py
REM                                       (silent-open no-popup tests).
REM                                       Skips honestly if Edge absent.
REM    run_tests_lexi_e2e.bat -k greeting any extra pytest args
REM    run_tests.bat lexi-browser [--human]   same suite via run_tests.bat
REM
REM  SAFETY
REM    Sandbox only: in-process server on a free port, fake identity,
REM    tmp settings/DBs/audit, no provider keys, no AI spend, David's
REM    real Lexi data is never touched. Headless unless --human.
REM
REM  OUTPUT
REM    Screen + UTF-8 log in test_logs\lexi_e2e_<date>_<time>.log.
REM    Failure artifacts (screenshot/trace/console/network/video state):
REM    tests\lexi\browser\artifacts\<test name>\
REM    Exit code is pytest's own (0 = all passed).
REM =====================================================================
setlocal
cd /d "%~dp0"

set "LEXI_BROWSER=1"
set "LEXI_BROWSER_HUMAN="
set "LEXI_FIDELITY="
set "REST="
:collect
if "%~1"=="" goto :run
if /i "%~1"=="--human" (set "LEXI_BROWSER_HUMAN=1"& shift& goto :collect)
if /i "%~1"=="--fast" (shift& goto :collect)
if /i "%~1"=="--fidelity" (set "LEXI_FIDELITY=1"& set "LEXI_BROWSER_CHANNEL=msedge"& shift& goto :collect)
set "REST=%REST% %1"
shift
goto :collect

:run
set "PYTHON=%LocalAppData%\Programs\Python\Python311\python.exe"
if not exist "%PYTHON%" (
    echo WARNING: Python not found at %PYTHON% - trying python on PATH
    set "PYTHON=python"
)
"%PYTHON%" -c "import pytest" 2>nul || "%PYTHON%" -m pip install pytest --quiet
"%PYTHON%" -c "import playwright" 2>nul || "%PYTHON%" -m pip install playwright --quiet
REM Fidelity uses the installed Edge (channel msedge): skip the
REM bundled-Chromium check/install entirely in that mode.
if defined LEXI_FIDELITY goto :skip_chromium_check
"%PYTHON%" -c "from playwright.sync_api import sync_playwright; p=sync_playwright().start(); b=p.chromium.launch(headless=True); b.close(); p.stop()" 2>nul || "%PYTHON%" -m playwright install chromium
:skip_chromium_check

set "LOGDIR=%~dp0test_logs"
if not exist "%LOGDIR%" mkdir "%LOGDIR%" >nul 2>&1
set "STAMP=%date:~-4%%date:~4,2%%date:~7,2%_%time:~0,2%%time:~3,2%%time:~6,2%"
set "STAMP=%STAMP: =0%"
set "LOGFILE=%LOGDIR%\lexi_e2e_%STAMP%.log"
set "LOGFILE_RAW=%LOGFILE%.rawutf16"

if defined LEXI_BROWSER_HUMAN (echo [run_tests_lexi_e2e] HUMAN MODE: watch the browser window) else (echo [run_tests_lexi_e2e] Headless)
if defined LEXI_FIDELITY (echo [run_tests_lexi_e2e] FIDELITY MODE: real Edge, persistent profile, real autoplay policy, no simulated seam)
set "TESTPATH=tests\lexi\browser"
if defined LEXI_FIDELITY set "TESTPATH=tests\lexi\browser\test_lexi_fidelity.py"
echo [run_tests_lexi_e2e] Tests: %TESTPATH% %REST%
powershell -NoProfile -ExecutionPolicy Bypass -Command "& '%PYTHON%' -m pytest '%TESTPATH%' -v -p no:cacheprovider --rootdir '%~dp0.' %REST% 2>&1 | Tee-Object -FilePath '%LOGFILE_RAW%'; exit $LASTEXITCODE"
set "TEST_RC=%ERRORLEVEL%"

powershell -NoProfile -ExecutionPolicy Bypass -Command "(Get-Content -Path '%LOGFILE_RAW%' -Encoding Unicode) | Set-Content -Path '%LOGFILE%' -Encoding utf8" >nul 2>&1
del "%LOGFILE_RAW%" >nul 2>&1

echo.
if "%TEST_RC%"=="0" (echo [run_tests_lexi_e2e] PASSED) else (echo [run_tests_lexi_e2e] FAILED - exit code %TEST_RC%)
echo [run_tests_lexi_e2e] Full log saved to: %LOGFILE%
endlocal & exit /b %TEST_RC%
