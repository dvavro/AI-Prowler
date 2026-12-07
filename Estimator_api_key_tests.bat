@echo off
REM =====================================================================
REM  Estimator_api_key_tests.bat - AI-Prowler Estimator Set B (paid) runner
REM
REM  Set B spends real money (one model call per check, about 60 calls for a
REM  full run), so it has its own launcher and is never part of any other run
REM  (spec "AI-Prowler Estimator - Human-Style Test Plan (Playwright)" §6.5).
REM
REM  USAGE (from this folder, next to run_tests_estimator.bat)
REM    Estimator_api_key_tests.bat                     everything, asks first, headless
REM    Estimator_api_key_tests.bat --watch             visible browser
REM    Estimator_api_key_tests.bat --yes --budget 10   no question, $10 cap
REM    Estimator_api_key_tests.bat -k electrical       one trade
REM    Estimator_api_key_tests.bat --feature inspector just the Inspector, every trade
REM    Estimator_api_key_tests.bat --record            also refresh Set A's recordings from passing replies
REM    Estimator_api_key_tests.bat --dry               the whole path with recorded replies - free, to check the setup
REM    Estimator_api_key_tests.bat --compare           the same tests on each provider (claude, grok, muse)
REM    Estimator_api_key_tests.bat --provider grok_api one provider (default: each role's own setting)
REM
REM  SAFETY
REM    Every run uses a throwaway data folder (ESTIMATOR_DATA_DIR and
REM    AIPROWLER_TEST_STATE_DIR point into %%TEMP%%), so the real
REM    %%USERPROFILE%%\AI-Prowler\Estimator\estimator.db is never touched.
REM    No browser is launched for bid PDFs and the Director watcher is off
REM    (tests\estimator\conftest.py) unless a test turns them on itself.
REM    The sandbox guard in tests\estimator\api_key\conftest.py refuses the
REM    real data folder and port 8770 before any page opens.
REM    In live mode the run checks the Agent API Key exists
REM    (providers.ready) before asking, and asks "Spend about $X? [y/N]"
REM    before spending anything (--yes skips the question). --dry spends
REM    nothing: recorded replies, no key, no question.
REM
REM  OUTPUT
REM    test_logs\api_key\<run>\report.html  (pytest-html, one per provider with --compare)
REM    test_logs\api_key\<run>\ai_log.csv   (every AI call: prompt, reply, tokens, cost)
REM    test_logs\api_key\<run>\pytest.log   (screen output, UTF-8)
REM    test_logs\api_key\<run>\summary.txt  (one line: "58 passed, 2 failed, $3.41 spent")
REM    The exit code is pytest's own (0 = all passed). With --compare it is
REM    0 only when every provider's run passed.
REM
REM  HOW IT RUNS PYTEST
REM    -s (no capture) so the ask-first question can be answered on the
REM    console: pytest's capture would swallow both the question and the
REM    answer. Output still lands in pytest.log (Tee-Object, as in
REM    run_tests_estimator.bat).
REM    -c tests\estimator\api_key\pytest.ini --rootdir <repo>: running pytest
REM    with the api_key dir as the target from the repo root would otherwise
REM    use the ROOT pytest.ini, which has no testpaths and no api_key
REM    exclusion (recon §7). The api_key ini governs; the conftest's
REM    deselect is the backstop (without AIPROWLER_ESTIMATOR_API_TESTS=1 the
REM    paid tests are not collected at all).
REM =====================================================================
setlocal
cd /d "%~dp0"

set "AIPROWLER_TEST_STATE_DIR=%TEMP%\ai_prowler_est_test_%RANDOM%%RANDOM%"
set "ESTIMATOR_DATA_DIR=%AIPROWLER_TEST_STATE_DIR%\estimator"
set "ESTIMATOR_WATCHER=off"
set "ESTIMATOR_PDF_BROWSER=none"
set "ESTIMATOR_BROWSER=1"
set "AIPROWLER_ESTIMATOR_API_TESTS=1"
echo [api_key_tests] Sandbox data folder: %ESTIMATOR_DATA_DIR%

set "PYTHON=%LocalAppData%\Programs\Python\Python311\python.exe"
if not exist "%PYTHON%" (
    echo WARNING: Python not found at %PYTHON% - trying python on PATH
    set "PYTHON=python"
)
"%PYTHON%" -c "import pytest" 2>nul || "%PYTHON%" -m pip install pytest --quiet
REM PyYAML: the Director playbooks are YAML.
"%PYTHON%" -c "import yaml" 2>nul || "%PYTHON%" -m pip install pyyaml --quiet
REM pytest-html: the report.html. run_tests_estimator.bat never invokes it
REM (recon §7), so this launcher installs and invokes it explicitly.
"%PYTHON%" -c "import pytest_html" 2>nul || "%PYTHON%" -m pip install pytest-html --quiet

REM ---- defaults ---------------------------------------------------------
set "BUDGET=5.00"
set "PROVIDER="
set "FEATURE="
set "YES="
set "DRY="
set "RECORD="
set "COMPARE="

REM ---- parse the arguments (space form, as in the spec examples) --------
:parse
if "%~1"=="" goto :parsed
if /i "%~1"=="--watch" (set "ESTIMATOR_BROWSER_HUMAN=1"& shift& goto :parse)
if /i "%~1"=="--yes" (set "YES=--yes"& shift& goto :parse)
if /i "%~1"=="--dry" (set "DRY=--dry"& shift& goto :parse)
if /i "%~1"=="--record" (set "RECORD=--record"& shift& goto :parse)
if /i "%~1"=="--compare" (set "COMPARE=1"& shift& goto :parse)
if /i "%~1"=="--budget" (set "BUDGET=%~2"& shift& shift& goto :parse)
if /i "%~1"=="--provider" (set "PROVIDER=%~2"& shift& shift& goto :parse)
if /i "%~1"=="--feature" (set "FEATURE=%~2"& shift& shift& goto :parse)
if /i "%~1"=="-k" (set "REST=%REST% -k %~2"& shift& shift& goto :parse)
REM Anything else is passed through to pytest verbatim.
set "REST=%REST% %1"
shift
goto :parse

:parsed
if "%BUDGET%"=="" (
    echo ERROR: --budget needs a value, e.g. --budget 10
    exit /b 2
)
set "LOGDIR=%~dp0test_logs\api_key"
if not exist "%LOGDIR%" mkdir "%LOGDIR%" >nul 2>&1
set "STAMP=%date:~-4%%date:~4,2%%date:~7,2%_%time:~0,2%%time:~3,2%%time:~6,2%"
set "STAMP=%STAMP: =0%"

set "FEATURE_ARG="
if not "%FEATURE%"=="" set "FEATURE_ARG=--feature %FEATURE%"
set "PYTEST_BASE=-s -v -p no:cacheprovider --rootdir "%~dp0." -c tests\estimator\api_key\pytest.ini --budget %BUDGET% %FEATURE_ARG% %DRY% %RECORD% %YES% %REST%"

set "OVERALL_RC=0"
if "%COMPARE%"=="1" goto :compare_runs
call :run_once "%STAMP%" "%PROVIDER%"
set "OVERALL_RC=%ERRORLEVEL%"
goto :done

:compare_runs
REM --compare: one pytest invocation per provider, one run folder and one
REM report per provider (the simpler shape; the conftest documents it).
for %%P in (claude_api grok_api muse_api) do (
    call :run_once "%STAMP%_%%P" "%%P"
    if errorlevel 1 set "OVERALL_RC=1"
)
goto :done

REM ---- one pytest run ---------------------------------------------------
REM %1 = run folder name, %2 = provider (empty = each role's own setting)
:run_once
set "RUN_DIR=%LOGDIR%\%~1"
if not exist "%RUN_DIR%" mkdir "%RUN_DIR%" >nul 2>&1
set "AIPROWLER_API_KEY_RUN_DIR=%RUN_DIR%"
set "PROV_ARG="
if not "%~2"=="" set "PROV_ARG=--provider %~2"
set "LOGFILE_RAW=%RUN_DIR%\pytest.log.rawutf16"
set "LOGFILE=%RUN_DIR%\pytest.log"
echo [api_key_tests] Run: %~1   Provider: %~2   Budget: $%BUDGET% %DRY% %RECORD%
REM pytest runs inside PowerShell so output is tee'd to the log AND pytest's
REM real exit code survives the pipe (same technique as run_tests.bat).
powershell -NoProfile -ExecutionPolicy Bypass -Command "& '%PYTHON%' -m pytest 'tests\estimator\api_key' %PYTEST_BASE% %PROV_ARG% --html '%RUN_DIR%\report.html' --self-contained-html 2>&1 | Tee-Object -FilePath '%LOGFILE_RAW%'; exit $LASTEXITCODE"
set "RUN_RC=%ERRORLEVEL%"

powershell -NoProfile -ExecutionPolicy Bypass -Command "(Get-Content -Path '%LOGFILE_RAW%' -Encoding Unicode) | Set-Content -Path '%LOGFILE%' -Encoding utf8" >nul 2>&1
del "%LOGFILE_RAW%" >nul 2>&1
if exist "%RUN_DIR%\summary.txt" (
    type "%RUN_DIR%\summary.txt"
) else (
    echo [api_key_tests] No summary written - pytest stopped before the session finished.
)
exit /b %RUN_RC%

:done
rmdir /s /q "%AIPROWLER_TEST_STATE_DIR%" >nul 2>&1

echo.
if "%OVERALL_RC%"=="0" (echo [api_key_tests] PASSED) else (echo [api_key_tests] FAILED - exit code %OVERALL_RC%)
echo [api_key_tests] Reports in: %LOGDIR%
endlocal & exit /b %OVERALL_RC%
