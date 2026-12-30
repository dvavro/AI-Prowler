# AI-Prowler — coding rules for Claude, Muse, or Grok

project_overview() shows this file at the start of every coding session. Keep it short; David edits it.

## Never
- Never run RAG_RUN.bat (not as script_path, not from a helper). It starts a second AI-Prowler, which stops the HTTP/MCP server and drops the connector.
- Never run the full test regression (run_tests.bat with no paths, ~45 min) unless David asks. Run only the tests that cover what changed.

## Editing
- Use apply_patch for code edits (2-3 context lines per hunk; dry_run=True for big changes).
- Before changing a function's signature or behaviour: find_references, and call_graph for anything with callers in other files.
- Before a multi-file change: checkpoint_files.
- Shell commands (deletes etc.): write a small .py or .bat helper in a scratch folder outside this one, run it, then delete it. Python is %LocalAppData%\Programs\Python\Python311\python.exe.

## Testing
- tests_for_file → run_tests with those paths only.
- GUI E2E (Playwright) tests always run in human mode (--human): visible browser, slowed clicks, key-by-key typing. run_tests does this automatically for tests\gui_*e2e* paths.
- JS in the PWAs: syntax_check the .js / node --check, then pwa_check the page.
- Every new @mcp.tool needs a row in mcp_tool_catalog.py, and a decision on _TIER_A_SUPPRESSED (server mode).
- Every new top-level .py file must be added to AI-Prowler-Setup.iss [Files], scripts/release.py, update_install.bat and update_install_server.bat.

## Deploying
- Own install: update_install.bat. Server: update_install_shared_dir.bat (dev PC → Z:\AI-Prowler-Server-shared), then update_install_server.bat on the server.
- Server mode: agents run on the Agent API Key from the Small Business tab; PWA users can't change agent AI settings.
