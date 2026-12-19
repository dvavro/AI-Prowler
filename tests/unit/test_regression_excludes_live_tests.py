"""The full regression (run_tests.bat with no arguments) must never run a test that touches real outside
accounts: real Cloudflare tunnels / licenses, the live subscription Worker (billing portal sessions), paid AI,
real emails or texts, or the live installed apps (2026-12-18, David: "except the e2e test that affects real
cloudflare accounts or operation or billing and charging or subscribe to AI-Prowler ... make sure they are not
included in the full regression suite").

Both pytest.ini files must deselect every such marker: tests\\pytest.ini (used for a run of tests\\) and the app
folder's pytest.ini (used for crm\\tests, compliance\\tests)."""
import ast
import re
from pathlib import Path

APP = Path(__file__).resolve().parents[2]
MUST_EXCLUDE = ("e2e", "live_worker", "manual", "live_pwa", "live_db", "live_remote", "job_sheet_e2e",
                "mcp_tool_e2e", "jobs_gui_e2e", "jobs_gui_e2e_server", "jobs_gui_timemachine", "remote_gui_e2e",
                "live_api_cost")


def _excluded(ini: Path) -> set:
    text = ini.read_text(encoding="utf-8")
    m = re.search(r'-m\s*"([^"]+)"', text)
    assert m, f"{ini} has no -m exclusion list"
    return set(re.findall(r"not\s+([A-Za-z_][A-Za-z0-9_]*)", m.group(1)))


def test_tests_folder_ini_excludes_every_live_marker():
    missing = [m for m in MUST_EXCLUDE if m not in _excluded(APP / "tests" / "pytest.ini")]
    assert not missing, f"tests\\pytest.ini would run: {missing}"


def test_app_folder_ini_excludes_every_live_marker():
    missing = [m for m in MUST_EXCLUDE if m not in _excluded(APP / "pytest.ini")]
    assert not missing, f"pytest.ini would run: {missing}"


def test_the_full_run_keeps_the_ini_list():
    """run_tests.bat must not pass its own -m on a no-argument run (it would replace the ini's list) and must
    leave out the live suites' folders."""
    bat = (APP / "run_tests.bat").read_text(encoding="utf-8", errors="replace")
    full = next(line for line in bat.splitlines() if "-m pytest tests\\ " in line)
    assert " -m " not in full.split("-m pytest", 1)[1], full
    assert "--ignore=tests/e2e" in full and "--ignore=tests/gui_remote_e2e" in full


def test_minting_a_real_license_needs_its_own_switch():
    """-m e2e also runs the safe sandbox e2e suites, so the class that mints a real license and creates a real
    Cloudflare tunnel must be skipped unless AIPROWLER_ALLOW_REAL_PROVISIONING=1."""
    src = (APP / "tests" / "test_tunnel_ingress_e2e.py").read_text(encoding="utf-8")
    cls = next(n for n in ast.parse(src).body if isinstance(n, ast.ClassDef) and n.name == "TestProvisioningE2E")
    marks = [ast.unparse(d) for d in cls.decorator_list]
    assert "pytest.mark.e2e" in marks
    assert any(m.startswith("pytest.mark.skipif(not REAL_PROVISIONING") for m in marks), marks
    assert 'os.environ.get("AIPROWLER_ALLOW_REAL_PROVISIONING") == "1"' in src


def test_live_worker_file_is_marked_class_by_class():
    """tests\\subscription\\test_worker_api.py opens real Stripe billing-portal sessions on the live Worker:
    every test class in it carries live_worker."""
    tree = ast.parse((APP / "tests" / "subscription" / "test_worker_api.py").read_text(encoding="utf-8"))
    for n in tree.body:
        if isinstance(n, ast.ClassDef) and any(isinstance(f, ast.FunctionDef) and f.name.startswith("test")
                                               for f in n.body):
            assert "pytest.mark.live_worker" in [ast.unparse(d) for d in n.decorator_list], n.name
    assert not any(isinstance(n, ast.FunctionDef) and n.name.startswith("test") for n in tree.body)
