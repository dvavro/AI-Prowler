"""§3: the sandbox guard. Runs on every track (no browser needed)."""
import os

import pytest

import human


def test_guard_refuses_the_real_install(tmp_path):
    home = tmp_path / "home"
    with pytest.raises(human.SandboxError, match="real AI-Prowler install"):
        human.check_sandbox(data_dir=str(home / "AI-Prowler" / "Estimator"), home=str(home))
    with pytest.raises(human.SandboxError, match="real AI-Prowler install"):
        human.check_sandbox(data_dir=str(home / "AI-Prowler"), home=str(home))


def test_guard_refuses_no_data_folder(monkeypatch):
    monkeypatch.delenv("ESTIMATOR_DATA_DIR", raising=False)
    with pytest.raises(human.SandboxError, match="isn't set"):
        human.check_sandbox(data_dir="")


def test_guard_refuses_the_real_port(tmp_path):
    with pytest.raises(human.SandboxError, match="8770"):
        human.check_sandbox(base_url="http://localhost:8770/estimator/", data_dir=str(tmp_path), home=str(tmp_path / "h"))
    with pytest.raises(human.SandboxError, match="no port"):
        human.check_sandbox(base_url="http://localhost/estimator/", data_dir=str(tmp_path), home=str(tmp_path / "h"))


def test_guard_allows_the_sandbox(tmp_path, estimator_sandbox):
    human.check_sandbox(base_url="http://localhost:51234/estimator/", data_dir=str(estimator_sandbox))
    # a folder whose name only starts like the real one is not inside it
    home = tmp_path / "home"
    human.check_sandbox(data_dir=str(home / "AI-Prowler-test"), home=str(home))
    assert os.environ["ESTIMATOR_DATA_DIR"] == str(estimator_sandbox)


def test_money_like_the_app():
    assert human.dollars(92510) == "$925.10"
    assert human.dollars(1234567) == "$12,345.67"
    assert human.dollars(-500) == "-$5.00"
