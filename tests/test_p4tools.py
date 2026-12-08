"""Tests for nl2dp.p4tools timeout handling."""

import subprocess
from types import SimpleNamespace

import pytest

from nl2dp import p4tools
from tests.helpers import p4_tools_available

DOCKER = {"tools": {"mode": "docker", "docker_image": "p4lang/p4c:latest"}}


def test_timeout_kills_the_named_container(monkeypatch, tmp_path):
    monkeypatch.setattr(p4tools, "load_config", lambda: DOCKER)
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append(cmd)
        if cmd[:2] == ["docker", "run"]:
            raise subprocess.TimeoutExpired(cmd, kwargs["timeout"], output=b"partial")
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(p4tools.subprocess, "run", fake_run)
    res = p4tools.run_tool("p4testgen", ["x.p4"], tmp_path, timeout_s=5)

    assert res.timed_out and res.stdout == "partial"
    name = calls[0][calls[0].index("--name") + 1]
    assert name.startswith("nl2dp-")
    assert calls[1] == ["docker", "kill", name]


def test_native_timeout_does_not_call_docker(monkeypatch, tmp_path):
    monkeypatch.setattr(p4tools, "load_config", lambda: {"tools": {"mode": "native"}})
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append(cmd)
        raise subprocess.TimeoutExpired(cmd, kwargs["timeout"])

    monkeypatch.setattr(p4tools.subprocess, "run", fake_run)
    assert p4tools.run_tool("p4testgen", [], tmp_path, timeout_s=5).timed_out
    assert len(calls) == 1 and calls[0][0] == "p4testgen"


def _running_nl2dp_containers() -> set[str]:
    out = subprocess.run(["docker", "ps", "--filter", "name=nl2dp-", "--format", "{{.Names}}"],
                         capture_output=True, text=True).stdout
    return set(out.split())


@pytest.mark.skipif(not p4_tools_available() or not __import__("shutil").which("docker"),
                    reason="needs Docker")
def test_real_container_is_gone_after_timeout(monkeypatch, tmp_path):
    monkeypatch.setattr(p4tools, "load_config", lambda: DOCKER)
    before = _running_nl2dp_containers()
    res = p4tools.run_tool("sleep", ["60"], tmp_path, timeout_s=3)
    assert res.timed_out
    assert _running_nl2dp_containers() - before == set()
