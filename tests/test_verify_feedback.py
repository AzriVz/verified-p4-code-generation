"""Verification errors as repair feedback (orchestrator + verify_gate).

Repairable errors (the candidate can't be verified as written) go back to the
model like counterexamples; non-repairable ones (tool failures) stop the run.
"""

import json
from pathlib import Path

import pytest

from nl2dp import orchestrator
from nl2dp.synthesis_agent import Candidate
from nl2dp.verify_gate import VerifyResult, verify
from tests.helpers import TEMPLATE, acl_entries, compile_p4, forwarding_entries, p4_tools_available
from tests.test_member2 import ENTRIES, _orchestrator_config, _successful_compile, _write_intent

SSH_BLOCK = {"default_action": "allow", "rules": [
    {"priority": 100, "action": "deny", "src_prefix": "10.0.2.0/24",
     "dst_prefix": "0.0.0.0/0", "protocol": "tcp", "dst_port": 22}]}


def _run_k3(monkeypatch, tmp_path, verify_results):
    intent_path = _write_intent(tmp_path)
    monkeypatch.setattr(orchestrator, "ROOT", tmp_path)
    monkeypatch.setattr(orchestrator, "load_config", _orchestrator_config)
    candidate = Candidate("p4 source", ENTRIES, 6, 3)
    calls = []

    def fake_synthesize(spec, previous=None, feedback=None, log_dir=None):
        calls.append((previous, feedback))
        return candidate

    results = iter(verify_results)
    monkeypatch.setattr(orchestrator, "synthesize", fake_synthesize)
    monkeypatch.setattr(orchestrator, "compile_p4", lambda *_args: _successful_compile())
    monkeypatch.setattr(orchestrator, "verify", lambda *_a, **_k: next(results))
    row = orchestrator.run(str(intent_path), "K3", skip_deploy=True)
    trace = json.loads((tmp_path / "experiments" / "logs" / "D01" / "K3" / "run_000"
                        / "run.json").read_text(encoding="utf-8"))
    return row, calls, trace, candidate


def test_repairable_verify_error_is_sent_back(monkeypatch, tmp_path):
    error = "the key of table MyIngress.acl reads hdr.tcp.dstPort ... undefined"
    row, calls, trace, candidate = _run_k3(monkeypatch, tmp_path, [
        VerifyResult(False, None, 0.25, error=error, n_tests=3, repairable=True),
        VerifyResult(True, None, 0.5, n_tests=7),
    ])
    assert row["verified"] is True and row["iterations"] == 2
    assert row["verify_time_s"] == 0.75
    assert calls[1][0] is candidate
    assert calls[1][1].startswith("Verification could not certify this candidate:")
    assert error in calls[1][1]
    first = trace["iterations"][0]
    assert first["verify"]["repairable"] is True
    assert "verification_blocked" not in first


def test_non_repairable_verify_error_stops_the_run(monkeypatch, tmp_path):
    row, calls, trace, _ = _run_k3(monkeypatch, tmp_path, [
        VerifyResult(False, None, 120.0, error="p4testgen timed out after 120s",
                     repairable=False),
    ])
    assert row["verified"] is False and row["iterations"] == 1
    assert len(calls) == 1
    assert trace["iterations"][0]["verification_blocked"] is True


def test_repairable_error_on_last_iteration_stops(monkeypatch, tmp_path):
    bad = VerifyResult(False, None, 0.1, error="`exit` in ingress ...", repairable=True)
    row, calls, trace, _ = _run_k3(monkeypatch, tmp_path, [bad, bad])   # max_iter = 2
    assert row["verified"] is False and row["iterations"] == 2
    assert len(calls) == 2
    assert trace["iterations"][-1]["verification_blocked"] is True


# --- which errors verify() marks repairable ----------------------------------

def test_missing_p4info_is_not_repairable(tmp_path):
    res = verify(TEMPLATE, [], SSH_BLOCK, tmp_path / "nope.p4info.json", tmp_path / "v")
    assert res.error.startswith("could not read P4Info") and not res.repairable


def test_input_problems_are_repairable(tmp_path):
    p4info = tmp_path / "x.p4info.json"
    p4info.write_text(json.dumps({"tables": [], "actions": []}))
    prog = TEMPLATE.replace("acl.apply();", "acl.apply(); exit;")
    res = verify(prog, [], SSH_BLOCK, p4info, tmp_path / "v")
    assert "`exit`" in res.error and res.repairable


tools = pytest.mark.skipif(not p4_tools_available(), reason="needs p4testgen or Docker")


@tools
def test_wrong_header_names_are_repairable_with_guidance(tmp_path):
    prog = TEMPLATE.replace("ipv4_t     ipv4;", "ipv4_t     ip;").replace("hdr.ipv4", "hdr.ip")
    entries = [{**e, "match": {"hdr.ip.dstAddr": e["match"]["hdr.ipv4.dstAddr"]}}
               for e in forwarding_entries()]
    res = verify(prog, entries, SSH_BLOCK, compile_p4(prog, tmp_path / "c"), tmp_path / "v")
    assert res.repairable and res.counterexample is None
    assert "hdr.ipv4.srcAddr" in res.error and "Compiler output" in res.error


@tools
def test_undefined_behaviour_is_repairable(tmp_path):
    prog = TEMPLATE.replace("meta.l4_dport:     ternary;", "hdr.tcp.dstPort:   ternary;")
    entries = [{**e, "match": {k.replace("meta.l4_dport", "hdr.tcp.dstPort"): v
                               for k, v in e["match"].items()}} if "match" in e else e
               for e in acl_entries(SSH_BLOCK)]
    res = verify(prog, forwarding_entries() + entries, SSH_BLOCK,
                 compile_p4(prog, tmp_path / "c"), tmp_path / "v")
    assert res.repairable and "undefined" in res.error


# --- LLM client: Host header for Ollama behind tailscale serve -----------------

def test_llm_host_header_is_sent_when_configured(monkeypatch):
    import sys
    from types import SimpleNamespace

    from nl2dp import llm

    created = {}

    class FakeOpenAI:
        def __init__(self, **kwargs):
            created.update(kwargs)

    monkeypatch.setitem(sys.modules, "openai", SimpleNamespace(OpenAI=FakeOpenAI))
    monkeypatch.setattr(llm, "load_config", lambda: {"llm": {"provider": "ollama"}})
    monkeypatch.setenv("LLM_BASE_URL", "https://pc.example.ts.net/v1")
    monkeypatch.setenv("LLM_HOST_HEADER", "localhost:11434")
    llm._new_client()
    assert created["default_headers"] == {"Host": "localhost:11434"}
    assert created["base_url"] == "https://pc.example.ts.net/v1"
