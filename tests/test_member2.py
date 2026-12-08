from __future__ import annotations

import csv
import json
import os
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from nl2dp import compile_gate, llm, orchestrator, p4tools, spec_agent, synthesis_agent
from nl2dp.compile_gate import CompileResult
from nl2dp.p4tools import ToolResult
from nl2dp.synthesis_agent import Candidate
from nl2dp.verify_gate import VerifyResult


SPEC = {
    "default_action": "allow",
    "rules": [
        {
            "priority": 100,
            "action": "deny",
            "src_prefix": "10.0.2.0/24",
            "dst_prefix": "0.0.0.0/0",
            "protocol": "tcp",
            "dst_port": 22,
        }
    ],
}

ENTRIES = [
    {
        "table": "MyIngress.acl",
        "default_action": True,
        "action_name": "MyIngress.allow",
    }
]


def test_llm_complete_returns_text_and_provider_usage(monkeypatch):
    create = Mock(
        return_value=SimpleNamespace(
            choices=[SimpleNamespace(message=SimpleNamespace(content="answer"))],
            usage=SimpleNamespace(prompt_tokens=7, completion_tokens=3),
        )
    )
    fake_client = SimpleNamespace(
        chat=SimpleNamespace(completions=SimpleNamespace(create=create))
    )
    monkeypatch.setattr(llm, "_new_client", lambda: fake_client)
    monkeypatch.setattr(
        llm,
        "load_config",
        lambda: {
            "llm": {
                "model": "qwen2.5-coder:14b",
                "temperature": 0.1,
                "max_output_tokens": 123,
            }
        },
    )

    response = llm.complete("system", "user")

    assert (response.text, response.tokens_in, response.tokens_out) == ("answer", 7, 3)
    assert create.call_args.kwargs["model"] == "qwen2.5-coder:14b"
    assert create.call_args.kwargs["max_tokens"] == 123
    assert create.call_args.kwargs["messages"] == [
        {"role": "system", "content": "system"},
        {"role": "user", "content": "user"},
    ]


def test_llm_rejects_missing_usage(monkeypatch):
    fake_client = SimpleNamespace(
        chat=SimpleNamespace(
            completions=SimpleNamespace(
                create=Mock(
                    return_value=SimpleNamespace(
                        choices=[SimpleNamespace(message=SimpleNamespace(content="ok"))],
                        usage=None,
                    )
                )
            )
        )
    )
    monkeypatch.setattr(llm, "_new_client", lambda: fake_client)
    monkeypatch.setattr(
        llm, "load_config", lambda: {"llm": {"model": "model", "max_output_tokens": 10}}
    )

    with pytest.raises(RuntimeError, match="omitted token usage"):
        llm.complete("system", "user")


def test_ollama_client_uses_tailscale_base_url_without_a_real_key(monkeypatch):
    created = {}

    class FakeOpenAI:
        def __init__(self, *, api_key, base_url):
            created["api_key"] = api_key
            created["base_url"] = base_url

    monkeypatch.setitem(sys.modules, "openai", SimpleNamespace(OpenAI=FakeOpenAI))
    monkeypatch.setattr(
        llm, "load_config", lambda: {"llm": {"provider": "ollama", "base_url": ""}}
    )
    monkeypatch.setenv("LLM_BASE_URL", "https://my-pc.example.ts.net/v1")
    monkeypatch.delenv("LLM_API_KEY", raising=False)
    monkeypatch.delenv("LLM_HOST_HEADER", raising=False)

    llm._new_client()

    assert created == {
        "api_key": "ollama",
        "base_url": "https://my-pc.example.ts.net/v1",
    }


def test_spec_agent_retries_invalid_json_and_sums_usage(monkeypatch, tmp_path):
    responses = iter(
        [
            llm.LLMResponse("not json", 4, 2),
            llm.LLMResponse(json.dumps(SPEC), 8, 5),
        ]
    )
    monkeypatch.setattr(
        spec_agent,
        "load_config",
        lambda: {"orchestrator": {"spec_max_retries": 1, "confirm_spec": False}},
    )
    monkeypatch.setattr(spec_agent, "complete", lambda *_args: next(responses))

    spec, tokens_in, tokens_out = spec_agent.generate_spec(
        "Block SSH from 10.0.2.0/24", log_dir=tmp_path
    )

    assert spec == SPEC
    assert (tokens_in, tokens_out) == (12, 7)
    assert (tmp_path / "attempt_01.json").is_file()
    assert (tmp_path / "attempt_02.json").is_file()
    with pytest.raises(spec_agent.SpecGenerationError, match="2 attempts"):
        monkeypatch.setattr(spec_agent, "complete", lambda *_args: llm.LLMResponse("{}", 1, 1))
        spec_agent.generate_spec("Block SSH")


def test_synthesis_agent_parses_tagged_program_and_validates_entries(monkeypatch, tmp_path):
    response = (
        "<p4>control test() { apply { } }</p4>\n"
        f"<entries>{json.dumps(ENTRIES)}</entries>"
    )
    monkeypatch.setattr(
        synthesis_agent,
        "complete",
        lambda *_args: llm.LLMResponse(response, 11, 6),
    )

    candidate = synthesis_agent.synthesize(SPEC, log_dir=tmp_path)

    assert candidate.program == "control test() { apply { } }\n"
    assert candidate.entries == ENTRIES
    assert (candidate.tokens_in, candidate.tokens_out) == (11, 6)
    assert (tmp_path / "synthesis.json").is_file()


def test_synthesis_agent_normalizes_numeric_strings_and_any_wildcards(monkeypatch):
    any_rule_spec = {
        "default_action": "allow",
        "rules": [
            {
                "priority": 100,
                "action": "deny",
                "src_prefix": "10.0.4.7/32",
                "dst_prefix": "0.0.0.0/0",
                "protocol": "any",
                "dst_port": None,
            }
        ],
    }
    malformed_entries = [
        {
            "table": "MyIngress.acl",
            "match": {
                "hdr.ipv4.srcAddr": ["10.0.4.7", "255.255.255.255"],
                "hdr.ipv4.protocol": ["0", "255"],
                "meta.l4_dport": ["0", "65535"],
            },
            "priority": 101,
            "action_name": "MyIngress.drop",
        },
        {"table": "MyIngress.acl", "default_action": True,
         "action_name": "MyIngress.allow"},
    ]
    response = (
        "<p4>program</p4>\n"
        f"<entries>{json.dumps(malformed_entries)}</entries>"
    )
    monkeypatch.setattr(
        synthesis_agent,
        "complete",
        lambda *_args: llm.LLMResponse(response, 4, 2),
    )

    candidate = synthesis_agent.synthesize(any_rule_spec)

    assert candidate.entries[0]["match"] == {
        "hdr.ipv4.srcAddr": ["10.0.4.7", "255.255.255.255"]
    }


def test_synthesis_agent_converts_numeric_strings_for_concrete_protocol_rule():
    entries = [
        {
            "table": "MyIngress.acl",
            "match": {
                "hdr.ipv4.protocol": ["6", "255"],
                "meta.l4_dport": ["22", "65535"],
            },
            "priority": 101,
            "action_name": "MyIngress.drop",
        }
    ]
    spec = {
        "default_action": "allow",
        "rules": [
            {
                "priority": 100,
                "action": "deny",
                "src_prefix": "10.0.2.0/24",
                "dst_prefix": "0.0.0.0/0",
                "protocol": "tcp",
                "dst_port": 22,
            }
        ],
    }

    _, normalized = synthesis_agent._parse_candidate(
        "<p4>program</p4><entries>"
        + json.dumps(entries)
        + "</entries>",
        spec,
    )

    assert normalized[0]["match"]["hdr.ipv4.protocol"] == [6, 255]
    assert normalized[0]["match"]["meta.l4_dport"] == [22, 65535]


def test_synthesis_agent_rejects_unstructured_output(monkeypatch):
    monkeypatch.setattr(
        synthesis_agent, "complete", lambda *_args: llm.LLMResponse("just code", 1, 1)
    )

    with pytest.raises(synthesis_agent.SynthesisOutputError, match="exactly one"):
        synthesis_agent.synthesize(SPEC)


def test_compile_gate_writes_artifacts_and_uses_configured_compiler(monkeypatch, tmp_path):
    monkeypatch.setattr(
        compile_gate,
        "load_config",
        lambda: {
            "compile": {
                "compiler": "test-p4c",
                "arch": "v1model",
                "timeout_s": 9,
                "max_error_chars": 50,
            }
        },
    )
    calls = []

    def fake_run_tool(tool, args, workdir, timeout_s):
        calls.append((tool, args, timeout_s))
        for name in ("out.json", "out.p4info.txtpb", "out.p4info.json"):
            (workdir / name).write_text("{}")
        return ToolResult(0, "", "")

    monkeypatch.setattr(compile_gate, "run_tool", fake_run_tool)
    result = compile_gate.compile_p4("program", tmp_path / "compile")

    assert result.ok
    assert result.bmv2_json == tmp_path / "compile" / "out.json"
    assert result.p4info == tmp_path / "compile" / "out.p4info.txtpb"
    assert result.p4info_json == tmp_path / "compile" / "out.p4info.json"
    assert calls[0][0] == "test-p4c"
    assert "--p4runtime-files" in calls[0][1]
    assert calls[0][2] == 9


def test_compile_gate_truncates_compiler_errors(monkeypatch, tmp_path):
    monkeypatch.setattr(
        compile_gate,
        "load_config",
        lambda: {"compile": {"max_error_chars": 5}},
    )
    monkeypatch.setattr(
        compile_gate,
        "run_tool",
        lambda *_args: ToolResult(1, "", "0123456789"),
    )

    result = compile_gate.compile_p4("program", tmp_path)

    assert not result.ok
    assert result.error == "56789"
    assert result.bmv2_json is None


def test_docker_tool_runner_avoids_unix_only_timeout_and_uid_flags(
    monkeypatch, tmp_path
):
    calls = []
    monkeypatch.setattr(
        p4tools,
        "load_config",
        lambda: {"tools": {"mode": "docker", "docker_image": "p4-test"}},
    )
    monkeypatch.setattr(
        p4tools.subprocess,
        "run",
        lambda command, **kwargs: (
            calls.append((command, kwargs))
            or SimpleNamespace(returncode=0, stdout="ok", stderr="")
        ),
    )

    result = p4tools.run_tool("p4c", ["--version"], tmp_path, timeout_s=10)

    command, kwargs = calls[0]
    assert result.returncode == 0
    assert command[:3] == ["docker", "run", "--rm"]
    assert "timeout" not in command
    assert kwargs["timeout"] == 10
    assert ("-u" not in command) is (os.name == "nt")


def _write_intent(root: Path) -> Path:
    intent = {
        "id": "D01",
        "level": "dasar",
        "intent": "Block SSH from 10.0.2.0/24.",
        "spec_ref": SPEC,
        "tests": [
            {
                "src": "10.0.2.5",
                "dst": "10.0.1.1",
                "proto": "tcp",
                "dport": 22,
                "expect": "drop",
            },
            {
                "src": "10.0.2.5",
                "dst": "10.0.1.1",
                "proto": "tcp",
                "dport": 80,
                "expect": "forward",
            },
            {
                "src": "10.0.3.5",
                "dst": "10.0.1.1",
                "proto": "tcp",
                "dport": 22,
                "expect": "forward",
            },
            {
                "src": "10.0.2.5",
                "dst": "10.0.1.1",
                "proto": "icmp",
                "dport": None,
                "expect": "forward",
            },
        ],
    }
    path = root / "intent.json"
    path.write_text(json.dumps(intent), encoding="utf-8")
    topology = root / "testbed" / "topology.json"
    topology.parent.mkdir(parents=True)
    topology.write_text(
        json.dumps(
            {
                "hosts": {"h1": {"ip": "10.0.1.1/24", "mac": "08:00:00:00:01:01"}},
                "links": [["h1", "s1-p1"]],
            }
        ),
        encoding="utf-8",
    )
    return path


def _orchestrator_config():
    return {
        "orchestrator": {"max_iter": 2},
        "experiment": {
            "use_spec_ref": True,
            "logs_dir": "experiments/logs",
            "runs_dir": "experiments/runs",
            "results_csv": "experiments/results.csv",
        },
        "verify": {"timeout_s": 5},
        "testbed": {"topology": "testbed/topology.json"},
    }


def _successful_compile():
    return CompileResult(
        True,
        Path("out.json"),
        Path("out.p4info.txtpb"),
        Path("out.p4info.json"),
        "",
    )


def test_orchestrator_k2_retries_compile_error_without_verification(
    monkeypatch, tmp_path
):
    intent_path = _write_intent(tmp_path)
    monkeypatch.setattr(orchestrator, "ROOT", tmp_path)
    monkeypatch.setattr(orchestrator, "load_config", _orchestrator_config)
    candidate = Candidate("p4 source", ENTRIES, 10, 4)
    synthesis_calls = []

    def fake_synthesize(spec, previous=None, feedback=None, log_dir=None):
        synthesis_calls.append((previous, feedback, Path(log_dir)))
        return candidate

    compile_results = iter(
        [
            CompileResult(False, None, None, None, "syntax error"),
            _successful_compile(),
        ]
    )
    monkeypatch.setattr(orchestrator, "synthesize", fake_synthesize)
    monkeypatch.setattr(orchestrator, "compile_p4", lambda *_args: next(compile_results))
    monkeypatch.setattr(
        orchestrator,
        "verify",
        lambda *_args, **_kwargs: pytest.fail("K2 must not run verification"),
    )

    row = orchestrator.run(str(intent_path), "K2", run_idx=1, skip_deploy=True)

    assert row["compiled"] is True
    assert row["verified"] is None
    assert row["functional_pass"] is None
    assert row["iterations"] == 2
    assert (row["tokens_in"], row["tokens_out"]) == (20, 8)
    assert synthesis_calls[0][0:2] == (None, None)
    assert synthesis_calls[1][0] is candidate
    assert synthesis_calls[1][1] == "syntax error"
    with (tmp_path / "experiments" / "results.csv").open(
        newline="", encoding="utf-8"
    ) as file:
        rows = list(csv.DictReader(file))
    assert len(rows) == 1
    trace = json.loads(
        (tmp_path / "experiments" / "logs" / "D01" / "K2" / "run_001" / "run.json")
        .read_text(encoding="utf-8")
    )
    assert trace["iterations"][0]["feedback_for_next_attempt"] == "syntax error"


def test_orchestrator_k3_repairs_counterexample_and_counts_verify_time(
    monkeypatch, tmp_path
):
    intent_path = _write_intent(tmp_path)
    monkeypatch.setattr(orchestrator, "ROOT", tmp_path)
    monkeypatch.setattr(orchestrator, "load_config", _orchestrator_config)
    candidate = Candidate("p4 source", ENTRIES, 6, 3)
    synthesis_calls = []

    def fake_synthesize(spec, previous=None, feedback=None, log_dir=None):
        synthesis_calls.append((previous, feedback))
        return candidate

    cex = {
        "violated_property": "P-DENY-1: must drop",
        "packet": {"src": "10.0.2.7", "dst": "10.0.1.1", "proto": "tcp", "dport": 22},
        "expected": "drop",
        "observed": "forward",
    }
    verify_results = iter(
        [
            VerifyResult(False, cex, 0.25, n_tests=5),
            VerifyResult(True, None, 0.5, n_tests=7),
        ]
    )
    monkeypatch.setattr(orchestrator, "synthesize", fake_synthesize)
    monkeypatch.setattr(orchestrator, "compile_p4", lambda *_args: _successful_compile())
    monkeypatch.setattr(orchestrator, "verify", lambda *_args, **_kwargs: next(verify_results))

    row = orchestrator.run(str(intent_path), "K3", skip_deploy=True)

    assert row["compiled"] is True
    assert row["verified"] is True
    assert row["verify_time_s"] == 0.75
    assert row["iterations"] == 2
    assert synthesis_calls[0] == (None, None)
    assert synthesis_calls[1][0] is candidate
    assert synthesis_calls[1][1] == cex
    assert row["tokens_in"] == 12
    assert row["tokens_out"] == 6


def test_orchestrator_k1_compiles_once_and_never_uses_feedback(
    monkeypatch, tmp_path
):
    intent_path = _write_intent(tmp_path)
    monkeypatch.setattr(orchestrator, "ROOT", tmp_path)
    monkeypatch.setattr(orchestrator, "load_config", _orchestrator_config)
    monkeypatch.setattr(
        orchestrator,
        "synthesize",
        lambda *_args, **_kwargs: Candidate("p4 source", ENTRIES, 3, 2),
    )
    compile_calls = []
    monkeypatch.setattr(
        orchestrator,
        "compile_p4",
        lambda *_args: (compile_calls.append(True) or _successful_compile()),
    )
    monkeypatch.setattr(
        orchestrator,
        "verify",
        lambda *_args, **_kwargs: pytest.fail("K1 must not run verification"),
    )

    row = orchestrator.run(str(intent_path), "K1", skip_deploy=True)

    assert row["compiled"] is True
    assert row["verified"] is None
    assert row["verify_time_s"] is None
    assert row["iterations"] == 1
    assert len(compile_calls) == 1
