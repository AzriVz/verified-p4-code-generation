"""Tests for the Member 3 parts: testbed topology, deploy, functional tests,
run_all and analyze.

The end-to-end test (real BMv2 + namespaces) runs only as root with
simple_switch_grpc on PATH, e.g. on the testbed VM:
    sudo .venv/bin/python -m pytest -q tests/test_member3.py
"""

from __future__ import annotations

import os
import shutil
from pathlib import Path

import pytest

from nl2dp.contracts import load_intent
from testbed.network import TestbedError, load_topology
from experiments import run_tests as rt
from tests.helpers import TEMPLATE, acl_entries, forwarding_entries, p4_tools_available

ROOT = Path(__file__).resolve().parents[1]
DATASET = sorted((ROOT / "dataset" / "intents").glob("*.json")) + [
    ROOT / "dataset" / "example_intent.json"]
TOPO = load_topology()

try:
    import p4.v1.p4runtime_pb2  # noqa: F401
    HAVE_P4RUNTIME = True
except ImportError:
    HAVE_P4RUNTIME = False

needs_p4info = pytest.mark.skipif(not (HAVE_P4RUNTIME and p4_tools_available()),
                                  reason="needs the p4runtime package and p4c")
needs_testbed = pytest.mark.skipif(
    not (hasattr(os, "geteuid") and os.geteuid() == 0 and shutil.which("simple_switch_grpc")
         and shutil.which("ip") and HAVE_P4RUNTIME),
    reason="needs root, simple_switch_grpc, iproute2 and p4runtime")


# --- topology ------------------------------------------------------------------

def test_topology_hosts_ports_and_gateways():
    h1, h4 = TOPO.hosts["h1"], TOPO.hosts["h4"]
    assert (h1.ip, h1.port, h1.mac) == ("10.0.1.1", 1, "08:00:00:00:01:01")
    assert (h1.gateway_ip, h1.gateway_mac) == ("10.0.1.254", "08:00:00:00:01:00")
    assert h4.switch_iface == "s1-eth4" and h4.namespace == "nl2dp-h4"
    assert TOPO.host_by_ip("10.0.3.1").name == "h3"
    assert TOPO.host_in_subnet("10.0.2.200").name == "h2"
    assert TOPO.host_in_subnet("192.168.0.1") is None


# --- planning / evaluating functional tests -----------------------------------------

def t(src, dst, proto="tcp", dport=80, expect="forward"):
    return {"src": src, "dst": dst, "proto": proto,
            "dport": None if proto == "icmp" else dport, "expect": expect}


def test_plan_picks_sender_by_subnet_and_receiver_by_address():
    planned = rt.plan([t("10.0.2.7", "10.0.1.1"), t("10.0.4.15", "10.0.3.1")], TOPO)
    assert [(p["sender"].name, p["receiver"].name) for p in planned] == [("h2", "h1"), ("h4", "h3")]
    assert len({p["token"] for p in planned}) == 2


def test_plan_uses_another_host_for_sources_outside_every_subnet():
    (p,) = rt.plan([t("10.9.9.9", "10.0.1.1")], TOPO)
    assert p["sender"].name != "h1"


def test_plan_rejects_unknown_destination_and_same_host():
    with pytest.raises(TestbedError, match="not a host"):
        rt.plan([t("10.0.2.7", "10.0.9.1")], TOPO)
    with pytest.raises(TestbedError, match="same host"):
        rt.plan([t("10.0.1.7", "10.0.1.1")], TOPO)


def test_evaluate_marks_missing_packets_as_dropped():
    planned = rt.plan([t("10.0.2.7", "10.0.1.1", expect="forward"),
                       t("10.0.2.8", "10.0.1.1", expect="drop"),
                       t("10.0.2.9", "10.0.1.1", expect="drop")], TOPO)
    ok, res = rt.evaluate(planned, {planned[0]["token"], planned[2]["token"]})
    assert not ok
    assert [r["observed"] for r in res] == ["forward", "drop", "forward"]
    assert [r["pass"] for r in res] == [True, True, False]


def test_every_dataset_test_can_be_planned():
    for path in DATASET:
        rt.plan(load_intent(path)["tests"], TOPO)


def test_packets_build_with_token_payload():
    pytest.importorskip("scapy")
    from testbed.packet import build
    base = {"src_mac": "08:00:00:00:02:01", "dst_mac": "08:00:00:00:02:00",
            "src": "10.0.2.7", "dst": "10.0.1.1", "token": "nl2dp-x-00"}
    for proto, dport, layer in (("tcp", 22, "TCP"), ("udp", 53, "UDP"), ("icmp", None, "ICMP")):
        pkt = build({**base, "proto": proto, "dport": dport})
        assert pkt.haslayer(layer) and b"nl2dp-x-00" in bytes(pkt)
        if dport:
            assert pkt[layer].dport == dport


# --- deploy: entry normalisation (no switch needed) -------------------------------

@pytest.fixture(scope="module")
def template_build(tmp_path_factory):
    from nl2dp.compile_gate import compile_p4
    res = compile_p4(TEMPLATE, tmp_path_factory.mktemp("template"))
    assert res.ok, res.error
    return res


@pytest.fixture(scope="module")
def info(template_build):
    from testbed.p4runtime_lib.helper import P4InfoHelper
    return P4InfoHelper(str(template_build.p4info))


@needs_p4info
def test_normalize_converts_values_and_drops_wildcards(info):
    from nl2dp.deploy import normalize_entry
    kw = normalize_entry(info, {
        "table": "MyIngress.acl", "priority": 5, "action_name": "MyIngress.drop",
        "match": {"hdr.ipv4.srcAddr": ["10.0.2.0", "255.255.255.0"],
                  "hdr.ipv4.dstAddr": ["0.0.0.0", "0.0.0.0"],        # don't care
                  "hdr.ipv4.protocol": ["0x06", "0xff"],
                  "meta.l4_dport": [22, 65535]}}, "e")
    assert kw["match_fields"] == {"hdr.ipv4.srcAddr": (0x0A000200, 0xFFFFFF00),
                                  "hdr.ipv4.protocol": (6, 255), "meta.l4_dport": (22, 0xFFFF)}
    assert kw["priority"] == 5
    kw = normalize_entry(info, {"table": "MyIngress.ipv4_lpm", "action_name": "MyIngress.ipv4_forward",
                                "match": {"hdr.ipv4.dstAddr": ["10.0.1.1", 32]},
                                "action_params": {"dstAddr": "08:00:00:00:01:01", "port": 1}}, "e")
    assert kw["match_fields"] == {"hdr.ipv4.dstAddr": (0x0A000101, 32)}
    assert kw["action_params"] == {"dstAddr": 0x080000000101, "port": 1}
    kw = normalize_entry(info, {"table": "MyIngress.acl", "default_action": True,
                                "action_name": "MyIngress.drop"}, "e")
    assert kw["default_action"] is True and "match_fields" not in kw


@needs_p4info
@pytest.mark.parametrize("entry, msg", [
    ({"table": "MyIngress.nope", "action_name": "MyIngress.drop"}, "unknown table"),
    ({"table": "MyIngress.acl", "action_name": "MyIngress.fly", "priority": 1}, "unknown action"),
    ({"table": "MyIngress.acl", "action_name": "MyIngress.drop", "priority": 1,
      "match": {"hdr.ipv4.ttl": [1, 255]}}, "no match field"),
    ({"table": "MyIngress.acl", "action_name": "MyIngress.drop", "priority": 1,
      "match": {"hdr.ipv4.srcAddr": ["10.0.2.5", "255.255.255.0"]}}, "outside the mask"),
    ({"table": "MyIngress.acl", "action_name": "MyIngress.drop", "priority": 1,
      "match": {"hdr.ipv4.srcAddr": "10.0.2.0"}}, "pair"),
    ({"table": "MyIngress.acl", "action_name": "MyIngress.drop", "priority": 1,
      "match": {"hdr.ipv4.protocol": [300, 255]}}, "does not fit"),
    ({"table": "MyIngress.ipv4_lpm", "action_name": "MyIngress.ipv4_forward",
      "match": {"hdr.ipv4.dstAddr": ["10.0.1.1", 24]},
      "action_params": {"dstAddr": "08:00:00:00:01:01", "port": 1}}, "outside the mask"),
    ({"table": "MyIngress.ipv4_lpm", "action_name": "MyIngress.ipv4_forward",
      "match": {"hdr.ipv4.dstAddr": ["10.0.1.1", 32]},
      "action_params": {"mac": "08:00:00:00:01:01", "port": 1}}, "no parameter"),
])
def test_normalize_rejects_bad_entries(info, entry, msg):
    from nl2dp.deploy import DeployError, normalize_entry
    with pytest.raises(DeployError, match=msg):
        normalize_entry(info, entry, "e")


@needs_p4info
@pytest.mark.parametrize("path", DATASET, ids=lambda p: p.stem)
def test_reference_entries_build(info, path):
    from nl2dp.deploy import normalize_entry
    spec = load_intent(path)["spec_ref"]
    for i, e in enumerate(forwarding_entries() + acl_entries(spec)):
        info.buildTableEntry(**normalize_entry(info, e, f"entry {i}"))


def test_deploy_reports_unreachable_switch(tmp_path, monkeypatch):
    pytest.importorskip("grpc")
    if not HAVE_P4RUNTIME:
        pytest.skip("needs p4runtime")
    from nl2dp import deploy as d
    p4info = tmp_path / "x.p4info.txtpb"
    p4info.write_text("")
    with pytest.raises(d.DeployError, match="not reachable"):
        d.deploy(p4info, tmp_path / "x.json", [], address="127.0.0.1:1", timeout_s=0.5)


# --- run_all --------------------------------------------------------------------

def test_schedule_is_run_major_and_resume_skips_done(tmp_path):
    from experiments import run_all
    paths = DATASET[:2]
    jobs = run_all.schedule(paths, ["K1", "K3"], 2)
    assert [(j[1]["id"], j[2], j[3]) for j in jobs[:4]] == [
        (load_intent(paths[0])["id"], "K1", 0), (load_intent(paths[0])["id"], "K3", 0),
        (load_intent(paths[1])["id"], "K1", 0), (load_intent(paths[1])["id"], "K3", 0)]
    csv_path = tmp_path / "r.csv"
    csv_path.write_text("intent_id,level,config,run,compiled,verified,functional_pass,"
                        "iterations,verify_time_s,tokens_in,tokens_out\n"
                        "D05,dasar,K1,0,True,,True,1,,10,20\n")
    assert run_all.done_runs(csv_path) == {("D05", "K1", 0)}


def test_run_schedule_records_parse_failures_and_skips_other_errors(tmp_path, monkeypatch):
    from experiments import run_all
    from nl2dp.synthesis_agent import SynthesisOutputError
    jobs = run_all.schedule(DATASET[:1], ["K1", "K2", "K3"], 1)
    outcomes = iter([SynthesisOutputError("no <p4> tag"), RuntimeError("LLM down"),
                     {"compiled": True, "verified": True, "functional_pass": True, "iterations": 1}])

    def fake_run(*_a, **_k):
        o = next(outcomes)
        if isinstance(o, Exception):
            raise o
        return o
    monkeypatch.setattr(run_all.orchestrator, "run", fake_run)
    results, errors = tmp_path / "r.csv", tmp_path / "errors.jsonl"
    written, errored = run_all.run_schedule(jobs, results, errors, skip_deploy=False)
    assert (written, errored) == (2, 1)
    rows = results.read_text().splitlines()
    assert len(rows) == 2 and rows[1].split(",")[2:7] == ["K1", "0", "False", "", "False"]
    assert len(errors.read_text().splitlines()) == 2


# --- analyze --------------------------------------------------------------------

def test_analyze_metrics_and_figures(tmp_path):
    pytest.importorskip("pandas")
    pytest.importorskip("matplotlib")
    from experiments import analyze
    csv_path = tmp_path / "results.csv"
    csv_path.write_text(
        "intent_id,level,config,run,compiled,verified,functional_pass,iterations,verify_time_s,tokens_in,tokens_out\n"
        "D05,dasar,K1,0,True,,False,1,,100,50\n"
        "D05,dasar,K2,0,True,,False,2,,200,100\n"
        "D05,dasar,K3,0,True,True,True,3,4.5,300,150\n"
        "L04,lanjut,K1,0,False,,False,1,,100,50\n"
        "L04,lanjut,K2,0,True,,True,1,,100,50\n"
        "L04,lanjut,K3,0,True,False,False,5,10.5,500,250\n"
        "M04,menengah,K3,0,True,True,,2,1.0,100,100\n")
    df = analyze.load_results(csv_path)
    s = analyze.summary_by_config(df)
    assert s.loc["K1", "compile_rate"] == 0.5
    assert s.loc["K2", "functional_accuracy"] == 0.5
    assert s.loc["K3", "functional_n"] == 2            # M04 has no functional result
    assert s.loc["K3", "verify_rate"] == pytest.approx(2 / 3)
    assert s.loc["K3", "iterations_mean_pass"] == 3
    assert s.loc["K3", "verify_time_s_mean"] == pytest.approx(16 / 3)
    lv = analyze.accuracy_by_level(df)
    assert list(lv.index) == ["dasar", "lanjut"] and lv.loc["lanjut", "K2"] == 1.0
    assert analyze.k2_vs_k3_cases(df).values.tolist() == [["D05", 0]]
    figs = analyze.make_figures(df, tmp_path / "fig")
    assert {p.name for p in figs} >= {"rates_by_config.png", "accuracy_by_level.png",
                                      "iterations_by_config.png", "tokens_by_config.png",
                                      "verify_time_by_intent.png"}
    assert "K2 gagal, K3 lolos" in analyze.write_summary(df, tmp_path / "s.md").read_text()


# --- end to end on a real switch ---------------------------------------------------

@needs_testbed
def test_end_to_end_reference_program_passes_every_intent(template_build):
    from nl2dp.deploy import deploy
    from testbed.network import Testbed
    with Testbed(TOPO, grpc_addr="127.0.0.1:50051", log_dir=ROOT / "experiments" / "logs" / "pytest"):
        for path in DATASET:
            intent = load_intent(path)
            deploy(template_build.p4info, template_build.bmv2_json,
                   forwarding_entries() + acl_entries(intent["spec_ref"]),
                   address="127.0.0.1:50051")
            ok, res = rt.run_tests(intent, TOPO, timeout_s=1.5)
            assert ok, (intent["id"], [r for r in res if not r["pass"]])

        # A wrong program must be caught: allow-everything ACL on a deny intent.
        intent = load_intent(ROOT / "dataset" / "intents" / "L04.json")
        deploy(template_build.p4info, template_build.bmv2_json, forwarding_entries(),
               address="127.0.0.1:50051")
        ok, res = rt.run_tests(intent, TOPO, timeout_s=1.5)
        assert not ok
        assert {r["expect"] for r in res if not r["pass"]} == {"drop"}


@needs_testbed
def test_end_to_end_rejected_entry_raises_deploy_error(template_build):
    from nl2dp.deploy import DeployError, deploy
    from testbed.network import Testbed
    with Testbed(TOPO, grpc_addr="127.0.0.1:50051", log_dir=ROOT / "experiments" / "logs" / "pytest"):
        bad = {"table": "MyIngress.acl", "action_name": "MyIngress.drop",   # ternary, no priority
               "match": {"hdr.ipv4.srcAddr": ["10.0.2.0", "255.255.255.0"]}}
        with pytest.raises(DeployError, match="rejected"):
            deploy(template_build.p4info, template_build.bmv2_json,
                   forwarding_entries() + [bad], address="127.0.0.1:50051")
