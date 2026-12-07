"""Tests for nl2dp.verify_gate.

Unit tests need no P4 tools. Integration tests run p4c + P4Testgen (natively
or in Docker) and are skipped when neither is available.
"""

import ipaddress
import json
from pathlib import Path

import pytest

from nl2dp.contracts import load_intent
from nl2dp.verify_gate import (
    VerifyInputError,
    decode_packet,
    inject_entries,
    instrument,
    verify,
)
from tests.helpers import (
    ROOT,
    TEMPLATE,
    acl_entries,
    compile_p4,
    forwarding_entries,
    p4_tools_available,
)

SSH_BLOCK = {"default_action": "allow", "rules": [
    {"priority": 100, "action": "deny", "src_prefix": "10.0.2.0/24",
     "dst_prefix": "0.0.0.0/0", "protocol": "tcp", "dst_port": 22}]}

# Hand-written P4Info matching templates/base_acl.p4 (unit tests only).
P4INFO = {
    "tables": {
        "MyIngress.ipv4_lpm": {"match_fields": [("hdr.ipv4.dstAddr", 32, "LPM")],
                               "action_ids": {1, 2, 3}},
        "MyIngress.acl": {"match_fields": [("hdr.ipv4.srcAddr", 32, "TERNARY"),
                                           ("hdr.ipv4.dstAddr", 32, "TERNARY"),
                                           ("hdr.ipv4.protocol", 8, "TERNARY"),
                                           ("meta.l4_dport", 16, "TERNARY")],
                          "action_ids": {2, 4}},
    },
    "actions": {
        "MyIngress.ipv4_forward": {"id": 1, "params": [("dstAddr", 48), ("port", 9)]},
        "MyIngress.drop": {"id": 2, "params": []},
        "NoAction": {"id": 3, "params": []},
        "MyIngress.allow": {"id": 4, "params": []},
    },
}


def acl(match, action="drop", priority=10):
    return {"table": "MyIngress.acl", "match": match, "priority": priority,
            "action_name": f"MyIngress.{action}"}


# --- unit: entry injection -------------------------------------------------------

def test_inject_orders_by_priority_and_converts_lpm():
    entries = forwarding_entries()[:1] + [
        acl({"hdr.ipv4.srcAddr": ["10.0.0.0", "255.255.0.0"]}, "drop", 10),
        acl({"hdr.ipv4.srcAddr": ["10.0.5.0", "255.255.255.0"]}, "allow", 20),
        {"table": "MyIngress.acl", "default_action": True, "action_name": "MyIngress.drop"},
    ]
    out = inject_entries(TEMPLATE, P4INFO, entries)
    assert "hdr.ipv4.dstAddr: ternary; }" in out            # lpm key converted
    assert "32w0xa000101 &&& 32w0xffffffff : ipv4_forward(48w0x80000000101, 9w0x1);" in out
    allow = out.index("(32w0xa000500 &&& 32w0xffffff00, _, _, _) : allow();")
    deny = out.index("(32w0xa000000 &&& 32w0xffff0000, _, _, _) : drop();")
    assert allow < deny                                       # higher priority first
    assert "default_action = drop();" in out
    assert "default_action = allow();" not in out


def test_comments_with_braces_do_not_confuse_scanner():
    prog = TEMPLATE.replace("table acl {", "/* } table acl { */ table acl {")
    out = inject_entries(prog, P4INFO, [acl({"meta.l4_dport": [22, 0xFFFF]})])
    assert "const entries" in out.split("/* } table acl { */")[1]


@pytest.mark.parametrize("entry, msg", [
    (acl({"hdr.ipv4.srcAddr": ["10.0.2.5", "255.255.255.0"]}), "outside the mask"),
    (acl({"hdr.ipv4.bogus": [1, 1]}), "unknown match field"),
    ({**acl({}), "table": "MyIngress.nope"}, "unknown table"),
    ({k: v for k, v in acl({}).items() if k != "priority"}, "need a priority"),
    ({**acl({}), "action_name": "MyIngress.ipv4_forward"}, "not allowed in table"),
    (acl({"meta.l4_dport": [70000, 0xFFFF]}), "does not fit"),
])
def test_bad_entries_are_rejected(entry, msg):
    with pytest.raises(VerifyInputError, match=msg):
        inject_entries(TEMPLATE, P4INFO, [entry])


def test_existing_const_entries_rejected():
    prog = TEMPLATE.replace("size = 256;", "size = 256;\n        const entries = { }")
    with pytest.raises(VerifyInputError, match="already declares entries"):
        inject_entries(prog, P4INFO, [acl({})])


# --- unit: instrumentation ------------------------------------------------------

def test_instrument_appends_assertion_to_ingress_apply():
    out = instrument(TEMPLATE, SSH_BLOCK, ["10.0.1.1"])
    ingress = out[out.index("control MyIngress"):out.index("control MyEgress")]
    assert "assert((standard_metadata.egress_spec == 9w511) == nl2dp_exp_drop);" in ingress
    assert "(hdr.ipv4.srcAddr & 32w0xffffff00) == 32w0xa000200" in ingress
    assert "0.0.0.0" not in ingress and "dstAddr & " not in ingress   # /0 prefix skipped


@pytest.mark.parametrize("stmt", ["exit;", "return;"])
def test_early_exit_in_ingress_rejected(stmt):
    prog = TEMPLATE.replace("acl.apply();", f"acl.apply(); {stmt}")
    with pytest.raises(VerifyInputError, match="not allowed"):
        instrument(prog, SSH_BLOCK, [])


def test_decode_packet():
    hexstr = ("000000000000" "000000000000" "0800" + "00" * 9 + "06" + "0000"
              + "0a000200" + "0a000101" + "0000" "0016" + "00" * 16)
    assert decode_packet(hexstr) == {"src": "10.0.2.0", "dst": "10.0.1.1",
                                     "proto": "tcp", "dport": 22}
    assert decode_packet(hexstr[:24] + "86dd" + hexstr[28:]) is None   # not IPv4


# --- integration: real P4Testgen --------------------------------------------------

tools = pytest.mark.skipif(not p4_tools_available(), reason="needs p4testgen or Docker")


@pytest.fixture(scope="module")
def template_p4info(tmp_path_factory):
    return compile_p4(TEMPLATE, tmp_path_factory.mktemp("compile"))


def run_verify(tmp_path, spec, entries, program=TEMPLATE, p4info=None):
    if p4info is None:
        p4info = compile_p4(program, tmp_path / "compile")
    return verify(program, forwarding_entries() + entries, spec, p4info, tmp_path / "verify")


@tools
def test_correct_entries_pass(tmp_path, template_p4info):
    res = run_verify(tmp_path, SSH_BLOCK, acl_entries(SSH_BLOCK), p4info=template_p4info)
    assert res.error == ""
    assert res.ok and res.counterexample is None and res.n_tests > 0


@tools
def test_wrong_prefix_gives_counterexample(tmp_path, template_p4info):
    entries = acl_entries(SSH_BLOCK)
    entries[0]["match"]["hdr.ipv4.srcAddr"] = ["10.0.2.0", "255.255.254.0"]   # /23
    res = run_verify(tmp_path, SSH_BLOCK, entries, p4info=template_p4info)
    assert not res.ok and res.error == ""
    cex = res.counterexample
    assert ipaddress.IPv4Address(cex["packet"]["src"]) in ipaddress.IPv4Network("10.0.3.0/24")
    assert cex["packet"]["proto"] == "tcp" and cex["packet"]["dport"] == 22
    assert (cex["expected"], cex["observed"]) == ("forward", "drop")
    assert cex["violated_property"].startswith("P-DEFAULT")


@tools
def test_swapped_priorities_give_counterexample(tmp_path, template_p4info):
    spec = {"default_action": "allow", "rules": [
        {"priority": 10, "action": "deny", "src_prefix": "10.0.0.0/16",
         "dst_prefix": "0.0.0.0/0", "protocol": "any", "dst_port": None},
        {"priority": 20, "action": "allow", "src_prefix": "10.0.5.0/24",
         "dst_prefix": "0.0.0.0/0", "protocol": "tcp", "dst_port": 443}]}
    entries = acl_entries(spec)
    assert run_verify(tmp_path / "ok", spec, entries, p4info=template_p4info).ok
    entries[0]["priority"], entries[1]["priority"] = entries[1]["priority"], entries[0]["priority"]
    cex = run_verify(tmp_path / "bad", spec, entries, p4info=template_p4info).counterexample
    assert cex["packet"]["dport"] == 443 and cex["packet"]["proto"] == "tcp"
    assert ipaddress.IPv4Address(cex["packet"]["src"]) in ipaddress.IPv4Network("10.0.5.0/24")
    assert (cex["expected"], cex["observed"]) == ("forward", "drop")
    assert cex["violated_property"].startswith("P-ALLOW-2")


@tools
def test_missing_default_deny_gives_counterexample(tmp_path, template_p4info):
    spec = {"default_action": "deny", "rules": [
        {"priority": 10, "action": "allow", "src_prefix": "0.0.0.0/0",
         "dst_prefix": "0.0.0.0/0", "protocol": "tcp", "dst_port": 80}]}
    entries = [e for e in acl_entries(spec) if not e.get("default_action")]
    cex = run_verify(tmp_path, spec, entries, p4info=template_p4info).counterexample
    assert (cex["expected"], cex["observed"]) == ("drop", "forward")
    assert cex["violated_property"].startswith("P-DEFAULT")


@tools
def test_program_bug_is_caught_not_just_entry_bugs(tmp_path):
    # Parser forgets the UDP port, so "deny any protocol to port 53" misses UDP.
    spec = {"default_action": "allow", "rules": [
        {"priority": 10, "action": "deny", "src_prefix": "0.0.0.0/0",
         "dst_prefix": "0.0.0.0/0", "protocol": "any", "dst_port": 53}]}
    buggy = TEMPLATE.replace("meta.l4_dport = hdr.udp.dstPort;", "")
    cex = run_verify(tmp_path, spec, acl_entries(spec), program=buggy).counterexample
    assert cex["packet"] == {**cex["packet"], "proto": "udp", "dport": 53}
    assert (cex["expected"], cex["observed"]) == ("drop", "forward")


@tools
def test_naming_mismatch_reported_as_error(tmp_path):
    prog = TEMPLATE.replace("ipv4_t     ipv4;", "ipv4_t     ip;").replace("hdr.ipv4", "hdr.ip")
    p4info = compile_p4(prog, tmp_path / "compile")
    entries = [{**e, "match": {"hdr.ip.dstAddr": e["match"]["hdr.ipv4.dstAddr"]}}
               for e in forwarding_entries()]
    res = verify(prog, entries, SSH_BLOCK, p4info, tmp_path / "verify")
    assert not res.ok and res.counterexample is None and "p4testgen failed" in res.error


DATASET = sorted((ROOT / "dataset" / "intents").glob("*.json")) + [
    ROOT / "dataset" / "example_intent.json"]


@tools
@pytest.mark.parametrize("path", DATASET, ids=lambda p: p.stem)
def test_reference_entries_verify_for_every_dataset_intent(tmp_path, template_p4info, path):
    spec = load_intent(path)["spec_ref"]
    res = run_verify(tmp_path, spec, acl_entries(spec), p4info=template_p4info)
    assert res.ok, res.error or res.counterexample
