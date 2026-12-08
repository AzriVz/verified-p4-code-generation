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


def test_tables_without_entries_get_empty_const_entries():
    default_only = {"table": "MyIngress.acl", "default_action": True,
                    "action_name": "MyIngress.allow"}
    out = inject_entries(TEMPLATE, P4INFO, forwarding_entries() + [default_only])
    acl_body = out[out.index("table acl {"):]
    acl_body = acl_body[:acl_body.index("apply")]
    assert "const entries = { }" in acl_body
    # A table that gets nothing at all is fixed as well.
    out = inject_entries(TEMPLATE, P4INFO, [])
    assert out.count("const entries = { }") == 2
    # Tables that already declare entries but receive none are left alone.
    prog = TEMPLATE.replace("size = 256;", "size = 256;\n        const entries = { }")
    out = inject_entries(prog, P4INFO, forwarding_entries())
    assert out.count("const entries = { }") == 1


def test_existing_const_entries_rejected():
    prog = TEMPLATE.replace("size = 256;", "size = 256;\n        const entries = { }")
    with pytest.raises(VerifyInputError, match="already declares entries"):
        inject_entries(prog, P4INFO, [acl({})])


# --- unit: instrumentation ------------------------------------------------------

def test_instrument_appends_assertion_to_ingress_apply():
    out = instrument(TEMPLATE, SSH_BLOCK, ["10.0.1.1"])
    ingress = out[out.index("control MyIngress"):out.index("control MyEgress")]
    assert "assert(nl2dp_exp_drop);" in ingress
    assert "(hdr.ipv4.srcAddr & 32w0xffffff00) == 32w0xa000200" in ingress
    assert "0.0.0.0" not in ingress and "dstAddr & " not in ingress   # /0 prefix skipped


def test_instrument_appends_assertion_to_egress_apply():
    out = instrument(TEMPLATE, SSH_BLOCK, ["10.0.1.1"])
    egress = out[out.index("control MyEgress"):out.index("control MyComputeChecksum")]
    assert "assert((standard_metadata.egress_spec == 9w511) == nl2dp_exp_drop);" in egress
    ingress = out[out.index("control MyIngress"):out.index("control MyEgress")]
    assert "if (standard_metadata.egress_spec == 9w511) { assert(nl2dp_exp_drop); }" in ingress


@pytest.mark.parametrize("stmt", ["exit;", "return;"])
@pytest.mark.parametrize("anchor", ["acl.apply();", "control MyEgress(inout headers hdr,\n"
                                    "                 inout metadata meta,\n"
                                    "                 inout standard_metadata_t standard_metadata) {\n"
                                    "    apply {"])
def test_early_exit_rejected(stmt, anchor):
    assert anchor in TEMPLATE
    prog = TEMPLATE.replace(anchor, f"{anchor} {stmt}")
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
def test_default_action_only_acl_is_not_given_invented_entries(tmp_path, template_p4info):
    # Regression: an ACL with only a default action used to stay programmable in
    # the verification copy, so P4Testgen invented a drop entry and reported a
    # packet as dropped that the switch would forward.
    allow_all = [{"table": "MyIngress.acl", "default_action": True,
                  "action_name": "MyIngress.allow"}]
    spec = {"default_action": "allow", "rules": []}
    res = run_verify(tmp_path / "ok", spec, allow_all, p4info=template_p4info)
    assert res.ok, res.error or res.counterexample

    # Against a spec it does violate, the counterexample must be a real one.
    spec = load_intent(ROOT / "dataset" / "intents" / "M05.json")["spec_ref"]
    cex = run_verify(tmp_path / "bad", spec, allow_all, p4info=template_p4info).counterexample
    assert (cex["expected"], cex["observed"]) == ("drop", "forward")
    assert cex["packet"]["proto"] == "udp"
    assert ipaddress.IPv4Address(cex["packet"]["src"]) in ipaddress.IPv4Network("10.0.3.0/24")


@tools
def test_table_without_any_entries_runs_its_default_action(tmp_path, template_p4info):
    # No ACL entries at all: the program's own default_action (allow) applies.
    res = run_verify(tmp_path, {"default_action": "allow", "rules": []}, [],
                     p4info=template_p4info)
    assert res.ok, res.error or res.counterexample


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
    assert not res.ok and res.counterexample is None and res.repairable
    assert "hdr.ipv4.srcAddr" in res.error


DATASET = sorted((ROOT / "dataset" / "intents").glob("*.json")) + [
    ROOT / "dataset" / "example_intent.json"]


@tools
@pytest.mark.parametrize("path", DATASET, ids=lambda p: p.stem)
def test_reference_entries_verify_for_every_dataset_intent(tmp_path, template_p4info, path):
    spec = load_intent(path)["spec_ref"]
    res = run_verify(tmp_path, spec, acl_entries(spec), p4info=template_p4info)
    assert res.ok, res.error or res.counterexample


# --- integration: program shapes an LLM might produce ------------------------------

def rename(entries, f):
    out = []
    for e in entries:
        e = {**e, "table": f(e["table"]), "action_name": f(e["action_name"])}
        if "match" in e:
            e["match"] = {f(k): v for k, v in e["match"].items()}
        out.append(e)
    return out


@tools
def test_other_control_and_parameter_names(tmp_path):
    import re
    prog = re.sub(r"\bhdr\b", "h", TEMPLATE).replace("MyIngress", "IngressImpl")
    prog = re.sub(r"\bstandard_metadata\b", "sm", prog)
    f = lambda s: s.replace("MyIngress", "IngressImpl").replace("hdr.", "h.")
    res = verify(prog, rename(forwarding_entries() + acl_entries(SSH_BLOCK), f), SSH_BLOCK,
                 compile_p4(prog, tmp_path / "c"), tmp_path / "v")
    assert res.ok, res.error or res.counterexample


@tools
def test_acl_before_forwarding_is_caught(tmp_path):
    # Forwarding after the ACL overwrites egress_spec, undoing the drop.
    prog = TEMPLATE.replace("ipv4_lpm.apply();\n            acl.apply();",
                            "acl.apply();\n            ipv4_lpm.apply();")
    assert prog != TEMPLATE
    cex = run_verify(tmp_path, SSH_BLOCK, acl_entries(SSH_BLOCK), program=prog).counterexample
    assert (cex["expected"], cex["observed"]) == ("drop", "forward")
    assert cex["violated_property"].startswith("P-DENY-1")


def _acl_in_egress():
    prog = TEMPLATE.replace(
        "            acl.apply();   // drop here overrides the forwarding decision\n", "")
    start = prog.index("    // One entry per spec rule")
    table = prog[start:prog.index("    apply {", start)]
    prog = prog.replace(table, "").replace("    action allow() { }\n", "")
    egress = ("    action drop() { mark_to_drop(standard_metadata); }\n    action allow() { }\n"
              + table + "    apply { if (hdr.ipv4.isValid()) { acl.apply(); } }")
    head = "                 inout standard_metadata_t standard_metadata) {\n    apply { }"
    assert head in prog
    return prog.replace(head, head.replace("    apply { }", egress), 1)


@tools
def test_acl_in_egress_is_judged_correctly(tmp_path):
    prog = _acl_in_egress()
    p4info = compile_p4(prog, tmp_path / "c")
    f = lambda s: s.replace("MyIngress.acl", "MyEgress.acl").replace(
        "MyIngress.drop", "MyEgress.drop").replace("MyIngress.allow", "MyEgress.allow")
    good = rename(acl_entries(SSH_BLOCK), f)
    res = verify(prog, forwarding_entries() + good, SSH_BLOCK, p4info, tmp_path / "ok")
    assert res.ok, res.error or res.counterexample
    bad = [e for e in good if e.get("default_action") or e["match"].pop("hdr.ipv4.protocol")]
    res = verify(prog, forwarding_entries() + bad, SSH_BLOCK, p4info, tmp_path / "bad")
    assert res.counterexample["packet"]["proto"] == "udp"            # UDP 22 now dropped too
    assert (res.counterexample["expected"], res.counterexample["observed"]) == ("forward", "drop")


@tools
@pytest.mark.parametrize("spec", [SSH_BLOCK, {"default_action": "allow", "rules": [
    {"priority": 10, "action": "deny", "src_prefix": "0.0.0.0/0",
     "dst_prefix": "0.0.0.0/0", "protocol": "any", "dst_port": 53}]}], ids=["tcp", "any"])
def test_key_on_possibly_invalid_header_is_undefined_behaviour(tmp_path, spec):
    # hdr.tcp.dstPort is undefined for UDP/ICMP packets. Must never pass, and
    # P4Testgen's arbitrary values for it must not become fake counterexamples.
    prog = TEMPLATE.replace("meta.l4_dport:     ternary;", "hdr.tcp.dstPort:   ternary;")
    entries = rename(acl_entries(spec), lambda s: s.replace("meta.l4_dport", "hdr.tcp.dstPort"))
    res = run_verify(tmp_path, spec, entries, program=prog)
    assert not res.ok and res.counterexample is None
    assert "MyIngress.acl" in res.error and "undefined" in res.error


@tools
def test_prefix_routes_and_catch_all_route(tmp_path, template_p4info):
    routes = [{**e, "match": {"hdr.ipv4.dstAddr": [
        e["match"]["hdr.ipv4.dstAddr"][0].rsplit(".", 1)[0] + ".0", 24]}}
        for e in forwarding_entries()]
    catch_all = {"table": "MyIngress.ipv4_lpm", "match": {"hdr.ipv4.dstAddr": ["0.0.0.0", 0]},
                 "action_name": "MyIngress.drop"}
    # Catch-all listed first: it must still lose to the /24 routes.
    res = verify(TEMPLATE, [catch_all] + routes + acl_entries(SSH_BLOCK), SSH_BLOCK,
                 template_p4info, tmp_path / "v")
    assert res.ok, res.error or res.counterexample
