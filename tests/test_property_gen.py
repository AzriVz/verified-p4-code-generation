"""Tests for nl2dp.property_gen.

Every hand-written dataset intent is also a test case: the reference
semantics must agree with each test's `expect`. A failure there means either
the code or the dataset item is wrong.
"""

from pathlib import Path

import pytest

from nl2dp.contracts import load_intent
from nl2dp.property_gen import (
    AmbiguousSpecError,
    expected_outcome,
    first_violation,
    generate_properties,
)

ROOT = Path(__file__).resolve().parents[1]
DATASET = sorted((ROOT / "dataset" / "intents").glob("*.json")) + [
    ROOT / "dataset" / "example_intent.json"
]
FLIP = {"drop": "forward", "forward": "drop"}


def rule(action, src="0.0.0.0/0", dst="0.0.0.0/0", proto="any", port=None, prio=100):
    return {"priority": prio, "action": action, "src_prefix": src,
            "dst_prefix": dst, "protocol": proto, "dst_port": port}


def pkt(src, dst="10.0.1.1", proto="tcp", dport=80):
    return {"src": src, "dst": dst, "proto": proto,
            "dport": None if proto == "icmp" else dport}


# --- dataset agreement -------------------------------------------------------

@pytest.mark.parametrize("path", DATASET, ids=lambda p: p.stem)
def test_dataset_expectations_match_reference(path):
    item = load_intent(path)
    for t in item["tests"]:
        assert expected_outcome(item["spec_ref"], t) == t["expect"], t


@pytest.mark.parametrize("path", DATASET, ids=lambda p: p.stem)
def test_properties_accept_correct_and_reject_wrong(path):
    item = load_intent(path)
    props = generate_properties(item["spec_ref"])
    for t in item["tests"]:
        assert first_violation(props, t, t["expect"]) is None, t
        assert first_violation(props, t, FLIP[t["expect"]]) is not None, t


# --- semantics ---------------------------------------------------------------

SSH_BLOCK = {"default_action": "allow",
             "rules": [rule("deny", src="10.0.2.0/24", proto="tcp", port=22)]}


@pytest.mark.parametrize("packet, expect", [
    (pkt("10.0.2.0", dport=22), "drop"),      # first address of prefix
    (pkt("10.0.2.255", dport=22), "drop"),    # last address of prefix
    (pkt("10.0.3.0", dport=22), "forward"),   # just outside
    (pkt("10.0.1.255", dport=22), "forward"), # just outside, below
    (pkt("10.0.2.5", proto="udp", dport=22), "forward"),
    (pkt("10.0.2.5", proto="icmp"), "forward"),
])
def test_prefix_boundaries_and_protocol(packet, expect):
    assert expected_outcome(SSH_BLOCK, packet) == expect


def test_higher_priority_overrides_overlapping_prefix():
    # Block 10.0.0.0/16 except 10.0.5.0/24 may reach port 443.
    spec = {"default_action": "allow", "rules": [
        rule("deny", src="10.0.0.0/16", prio=10),
        rule("allow", src="10.0.5.0/24", proto="tcp", port=443, prio=20),
    ]}
    assert expected_outcome(spec, pkt("10.0.5.9", dport=443)) == "forward"
    assert expected_outcome(spec, pkt("10.0.5.9", dport=80)) == "drop"
    assert expected_outcome(spec, pkt("10.0.6.9", dport=443)) == "drop"
    assert expected_outcome(spec, pkt("10.1.0.1", dport=443)) == "forward"


def test_rule_order_does_not_matter_only_priority():
    a = rule("deny", src="10.0.0.0/16", prio=10)
    b = rule("allow", src="10.0.5.0/24", prio=20)
    p = pkt("10.0.5.1")
    for rules in ([a, b], [b, a]):
        assert expected_outcome({"default_action": "allow", "rules": rules}, p) == "forward"


def test_default_deny():
    spec = {"default_action": "deny", "rules": [rule("allow", proto="tcp", port=80)]}
    assert expected_outcome(spec, pkt("10.0.2.1", dport=80)) == "forward"
    assert expected_outcome(spec, pkt("10.0.2.1", dport=81)) == "drop"
    assert expected_outcome(spec, pkt("10.0.2.1", proto="icmp")) == "drop"


def test_port_rule_with_any_protocol_never_matches_icmp():
    spec = {"default_action": "allow", "rules": [rule("deny", proto="any", port=22)]}
    assert expected_outcome(spec, pkt("10.0.2.1", proto="tcp", dport=22)) == "drop"
    assert expected_outcome(spec, pkt("10.0.2.1", proto="udp", dport=22)) == "drop"
    assert expected_outcome(spec, pkt("10.0.2.1", proto="icmp")) == "forward"


def test_equal_priority_conflict_is_rejected():
    spec = {"default_action": "allow", "rules": [
        rule("deny", src="10.0.2.0/24", prio=50),
        rule("allow", proto="tcp", port=80, prio=50),
    ]}
    with pytest.raises(AmbiguousSpecError):
        expected_outcome(spec, pkt("10.0.2.1", dport=80))
    # no overlap for this packet, so no ambiguity
    assert expected_outcome(spec, pkt("10.0.2.1", dport=81)) == "drop"


# --- properties --------------------------------------------------------------

def test_property_names_and_order():
    spec = {"default_action": "allow", "rules": [
        rule("deny", src="10.0.2.0/24", proto="tcp", port=22),
        rule("allow", src="10.0.3.0/24"),
    ]}
    names = [p.name for p in generate_properties(spec)]
    assert names == ["P-HDR", "P-DENY-1", "P-ALLOW-2", "P-DEFAULT"]


def test_no_header_property_without_port_rules():
    spec = {"default_action": "allow", "rules": [rule("deny", src="10.0.2.0/24")]}
    assert [p.name for p in generate_properties(spec)] == ["P-DENY-1", "P-DEFAULT"]


def test_violation_names_the_responsible_rule():
    props = generate_properties(SSH_BLOCK)
    v = first_violation(props, pkt("10.0.2.7", dport=22), "forward")
    assert v.name == "P-DENY-1"
    assert "10.0.2.0/24" in v.description and "port 22" in v.description
    v = first_violation(props, pkt("10.0.2.7", dport=80), "drop")
    assert v.name == "P-DEFAULT"


def test_icmp_violation_reported_as_header_validity():
    props = generate_properties(SSH_BLOCK)
    v = first_violation(props, pkt("10.0.2.7", proto="icmp"), "drop")
    assert v.name == "P-HDR"
