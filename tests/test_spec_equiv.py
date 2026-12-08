"""Tests for nl2dp.spec_equiv and experiments/spec_accuracy.py."""

import csv
import ipaddress
import random
from pathlib import Path

import pytest

from nl2dp.contracts import load_intent
from nl2dp.property_gen import expected_outcome
from nl2dp.spec_equiv import compare_specs, find_ambiguity, specs_equivalent

ROOT = Path(__file__).resolve().parents[1]


def rule(action, src="0.0.0.0/0", dst="0.0.0.0/0", proto="any", port=None, prio=100):
    return {"priority": prio, "action": action, "src_prefix": src,
            "dst_prefix": dst, "protocol": proto, "dst_port": port}


def spec(rules, default="allow"):
    return {"default_action": default, "rules": rules}


SSH = spec([rule("deny", src="10.0.2.0/24", proto="tcp", port=22)])


# --- equivalent despite different JSON -------------------------------------------

def test_renumbered_and_reordered_rules_are_equivalent():
    a = spec([rule("deny", src="10.0.0.0/16", prio=10),
              rule("allow", src="10.0.5.0/24", proto="tcp", port=443, prio=20)])
    b = spec([rule("allow", src="10.0.5.0/24", proto="tcp", port=443, prio=900),
              rule("deny", src="10.0.0.0/16", prio=1)])
    assert specs_equivalent(a, b)


def test_split_prefix_is_equivalent():
    b = spec([rule("deny", src="10.0.2.0/25", proto="tcp", port=22, prio=1),
              rule("deny", src="10.0.2.128/25", proto="tcp", port=22, prio=2)])
    assert specs_equivalent(SSH, b)


def test_shadowed_and_redundant_rules_are_equivalent():
    b = spec(SSH["rules"] + [rule("deny", src="10.0.2.7/32", proto="tcp", port=22, prio=5),
                             rule("allow", src="10.9.0.0/16", prio=6)])
    assert specs_equivalent(SSH, b)


def test_any_protocol_covers_tcp_and_udp():
    a = spec([rule("deny", proto="any", port=53)])
    b = spec([rule("deny", proto="tcp", port=53, prio=1), rule("deny", proto="udp", port=53, prio=2)])
    assert specs_equivalent(a, b)


# --- differences, each with a witness packet -------------------------------------

@pytest.mark.parametrize("b, check", [
    (spec([rule("deny", src="10.0.2.0/23", proto="tcp", port=22)]),
     lambda p: ipaddress.IPv4Address(p["src"]) in ipaddress.IPv4Network("10.0.3.0/24")),
    (spec([rule("deny", src="10.0.2.0/24", proto="any", port=22)]),
     lambda p: p["proto"] == "udp" and p["dport"] == 22),
    (spec([rule("deny", src="10.0.2.0/24", proto="tcp", port=None)]),
     lambda p: p["proto"] == "tcp" and p["dport"] != 22),
    (spec([rule("deny", src="10.0.2.0/24", proto="tcp", port=22)], default="deny"),
     lambda p: True),
    (spec([rule("deny", src="10.0.2.0/24", proto="any")]),
     lambda p: p["proto"] in ("udp", "icmp") or p["dport"] != 22),
], ids=["prefix", "protocol", "port", "default", "icmp-or-other"])
def test_differences_come_with_a_witness(b, check):
    res = compare_specs(SSH, b)
    assert not res.equivalent and res.ambiguous is None
    assert check(res.packet), res.packet
    assert res.outcome_a == expected_outcome(SSH, res.packet)
    assert res.outcome_b == expected_outcome(b, res.packet)
    assert res.outcome_a != res.outcome_b


def test_hosts_restricts_the_comparison():
    a = spec([rule("deny", dst="10.0.1.1/32")])
    b = spec([rule("deny", dst="10.0.1.0/24")])     # also blocks 10.0.1.2 etc.
    assert not specs_equivalent(a, b)
    assert specs_equivalent(a, b, hosts=["10.0.1.1", "10.0.2.1"])


def test_ambiguous_spec_is_reported():
    amb = spec([rule("deny", src="10.0.2.0/24", prio=50), rule("allow", proto="tcp", port=80, prio=50)])
    assert "rules 1 and 2" in find_ambiguity(amb)
    res = compare_specs(SSH, amb)
    assert not res.equivalent and res.ambiguous
    # same priority but disjoint matches is fine
    assert find_ambiguity(spec([rule("deny", src="10.0.2.0/24", prio=5),
                                rule("allow", src="10.0.3.0/24", prio=5)])) is None


DATASET = sorted((ROOT / "dataset" / "intents").glob("*.json")) + [
    ROOT / "dataset" / "example_intent.json"]


@pytest.mark.parametrize("path", DATASET, ids=lambda p: p.stem)
def test_dataset_spec_equivalent_to_shuffled_copy(path):
    ref = load_intent(path)["spec_ref"]
    shuffled = spec(list(reversed(ref["rules"])), ref["default_action"])
    assert specs_equivalent(ref, shuffled)


# --- agreement with property_gen on random specs --------------------------------

def _random_spec(rng):
    def r(prio):
        plen = rng.choice([0, 8, 16, 24, 32])
        src = ipaddress.IPv4Network(f"10.0.{rng.randint(0, 3)}.{rng.randint(0, 255)}/{plen}",
                                    strict=False)
        return rule(rng.choice(["allow", "deny"]), src=str(src),
                    dst=rng.choice(["0.0.0.0/0", "10.0.1.0/24", "10.0.1.1/32"]),
                    proto=rng.choice(["tcp", "udp", "any"]),
                    port=rng.choice([None, 22, 53, 80]), prio=prio)
    return spec([r(10 * (i + 1)) for i in range(rng.randint(0, 5))],
                rng.choice(["allow", "deny"]))


def _random_packet(rng):
    proto = rng.choice(["tcp", "udp", "icmp"])
    return {"src": f"10.0.{rng.randint(0, 3)}.{rng.randint(0, 255)}",
            "dst": rng.choice(["10.0.1.1", "10.0.1.9", "10.0.2.1", "192.168.0.1"]),
            "proto": proto, "dport": None if proto == "icmp" else rng.choice([22, 53, 80, 81])}


def test_agrees_with_property_gen_on_random_specs():
    rng = random.Random(7)
    equivalent_pairs = different_pairs = 0
    for _ in range(150):
        a = _random_spec(rng)
        b = _random_spec(rng) if rng.random() < 0.5 else spec(
            [{**x, "priority": x["priority"] * 3} for x in a["rules"]], a["default_action"])
        res = compare_specs(a, b)          # witness is checked inside compare_specs
        if res.equivalent:
            equivalent_pairs += 1
            for _ in range(300):
                p = _random_packet(rng)
                assert expected_outcome(a, p) == expected_outcome(b, p), (a, b, p)
        else:
            different_pairs += 1
    assert equivalent_pairs > 20 and different_pairs > 20


# --- experiments/spec_accuracy.py ------------------------------------------------

def test_spec_accuracy_script(monkeypatch, tmp_path):
    from experiments import spec_accuracy
    from nl2dp.spec_agent import SpecGenerationError

    outputs = iter([
        (spec(list(reversed(SSH["rules"]))), 10, 5),                         # equivalent
        (spec([rule("deny", src="10.0.2.0/23", proto="tcp", port=22)]), 11, 6),  # wrong
        SpecGenerationError("bad json"),                                     # invalid
    ])

    def fake_generate(intent, log_dir=None):
        out = next(outputs)
        if isinstance(out, Exception):
            raise out
        return out

    monkeypatch.setattr(spec_accuracy, "generate_spec", fake_generate)
    monkeypatch.setattr(spec_accuracy, "ROOT", tmp_path)
    out = tmp_path / "acc.csv"
    rows = spec_accuracy.main(["--runs", "3", "--out", str(out),
                               str(ROOT / "dataset" / "example_intent.json")])
    assert [(r["valid"], r["equivalent"]) for r in rows] == [(True, True), (True, False), (False, "")]
    assert "10.0.3." in rows[1]["difference"]
    assert "bad json" in rows[2]["difference"]
    with out.open() as f:
        assert len(list(csv.DictReader(f))) == 3
    assert (tmp_path / "experiments/logs/spec_accuracy/EX01/run_000/comparison.json").is_file()
