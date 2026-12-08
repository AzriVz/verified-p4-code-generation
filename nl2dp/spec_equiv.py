"""Semantic comparison of ACL specs with Z3. Owner: Member 1.

Scores the Spec Agent: an LLM-written spec is correct when it makes the same
drop/forward decision as the dataset's spec_ref for EVERY packet. Comparing
the JSON doesn't work: rules can be reordered, renumbered, split (one /24 as
two /25s) or include shadowed rules and still mean the same thing.

The packet space is the one the rest of NL2DP uses (see property_gen):
any IPv4 source/destination, protocol TCP, UDP or ICMP, and a destination
port for TCP/UDP. Pass `hosts` to only compare packets sent to those
addresses (e.g. the testbed hosts).
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from itertools import combinations

from z3 import (
    And,
    BitVec,
    BitVecVal,
    BoolVal,
    If,
    Or,
    Solver,
    Xor,
    sat,
)

from .property_gen import Packet, expected_outcome

_PROTO = {"icmp": 1, "tcp": 6, "udp": 17}
_PROTO_NAME = {v: k for k, v in _PROTO.items()}


@dataclass
class SpecComparison:
    equivalent: bool
    packet: Packet | None = None        # a packet the two specs decide differently
    outcome_a: str | None = None        # "drop" | "forward" for that packet
    outcome_b: str | None = None
    ambiguous: str | None = None        # set if a spec has conflicting equal-priority rules


class _SymPacket:
    def __init__(self) -> None:
        self.src = BitVec("src", 32)
        self.dst = BitVec("dst", 32)
        self.proto = BitVec("proto", 8)
        self.dport = BitVec("dport", 16)

    def domain(self):
        l4 = Or(self.proto == 6, self.proto == 17)
        # ICMP has no port; pin it so models are canonical.
        return And(Or(l4, self.proto == 1), Or(l4, self.dport == 0))

    def has_l4(self):
        return Or(self.proto == 6, self.proto == 17)


def _prefix_cond(field, prefix: str):
    net = ipaddress.IPv4Network(prefix)
    if net.prefixlen == 0:
        return None
    return field & BitVecVal(int(net.netmask), 32) == BitVecVal(int(net.network_address), 32)


def _rule_match(rule: dict, p: _SymPacket):
    conds = [c for c in (_prefix_cond(p.src, rule["src_prefix"]),
                         _prefix_cond(p.dst, rule["dst_prefix"])) if c is not None]
    if rule["protocol"] != "any":
        conds.append(p.proto == _PROTO[rule["protocol"]])
    if rule["dst_port"] is not None:
        conds.append(And(p.has_l4(), p.dport == rule["dst_port"]))
    return And(*conds) if conds else BoolVal(True)


def drops(spec: dict, p: _SymPacket):
    """Z3 boolean: does `spec` drop packet `p`? Highest priority wins."""
    expr = BoolVal(spec["default_action"] == "deny")
    # Ascending priority, so the highest-priority rule ends up outermost.
    for rule in sorted(spec["rules"], key=lambda r: r["priority"]):
        expr = If(_rule_match(rule, p), BoolVal(rule["action"] == "deny"), expr)
    return expr


def _model_packet(model, p: _SymPacket) -> Packet:
    proto = _PROTO_NAME[model.eval(p.proto, model_completion=True).as_long()]
    dport = model.eval(p.dport, model_completion=True).as_long()
    return {
        "src": str(ipaddress.IPv4Address(model.eval(p.src, model_completion=True).as_long())),
        "dst": str(ipaddress.IPv4Address(model.eval(p.dst, model_completion=True).as_long())),
        "proto": proto,
        "dport": None if proto == "icmp" else dport,
    }


def _scope(p: _SymPacket, hosts: list[str] | None):
    if not hosts:
        return p.domain()
    return And(p.domain(), Or(*[p.dst == int(ipaddress.IPv4Address(h)) for h in hosts]))


def find_ambiguity(spec: dict, hosts: list[str] | None = None) -> str | None:
    """Describe a packet matched by two equal-priority rules with different
    actions (the spec doesn't say what happens to it), or None."""
    p = _SymPacket()
    for (i, a), (j, b) in combinations(enumerate(spec["rules"]), 2):
        if a["priority"] != b["priority"] or a["action"] == b["action"]:
            continue
        s = Solver()
        s.add(_scope(p, hosts), _rule_match(a, p), _rule_match(b, p))
        if s.check() == sat:
            return (f"rules {i + 1} and {j + 1} have priority {a['priority']} and different "
                    f"actions, and both match {_model_packet(s.model(), p)}")
    return None


def compare_specs(a: dict, b: dict, hosts: list[str] | None = None) -> SpecComparison:
    """Do specs a and b decide every packet the same way?"""
    for spec in (a, b):
        amb = find_ambiguity(spec, hosts)
        if amb:
            return SpecComparison(False, ambiguous=amb)

    p = _SymPacket()
    s = Solver()
    s.add(_scope(p, hosts), Xor(drops(a, p), drops(b, p)))
    if s.check() != sat:
        return SpecComparison(True)

    pkt = _model_packet(s.model(), p)
    out_a, out_b = expected_outcome(a, pkt), expected_outcome(b, pkt)
    if out_a == out_b:   # Z3 encoding and property_gen disagree: a bug here, not in the specs
        raise RuntimeError(f"spec_equiv found {pkt} but property_gen says both {out_a}")
    return SpecComparison(False, pkt, out_a, out_b)


def specs_equivalent(a: dict, b: dict, hosts: list[str] | None = None) -> bool:
    return compare_specs(a, b, hosts).equivalent


__all__ = ["SpecComparison", "compare_specs", "find_ambiguity", "specs_equivalent"]
