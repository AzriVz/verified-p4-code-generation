"""Property Generator: spec -> list of properties, no LLM. Owner: Member 1.

Three property kinds:
  1. deny  : packets whose winning rule is a deny rule must be dropped
  2. allow : packets whose winning rule is an allow rule, or that fall to
             default allow, must not be dropped
  3. header validity : packets without TCP/UDP (e.g. ICMP) must not be
             affected by rules that match on a port

The same check() is reused by the Verification Gate on P4Testgen output.

Rule semantics (the reference the P4 program is judged against):
  - A rule matches when src is in src_prefix, dst is in dst_prefix, the
    protocol matches ("any" matches every protocol), and, if dst_port is not
    null, the packet has a TCP/UDP header with that destination port.
    So a port rule never matches ICMP, even with protocol "any".
  - The matching rule with the highest priority wins; with no match,
    default_action applies.
  - Two matching rules with equal priority and different actions make the
    spec ambiguous and raise AmbiguousSpecError (fix the spec, not the code).

Packets are IPv4 only: {"src", "dst", "proto", "dport"} as in
nl2dp/contracts.py. proto is "tcp", "udp", or anything else (e.g. "icmp"),
which counts as "no L4 header". The Verification Gate must drop non-IPv4
P4Testgen tests before calling these checks.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from functools import lru_cache
from typing import Callable

Packet = dict    # {"src", "dst", "proto", "dport"} as in contracts
Outcome = str    # "drop" | "forward"

L4_PROTOS = ("tcp", "udp")
_OUTCOME = {"allow": "forward", "deny": "drop"}


class AmbiguousSpecError(ValueError):
    """Two rules with equal priority and different actions match one packet."""


@dataclass
class Property:
    name: str                                   # e.g. "P-DENY-1"
    description: str                            # human-readable, goes into counterexamples
    check: Callable[[Packet, Outcome], bool]    # True = property holds


@lru_cache(maxsize=1024)
def _net(prefix: str) -> ipaddress.IPv4Network:
    return ipaddress.IPv4Network(prefix, strict=True)


def has_l4(packet: Packet) -> bool:
    return packet["proto"] in L4_PROTOS


def rule_matches(rule: dict, packet: Packet) -> bool:
    if ipaddress.IPv4Address(packet["src"]) not in _net(rule["src_prefix"]):
        return False
    if ipaddress.IPv4Address(packet["dst"]) not in _net(rule["dst_prefix"]):
        return False
    if rule["protocol"] != "any" and rule["protocol"] != packet["proto"]:
        return False
    if rule["dst_port"] is not None:
        return has_l4(packet) and packet["dport"] == rule["dst_port"]
    return True


def winning_rule(spec: dict, packet: Packet) -> int | None:
    """Index of the rule that decides this packet, or None for default_action."""
    best: int | None = None
    for i, rule in enumerate(spec["rules"]):
        if not rule_matches(rule, packet):
            continue
        if best is None or rule["priority"] > spec["rules"][best]["priority"]:
            best = i
        elif (rule["priority"] == spec["rules"][best]["priority"]
              and rule["action"] != spec["rules"][best]["action"]):
            raise AmbiguousSpecError(
                f"rules {best + 1} and {i + 1} both match {packet} with "
                f"priority {rule['priority']} but different actions"
            )
    return best


def expected_outcome(spec: dict, packet: Packet) -> Outcome:
    """Reference semantics of the spec: highest-priority matching rule wins."""
    i = winning_rule(spec, packet)
    action = spec["default_action"] if i is None else spec["rules"][i]["action"]
    return _OUTCOME[action]


def describe_rule(rule: dict) -> str:
    proto = "all" if rule["protocol"] == "any" else rule["protocol"].upper()
    port = "" if rule["dst_port"] is None else f", dst port {rule['dst_port']}"
    return (f"{proto} packets from {rule['src_prefix']} to {rule['dst_prefix']}{port} "
            f"(priority {rule['priority']})")


def _winner_check(spec: dict, index: int, outcome: Outcome) -> Callable[[Packet, Outcome], bool]:
    def check(packet: Packet, observed: Outcome) -> bool:
        if winning_rule(spec, packet) != index:
            return True   # rule does not decide this packet: vacuously holds
        return observed == outcome
    return check


def generate_properties(spec: dict) -> list[Property]:
    """One property per rule, one for the default action, one for header validity.

    Header validity comes first so that a non-TCP/UDP counterexample is
    reported under the most specific explanation.
    """
    props: list[Property] = []

    port_rules = [r for r in spec["rules"] if r["dst_port"] is not None]
    if port_rules:
        def header_check(packet: Packet, observed: Outcome) -> bool:
            return has_l4(packet) or observed == expected_outcome(spec, packet)
        props.append(Property(
            name="P-HDR",
            description=("packets without a TCP/UDP header (e.g. ICMP) must not be "
                         "affected by rules that match a port"),
            check=header_check,
        ))

    for i, rule in enumerate(spec["rules"]):
        outcome = _OUTCOME[rule["action"]]
        verb = "dropped" if outcome == "drop" else "forwarded"
        kind = "DENY" if rule["action"] == "deny" else "ALLOW"
        props.append(Property(
            name=f"P-{kind}-{i + 1}",
            description=(f"{describe_rule(rule)} must be {verb} unless a "
                         f"higher-priority rule matches"),
            check=_winner_check(spec, i, outcome),
        ))

    default = _OUTCOME[spec["default_action"]]
    props.append(Property(
        name="P-DEFAULT",
        description=(f"packets that match no rule must be "
                     f"{'dropped' if default == 'drop' else 'forwarded'} "
                     f"(default_action {spec['default_action']})"),
        check=_winner_check(spec, None, default),
    ))
    return props


def first_violation(properties: list[Property], packet: Packet,
                    observed: Outcome) -> Property | None:
    """The first property this (packet, observed) pair breaks, or None."""
    for prop in properties:
        if not prop.check(packet, observed):
            return prop
    return None
