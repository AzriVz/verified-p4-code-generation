"""Property Generator: spec -> list of properties, no LLM. Owner: Member 1.

Three property kinds:
  1. deny  : packets matching a deny rule (not overridden by a higher-priority
             rule) must be dropped
  2. allow : packets matching an allow rule, or falling to default allow,
             must not be dropped
  3. header validity : packets without TCP/UDP (e.g. ICMP) must not be
             affected by rules that match on a port

The same check() is reused by the Verification Gate on P4Testgen output.
"""

from dataclasses import dataclass
from typing import Callable

Packet = dict    # {"src", "dst", "proto", "dport"} as in contracts
Outcome = str    # "drop" | "forward"


@dataclass
class Property:
    name: str                                   # e.g. "P-DENY-1"
    description: str                            # human-readable, goes into counterexamples
    check: Callable[[Packet, Outcome], bool]    # True = property holds


def expected_outcome(spec: dict, packet: Packet) -> Outcome:
    """Reference semantics of the spec: highest-priority matching rule wins."""
    raise NotImplementedError


def generate_properties(spec: dict) -> list[Property]:
    raise NotImplementedError
