"""Synthesis Agent: spec -> P4 program + table entries. Owner: Member 2.

- Prompt: prompts/synthesis.txt with spec, templates/base_acl.p4 and the
  mandatory rules (P4-16, v1model, Ethernet/IPv4/TCP/UDP parser, one ACL table
  with ternary/lpm match + priority).
- Repair mode: prompts/repair.txt + previous program + compiler error OR
  counterexample.
- Ask the LLM to wrap outputs in clear tags (<p4>...</p4>, <entries>...</entries>).
"""

from dataclasses import dataclass


@dataclass
class Candidate:
    program: str          # P4 source
    entries: list[dict]   # table entries, JSON
    tokens_in: int
    tokens_out: int


def synthesize(spec: dict, previous: Candidate | None = None,
               feedback: str | dict | None = None) -> Candidate:
    """First attempt when previous is None, otherwise a repair attempt."""
    raise NotImplementedError
