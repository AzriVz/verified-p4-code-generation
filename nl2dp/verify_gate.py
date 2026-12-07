"""Verification Gate. Owner: Member 1.

1. Run P4Testgen on the compiled program with the table entries that will be
   installed (if P4Testgen can't load entries, inject them as `const entries`
   into a verification-only copy of the program).
2. Collect input -> output (drop/forward) pairs for each execution path.
3. Check each pair against the properties from property_gen.
4. Return the first violation as a counterexample (nl2dp/schemas/counterexample.schema.json).

Fallbacks: Gauntlet, then a Z3 check of the table entries only.
"""

from dataclasses import dataclass

from .property_gen import Property


@dataclass
class VerifyResult:
    ok: bool
    counterexample: dict | None   # validated with contracts.validate_counterexample
    time_s: float


def verify(program: str, entries: list[dict], properties: list[Property]) -> VerifyResult:
    raise NotImplementedError
