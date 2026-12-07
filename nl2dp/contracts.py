"""Shared data contracts and their validators.

Every component should validate what it produces or consumes with these
functions so that format drift is caught early.

Check the dataset from the repo root:
    python -m nl2dp.contracts dataset/intents/*.json
"""

from __future__ import annotations

import ipaddress
import json
import sys
from functools import cache
from pathlib import Path

from jsonschema import Draft202012Validator

SCHEMA_DIR = Path(__file__).parent / "schemas"

# `verified` and `verify_time_s` stay empty for K1 and K2.
RESULTS_COLUMNS = [
    "intent_id", "level", "config", "run", "compiled", "verified",
    "functional_pass", "iterations", "verify_time_s", "tokens_in", "tokens_out",
]


class ContractError(ValueError):
    """Raised when a JSON object does not match its contract."""


@cache
def _validator(name: str) -> Draft202012Validator:
    schema = json.loads((SCHEMA_DIR / f"{name}.schema.json").read_text())
    return Draft202012Validator(schema)


def _check(name: str, obj: dict) -> None:
    errors = sorted(_validator(name).iter_errors(obj), key=lambda e: list(e.path))
    if errors:
        msgs = [f"{'/'.join(map(str, e.path)) or '<root>'}: {e.message}" for e in errors]
        raise ContractError(f"{name} invalid:\n  " + "\n  ".join(msgs))


def _check_ip(value: str, where: str, prefix: bool) -> None:
    try:
        if prefix:
            ipaddress.IPv4Network(value, strict=True)
        else:
            ipaddress.IPv4Address(value)
    except ValueError as e:
        raise ContractError(f"{where}: {e}") from None


def _check_packet(pkt: dict, where: str) -> None:
    _check_ip(pkt["src"], f"{where}.src", prefix=False)
    _check_ip(pkt["dst"], f"{where}.dst", prefix=False)
    if pkt["proto"] == "icmp" and pkt["dport"] is not None:
        raise ContractError(f"{where}: icmp packets must have dport null")
    if pkt["proto"] != "icmp" and pkt["dport"] is None:
        raise ContractError(f"{where}: tcp/udp packets need a dport")


def validate_spec(spec: dict) -> dict:
    """Validate an ACL spec. Returns it unchanged."""
    _check("spec", spec)
    for i, rule in enumerate(spec["rules"]):
        _check_ip(rule["src_prefix"], f"rules/{i}/src_prefix", prefix=True)
        _check_ip(rule["dst_prefix"], f"rules/{i}/dst_prefix", prefix=True)
    return spec


def validate_intent(item: dict) -> dict:
    """Validate a dataset item, including its spec_ref."""
    _check("intent", item)
    validate_spec(item["spec_ref"])
    for i, test in enumerate(item["tests"]):
        _check_packet(test, f"tests/{i}")
    return item


def validate_counterexample(cex: dict) -> dict:
    """Validate a Verification Gate counterexample."""
    _check("counterexample", cex)
    _check_packet(cex["packet"], "packet")
    return cex


def validate_entries(entries: list) -> list:
    """Validate a table-entries list (p4runtime_lib format)."""
    _check("entries", entries)
    for i, e in enumerate(entries):
        if e.get("default_action") and e.get("match"):
            raise ContractError(f"{i}: a default_action entry cannot have a match")
    return entries


def load_intent(path: str | Path) -> dict:
    return validate_intent(json.loads(Path(path).read_text()))


def main(argv: list[str]) -> int:
    if not argv:
        print(__doc__)
        return 2
    failed = 0
    for path in argv:
        try:
            load_intent(path)
            print(f"OK    {path}")
        except (ContractError, json.JSONDecodeError) as e:
            failed += 1
            print(f"FAIL  {path}\n  {e}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
