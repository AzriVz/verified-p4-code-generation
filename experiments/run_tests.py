"""Functional tests on the testbed. Owner: Member 3.

For each packet in an intent's `tests`: send it from the source host with
scapy, sniff on the destination host with a timeout, compare with `expect`.
functional_pass = every packet behaved as expected.
"""


def run_tests(intent: dict) -> tuple[bool, list[dict]]:
    """Return (functional_pass, per-packet results)."""
    raise NotImplementedError
