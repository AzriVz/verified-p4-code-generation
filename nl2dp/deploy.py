"""P4Runtime Client. Owner: Member 3.

Uses testbed/p4runtime_lib (copied from p4lang/tutorials): connect to
simple_switch_grpc, push P4Info + BMv2 JSON, write table entries.
"""

from pathlib import Path


def deploy(p4info: Path, bmv2_json: Path, entries: list[dict]) -> None:
    raise NotImplementedError
