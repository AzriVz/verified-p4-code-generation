"""Compile Gate. Owner: Member 2.

Runs (via nl2dp.p4tools.run_tool, so it works natively or in Docker):
  p4c-bm2-ss --arch v1model --p4runtime-files out.p4info.txtpb,out.p4info.json -o out.json out.p4
.txtpb is for p4runtime_lib (deploy), .json is for the Verification Gate.
(.txt still works but p4c warns it is deprecated.)
Passes when exit code is 0. On failure return stderr, truncated to
config compile.max_error_chars.
"""

from dataclasses import dataclass
from pathlib import Path


@dataclass
class CompileResult:
    ok: bool
    bmv2_json: Path | None
    p4info: Path | None          # .txtpb, for deploy
    p4info_json: Path | None     # .json, for verify_gate.verify
    error: str            # truncated stderr, "" when ok


def compile_p4(program: str, workdir: Path) -> CompileResult:
    raise NotImplementedError
