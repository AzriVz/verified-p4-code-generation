"""Compile Gate. Owner: Member 2.

Runs:
  p4c-bm2-ss --arch v1model --p4runtime-files out.p4info.txt -o out.json out.p4
Passes when exit code is 0. On failure return stderr, truncated to
config compile.max_error_chars.
"""

from dataclasses import dataclass
from pathlib import Path


@dataclass
class CompileResult:
    ok: bool
    bmv2_json: Path | None
    p4info: Path | None
    error: str            # truncated stderr, "" when ok


def compile_p4(program: str, workdir: Path) -> CompileResult:
    raise NotImplementedError
