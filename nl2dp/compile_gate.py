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

from .config import load_config
from .p4tools import run_tool


@dataclass
class CompileResult:
    ok: bool
    bmv2_json: Path | None
    p4info: Path | None          # .txtpb, for deploy
    p4info_json: Path | None     # .json, for verify_gate.verify
    error: str            # truncated stderr, "" when ok


def compile_p4(program: str, workdir: Path) -> CompileResult:
    if not program.strip():
        return CompileResult(False, None, None, None, "P4 program is empty.")

    workdir = Path(workdir)
    workdir.mkdir(parents=True, exist_ok=True)
    source = workdir / "out.p4"
    bmv2_json = workdir / "out.json"
    p4info = workdir / "out.p4info.txtpb"
    p4info_json = workdir / "out.p4info.json"
    source.write_text(program, encoding="utf-8")

    cfg = load_config()
    compile_cfg = cfg.get("compile", {})
    compiler = compile_cfg.get("compiler", "p4c-bm2-ss")
    arch = compile_cfg.get("arch", "v1model")
    timeout_s = float(compile_cfg.get("timeout_s", 120))
    max_error_chars = int(compile_cfg.get("max_error_chars", 2000))
    if timeout_s <= 0:
        raise ValueError("compile.timeout_s must be greater than zero.")
    if max_error_chars < 1:
        raise ValueError("compile.max_error_chars must be greater than zero.")

    result = run_tool(
        compiler,
        [
            "--arch", arch,
            "--p4runtime-files", f"{p4info.name},{p4info_json.name}",
            "-o", bmv2_json.name,
            source.name,
        ],
        workdir,
        timeout_s,
    )

    if result.timed_out:
        error = f"{compiler} timed out after {timeout_s:g} seconds."
        return CompileResult(False, None, None, None, error[:max_error_chars])

    if result.returncode != 0:
        output = "\n".join(part for part in (result.stderr, result.stdout) if part).strip()
        if not output:
            output = f"{compiler} exited with status {result.returncode} and no diagnostic."
        return CompileResult(
            False, None, None, None, output[-max_error_chars:]
        )

    missing = [path.name for path in (bmv2_json, p4info, p4info_json) if not path.is_file()]
    if missing:
        error = (
            f"{compiler} exited successfully but did not produce: {', '.join(missing)}."
        )
        return CompileResult(False, None, None, None, error[:max_error_chars])

    return CompileResult(True, bmv2_json, p4info, p4info_json, "")
