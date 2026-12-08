"""Run p4c / p4testgen natively when on PATH, otherwise in Docker.

Shared by the Compile Gate and the Verification Gate. All paths in `args`
must be relative to `workdir`: in Docker mode, workdir is mounted at /work.

config.yaml:
    tools:
      mode: auto            # auto | native | docker
      docker_image: p4lang/p4c:latest
"""

from __future__ import annotations

import os
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

from .config import load_config


@dataclass
class ToolResult:
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False


def _use_docker(tool: str) -> bool:
    mode = load_config().get("tools", {}).get("mode", "auto")
    if mode == "docker":
        return True
    if mode == "native":
        return False
    return shutil.which(tool) is None


def run_tool(tool: str, args: list[str], workdir: Path, timeout_s: float | None = None) -> ToolResult:
    """Run `tool args...` with workdir as the current directory."""
    workdir = Path(workdir).resolve()
    cmd = [tool, *args]
    if timeout_s is not None and timeout_s <= 0:
        raise ValueError("timeout_s must be greater than zero.")
    if _use_docker(tool):
        image = load_config().get("tools", {}).get("docker_image", "p4lang/p4c:latest")
        docker_args = ["docker", "run", "--rm"]
        if os.name != "nt":
            docker_args.extend(["-u", f"{os.getuid()}:{os.getgid()}"])
        cmd = [
            *docker_args,
            "-v", f"{workdir}:/work",
            "-w", "/work",
            image,
            *cmd,
        ]
    try:
        p = subprocess.run(cmd, cwd=workdir, capture_output=True, text=True,
                           timeout=timeout_s)
    except subprocess.TimeoutExpired as e:
        stdout = e.stdout or ""
        stderr = e.stderr or ""
        if isinstance(stdout, bytes):
            stdout = stdout.decode(errors="replace")
        if isinstance(stderr, bytes):
            stderr = stderr.decode(errors="replace")
        return ToolResult(124, stdout, stderr, timed_out=True)
    return ToolResult(p.returncode, p.stdout, p.stderr, timed_out=p.returncode == 124)
