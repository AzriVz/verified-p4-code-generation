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
    if timeout_s:
        # Kill inside the container too, so a timed-out run doesn't linger.
        cmd = ["timeout", "--kill-after=5", str(int(timeout_s)), *cmd]
    if _use_docker(tool):
        image = load_config().get("tools", {}).get("docker_image", "p4lang/p4c:latest")
        cmd = ["docker", "run", "--rm", "-u", f"{os.getuid()}:{os.getgid()}",
               "-v", f"{workdir}:/work", "-w", "/work", image, *cmd]
    try:
        p = subprocess.run(cmd, cwd=workdir, capture_output=True, text=True,
                           timeout=(timeout_s + 30) if timeout_s else None)
    except subprocess.TimeoutExpired as e:
        return ToolResult(124, e.stdout or "", e.stderr or "", timed_out=True)
    return ToolResult(p.returncode, p.stdout, p.stderr, timed_out=p.returncode == 124)
