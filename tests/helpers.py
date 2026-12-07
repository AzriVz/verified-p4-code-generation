"""Test helpers: compile the template, reference entries for a spec."""

from __future__ import annotations

import ipaddress
import json
import shutil
import subprocess
from pathlib import Path

from nl2dp.p4tools import run_tool

ROOT = Path(__file__).resolve().parents[1]
TEMPLATE = (ROOT / "templates" / "base_acl.p4").read_text()


def p4_tools_available() -> bool:
    if shutil.which("p4testgen"):
        return True
    try:
        return subprocess.run(["docker", "info"], capture_output=True, timeout=20).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def compile_p4(program: str, workdir: Path) -> Path:
    """Compile with p4c-bm2-ss; return the JSON P4Info path."""
    workdir.mkdir(parents=True, exist_ok=True)
    (workdir / "prog.p4").write_text(program)
    r = run_tool("p4c-bm2-ss", ["--arch", "v1model", "--p4runtime-files", "prog.p4info.json",
                                "-o", "prog.json", "prog.p4"], workdir, 120)
    assert r.returncode == 0, r.stderr
    return workdir / "prog.p4info.json"


def forwarding_entries() -> list[dict]:
    """ipv4_lpm entries for the testbed topology (one /32 per host)."""
    topo = json.loads((ROOT / "testbed" / "topology.json").read_text())
    ports = {h: int(sw.split("-p")[1]) for h, sw in topo["links"]}
    return [{"table": "MyIngress.ipv4_lpm",
             "match": {"hdr.ipv4.dstAddr": [h["ip"].split("/")[0], 32]},
             "action_name": "MyIngress.ipv4_forward",
             "action_params": {"dstAddr": h["mac"], "port": ports[name]}}
            for name, h in topo["hosts"].items()]


def acl_entries(spec: dict) -> list[dict]:
    """Reference translation of a spec into base_acl.p4 entries."""
    out = []
    for r in spec["rules"]:
        match = {}
        for field, key in (("hdr.ipv4.srcAddr", "src_prefix"), ("hdr.ipv4.dstAddr", "dst_prefix")):
            net = ipaddress.IPv4Network(r[key])
            if net.prefixlen:
                match[field] = [str(net.network_address), str(net.netmask)]
        if r["protocol"] != "any":
            match["hdr.ipv4.protocol"] = [6 if r["protocol"] == "tcp" else 17, 255]
        if r["dst_port"] is not None:
            match["meta.l4_dport"] = [r["dst_port"], 0xFFFF]
        out.append({"table": "MyIngress.acl", "match": match, "priority": r["priority"] + 1,
                    "action_name": "MyIngress.drop" if r["action"] == "deny" else "MyIngress.allow"})
    out.append({"table": "MyIngress.acl", "default_action": True,
                "action_name": "MyIngress.drop" if spec["default_action"] == "deny"
                else "MyIngress.allow"})
    return out
