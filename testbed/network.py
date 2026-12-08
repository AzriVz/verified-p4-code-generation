"""Testbed network: one BMv2 switch and the hosts in topology.json. Owner: Member 3.

Each host is a Linux network namespace (`nl2dp-h1`, ...) with one interface
`eth0`, connected by a veth pair to switch port N (`s1-ethN`). This is the
same mechanism Mininet uses, without depending on the Mininet Python package
(which is hard to use from a venv). BMv2 `simple_switch_grpc` starts with no
program; nl2dp.deploy pushes one over P4Runtime.

Needs root. From the repo root:

    sudo .venv/bin/python -m testbed.network up      # start, Ctrl+C stops and cleans up
    sudo .venv/bin/python -m testbed.network down    # clean up after a crash

experiments/run_all.py starts and stops the network itself.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NS_PREFIX = "nl2dp-"

_ROUTE = re.compile(r"^route add default gw (\S+)(?: dev \S+)?$")
_ARP = re.compile(r"^arp (?:-i \S+ )?-s (\S+) (\S+)$")


class TestbedError(RuntimeError):
    """The testbed could not be started or used."""

    __test__ = False   # not a pytest test class


@dataclass(frozen=True)
class Host:
    name: str
    ip: str
    network: ipaddress.IPv4Network
    mac: str
    port: int                 # switch port number
    gateway_ip: str | None
    gateway_mac: str | None   # destination MAC for packets the host sends

    @property
    def namespace(self) -> str:
        return NS_PREFIX + self.name

    @property
    def switch_iface(self) -> str:
        return f"s1-eth{self.port}"


@dataclass(frozen=True)
class Topology:
    hosts: dict[str, Host]

    def host_by_ip(self, ip: str) -> Host | None:
        return next((h for h in self.hosts.values() if h.ip == ip), None)

    def host_in_subnet(self, ip: str) -> Host | None:
        addr = ipaddress.IPv4Address(ip)
        return next((h for h in self.hosts.values() if addr in h.network), None)


def load_topology(path: str | Path | None = None) -> Topology:
    """Read topology.json (p4lang/tutorials format, one switch)."""
    path = Path(path) if path is not None else ROOT / "testbed" / "topology.json"
    raw = json.loads(path.read_text(encoding="utf-8"))
    ports: dict[str, int] = {}
    for link in raw.get("links", []):
        a, b = link[0], link[1]
        host, sw = (a, b) if a in raw["hosts"] else (b, a)
        m = re.fullmatch(r"s1-p(\d+)", sw)
        if host not in raw["hosts"] or m is None:
            raise TestbedError(f"{path}: only host-to-s1 links are supported, got {link!r}")
        ports[host] = int(m.group(1))

    hosts = {}
    for name, h in raw["hosts"].items():
        if name not in ports:
            raise TestbedError(f"{path}: host {name} has no link to s1")
        iface = ipaddress.IPv4Interface(h["ip"])
        gw_ip = gw_mac = None
        for cmd in h.get("commands", []):
            if m := _ROUTE.match(cmd.strip()):
                gw_ip = m.group(1)
            elif m := _ARP.match(cmd.strip()):
                gw_mac = m.group(2)
            else:
                raise TestbedError(f"{path}: unsupported host command {cmd!r}")
        hosts[name] = Host(name, str(iface.ip), iface.network, h["mac"].lower(),
                           ports[name], gw_ip, gw_mac.lower() if gw_mac else None)
    return Topology(hosts)


def host_argv(host: Host, argv: list[str]) -> list[str]:
    """Command line that runs argv inside the host's namespace."""
    return ["ip", "netns", "exec", host.namespace, *argv]


def _run(argv: list[str], check: bool = True) -> subprocess.CompletedProcess:
    r = subprocess.run(argv, capture_output=True, text=True)
    if check and r.returncode != 0:
        raise TestbedError(f"{' '.join(argv)} failed: {(r.stderr or r.stdout).strip()}")
    return r


def _require_root() -> None:
    if os.geteuid() != 0:
        raise TestbedError("the testbed needs root: run with sudo "
                           "(e.g. sudo .venv/bin/python -m experiments.run_all)")


def _wait_port(addr: str, timeout_s: float, proc: subprocess.Popen) -> None:
    host, port = addr.rsplit(":", 1)
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise TestbedError(f"simple_switch_grpc exited with status {proc.returncode}")
        try:
            with socket.create_connection((host, int(port)), timeout=0.5):
                return
        except OSError:
            time.sleep(0.2)
    raise TestbedError(f"simple_switch_grpc did not open {addr} within {timeout_s:g} s")


class Testbed:
    """Context manager: build the namespaces + veths, start BMv2, tear down on exit."""

    __test__ = False   # not a pytest test class

    def __init__(self, topology: Topology, grpc_addr: str = "127.0.0.1:50051",
                 device_id: int = 0, switch_bin: str = "simple_switch_grpc",
                 log_dir: str | Path | None = None):
        self.topology = topology
        self.grpc_addr = grpc_addr
        self.device_id = device_id
        self.switch_bin = switch_bin
        self.log_dir = Path(log_dir) if log_dir else ROOT / "experiments" / "logs" / "testbed"
        self.proc: subprocess.Popen | None = None

    @classmethod
    def from_config(cls) -> "Testbed":
        from nl2dp.config import load_config
        tb = load_config().get("testbed", {})
        return cls(load_topology(ROOT / tb.get("topology", "testbed/topology.json")),
                   tb.get("grpc_addr", "127.0.0.1:50051"), int(tb.get("device_id", 0)),
                   tb.get("switch_bin", "simple_switch_grpc"))

    def __enter__(self) -> "Testbed":
        self.up()
        return self

    def __exit__(self, *exc) -> None:
        self.down()

    def up(self) -> None:
        _require_root()
        if shutil.which(self.switch_bin) is None:
            raise TestbedError(f"{self.switch_bin} not found on PATH (install BMv2 with gRPC)")
        self.down()   # leftovers from a crashed run
        for h in self.topology.hosts.values():
            self._add_host(h)

        self.log_dir.mkdir(parents=True, exist_ok=True)
        ports = [arg for h in sorted(self.topology.hosts.values(), key=lambda h: h.port)
                 for arg in ("-i", f"{h.port}@{h.switch_iface}")]
        argv = [self.switch_bin, "--device-id", str(self.device_id), *ports,
                "--log-file", str(self.log_dir / "s1"), "--log-flush", "--no-p4",
                "--", "--grpc-server-addr", self.grpc_addr]
        log = open(self.log_dir / "s1.stdout.log", "w")
        self.proc = subprocess.Popen(argv, stdout=log, stderr=subprocess.STDOUT,
                                     start_new_session=True)
        log.close()
        try:
            _wait_port(self.grpc_addr, 15, self.proc)
        except TestbedError:
            self.down()
            raise

    def _add_host(self, h: Host) -> None:
        ns, peer = h.namespace, f"{h.name}-eth0"
        _run(["ip", "netns", "add", ns])
        _run(["ip", "link", "add", h.switch_iface, "type", "veth", "peer", "name", peer])
        _run(["ip", "link", "set", peer, "netns", ns])
        for cmd in (["link", "set", peer, "name", "eth0"],
                    ["link", "set", "eth0", "address", h.mac],
                    ["addr", "add", f"{h.ip}/{h.network.prefixlen}", "dev", "eth0"],
                    ["link", "set", "lo", "up"],
                    ["link", "set", "eth0", "up"]):
            _run(["ip", "-n", ns, *cmd])
        if h.gateway_ip:
            _run(["ip", "-n", ns, "route", "add", "default", "via", h.gateway_ip, "dev", "eth0"])
        if h.gateway_ip and h.gateway_mac:
            _run(["ip", "-n", ns, "neigh", "replace", h.gateway_ip,
                  "lladdr", h.gateway_mac, "dev", "eth0"])
        _run(["ip", "link", "set", h.switch_iface, "up"])
        # IPv6 router solicitations etc. would only add noise on the switch ports.
        _run(host_argv(h, ["sysctl", "-qw", "net.ipv6.conf.all.disable_ipv6=1"]), check=False)
        _run(["sysctl", "-qw", f"net.ipv6.conf.{h.switch_iface}.disable_ipv6=1"], check=False)

    def down(self) -> None:
        if self.proc is not None and self.proc.poll() is None:
            os.killpg(self.proc.pid, signal.SIGTERM)
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                os.killpg(self.proc.pid, signal.SIGKILL)
                self.proc.wait()
        self.proc = None
        if os.geteuid() != 0:
            return
        # A switch left over from a crashed run (it would hold the gRPC port).
        if _run(["pkill", "-f", rf"{re.escape(self.switch_bin)} .*@s1-eth"], check=False).returncode == 0:
            time.sleep(0.5)
        for h in self.topology.hosts.values():
            _run(["ip", "netns", "del", h.namespace], check=False)   # also removes the veth
            _run(["ip", "link", "del", h.switch_iface], check=False)


def _stop(*_):
    raise KeyboardInterrupt


def main() -> int:
    p = argparse.ArgumentParser(description="Start or clean up the NL2DP testbed.")
    p.add_argument("action", choices=["up", "down"])
    args = p.parse_args()
    tb = Testbed.from_config()
    try:
        if args.action == "down":
            _require_root()
            tb.down()
            return 0
        with tb:
            names = ", ".join(f"{h.name}={h.ip}" for h in tb.topology.hosts.values())
            print(f"testbed up: s1 on {tb.grpc_addr}, hosts {names}. Ctrl+C to stop.",
                  flush=True)
            signal.signal(signal.SIGTERM, _stop)
            while True:
                time.sleep(3600)
    except KeyboardInterrupt:
        pass
    except TestbedError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
