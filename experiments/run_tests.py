"""Functional tests on the testbed. Owner: Member 3.

For each packet in an intent's `tests`: send it from the source host with
scapy, sniff on the destination host with a timeout, compare with `expect`.
functional_pass = every packet behaved as expected.

All packets of one intent are sent in one round: one sniffer per destination
host (testbed/packet.py inside `ip netns exec`), then one sender per source
host, then wait testbed.sniff_timeout_s for packets to arrive. A packet that
did not arrive by then counts as dropped. The testbed must be up and the
program deployed (nl2dp.deploy) before calling run_tests. Needs root.

Check a hand-written program by hand (testbed up in another terminal):
    sudo .venv/bin/python -m experiments.run_tests dataset/intents/D05.json
"""

from __future__ import annotations

import json
import queue
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from testbed.network import Host, TestbedError, Topology, host_argv, load_topology  # noqa: E402

READY_TIMEOUT_S = 20.0   # scapy takes a second or two to import in each namespace


def plan(tests: list[dict], topo: Topology) -> list[dict]:
    """Pick sender/receiver hosts and a unique payload token for every test packet.

    The sender is the host whose subnet contains `src` (scapy spoofs `src`);
    if no host owns that subnet, any other host sends it. The receiver is the
    host whose address is `dst`.
    """
    run_id = uuid.uuid4().hex[:8]
    planned = []
    for i, t in enumerate(tests):
        receiver = topo.host_by_ip(t["dst"])
        if receiver is None:
            raise TestbedError(f"test {i}: dst {t['dst']} is not a host in the topology")
        sender = topo.host_in_subnet(t["src"])
        if sender is None or sender is receiver:
            if sender is receiver:
                raise TestbedError(f"test {i}: src {t['src']} and dst {t['dst']} are behind "
                                   f"the same host, so the packet never reaches the switch")
            sender = next(h for h in topo.hosts.values() if h is not receiver)
        if sender.gateway_mac is None:
            raise TestbedError(f"host {sender.name} has no gateway MAC in the topology")
        planned.append({
            "index": i, "test": t, "sender": sender, "receiver": receiver,
            "token": f"nl2dp-{run_id}-{i:02d}",
        })
    return planned


def evaluate(planned: list[dict], seen: set[str]) -> tuple[bool, list[dict]]:
    """Compare what arrived with `expect`. Returns (functional_pass, per-packet results)."""
    results = []
    for p in planned:
        observed = "forward" if p["token"] in seen else "drop"
        results.append({**p["test"], "observed": observed,
                        "pass": observed == p["test"]["expect"],
                        "sender": p["sender"].name, "receiver": p["receiver"].name})
    return all(r["pass"] for r in results), results


def _packet_cmd(host: Host, *args: str) -> list[str]:
    return host_argv(host, [sys.executable, "-m", "testbed.packet", *args])


def _reader(proc: subprocess.Popen, name: str, out: queue.Queue) -> None:
    for line in proc.stdout:
        out.put((name, line.strip()))
    out.put((name, None))


def exchange(planned: list[dict], timeout_s: float) -> set[str]:
    """Send every planned packet and return the tokens that reached their receiver."""
    by_receiver: dict[str, list[dict]] = {}
    by_sender: dict[str, list[dict]] = {}
    for p in planned:
        by_receiver.setdefault(p["receiver"].name, []).append(p)
        by_sender.setdefault(p["sender"].name, []).append(p)

    lines: queue.Queue = queue.Queue()
    sniffers: dict[str, subprocess.Popen] = {}
    seen: set[str] = set()
    try:
        for name, ps in by_receiver.items():
            tokens = ",".join(p["token"] for p in ps)
            proc = subprocess.Popen(
                _packet_cmd(ps[0]["receiver"], "sniff", "--tokens", tokens),
                cwd=ROOT, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, text=True)
            sniffers[name] = proc
            threading.Thread(target=_reader, args=(proc, name, lines), daemon=True).start()

        ready: set[str] = set()
        deadline = time.monotonic() + READY_TIMEOUT_S
        while ready != set(sniffers):
            try:
                name, line = lines.get(timeout=max(0.0, deadline - time.monotonic()))
            except queue.Empty:
                raise TestbedError(f"sniffers not ready after {READY_TIMEOUT_S:g} s: "
                                   f"{sorted(set(sniffers) - ready)}") from None
            if line is None:
                err = sniffers[name].stderr.read()
                raise TestbedError(f"sniffer on {name} exited early: {err.strip()[-500:]}")
            if line == "READY":
                ready.add(name)
            elif line.startswith("SEEN "):
                seen.add(line[5:])

        for name, ps in by_sender.items():
            payload = json.dumps([{
                "src_mac": p["sender"].mac, "dst_mac": p["sender"].gateway_mac,
                "src": p["test"]["src"], "dst": p["test"]["dst"],
                "proto": p["test"]["proto"], "dport": p["test"]["dport"],
                "token": p["token"],
            } for p in ps])
            r = subprocess.run(_packet_cmd(ps[0]["sender"], "send"), cwd=ROOT, input=payload,
                               capture_output=True, text=True, timeout=60)
            if r.returncode != 0:
                raise TestbedError(f"sender on {name} failed: {r.stderr.strip()[-500:]}")

        expected = {p["token"] for p in planned}
        deadline = time.monotonic() + timeout_s
        while seen != expected:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            try:
                _, line = lines.get(timeout=remaining)
            except queue.Empty:
                break
            if line and line.startswith("SEEN "):
                seen.add(line[5:])
    finally:
        for proc in sniffers.values():
            try:
                proc.stdin.close()
                proc.wait(timeout=5)
            except (OSError, subprocess.TimeoutExpired):
                proc.kill()
                proc.wait()
    return seen & {p["token"] for p in planned}


def run_tests(intent: dict, topology: Topology | None = None,
              timeout_s: float | None = None) -> tuple[bool, list[dict]]:
    """Return (functional_pass, per-packet results)."""
    from nl2dp.config import load_config
    tb = load_config().get("testbed", {})
    topo = topology or load_topology(ROOT / tb.get("topology", "testbed/topology.json"))
    timeout_s = float(tb.get("sniff_timeout_s", 2) if timeout_s is None else timeout_s)
    planned = plan(intent["tests"], topo)
    return evaluate(planned, exchange(planned, timeout_s))


def main() -> int:
    import argparse
    from nl2dp.contracts import load_intent
    p = argparse.ArgumentParser(description="Send an intent's test packets through the "
                                            "program that is already on the switch.")
    p.add_argument("intents", nargs="+", help="dataset/intents/*.json")
    args = p.parse_args()
    failed = 0
    for path in args.intents:
        intent = load_intent(path)
        ok, results = run_tests(intent)
        failed += not ok
        print(f"{'PASS' if ok else 'FAIL'}  {intent['id']}")
        for r in results:
            mark = "ok " if r["pass"] else "BAD"
            print(f"  {mark} {r['proto']:4} {r['src']:>12} -> {r['dst']:<10} "
                  f"dport={r['dport']!s:5} expect={r['expect']:7} observed={r['observed']}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
