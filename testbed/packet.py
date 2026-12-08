"""Send or sniff test packets inside one host namespace. Owner: Member 3.

experiments/run_tests.py starts this module through `ip netns exec`:

  send  : read a JSON list of packets on stdin and send each one on eth0.
  sniff : print READY, then "SEEN <token>" for every expected token that
          arrives on eth0, until stdin is closed.

Every test packet carries a unique token in its payload, so a sniffer only
counts the packets it is waiting for.
"""

from __future__ import annotations

import argparse
import json
import sys
import threading


def build(p: dict):
    """p: {src_mac, dst_mac, src, dst, proto, dport, token} -> scapy packet."""
    from scapy.layers.inet import ICMP, IP, TCP, UDP
    from scapy.layers.l2 import Ether
    from scapy.packet import Raw

    l3 = Ether(src=p["src_mac"], dst=p["dst_mac"]) / IP(src=p["src"], dst=p["dst"], ttl=64)
    if p["proto"] == "tcp":
        l4 = TCP(sport=40000, dport=p["dport"], flags="S")
    elif p["proto"] == "udp":
        l4 = UDP(sport=40000, dport=p["dport"])
    elif p["proto"] == "icmp":
        l4 = ICMP(type=8)
    else:
        raise ValueError(f"unsupported proto {p['proto']!r}")
    return l3 / l4 / Raw(load=p["token"].encode())


def send(iface: str) -> None:
    from scapy.sendrecv import sendp
    for p in json.load(sys.stdin):
        sendp(build(p), iface=iface, verbose=False)


def sniff(iface: str, tokens: list[str]) -> None:
    from scapy.packet import Raw
    from scapy.sendrecv import AsyncSniffer

    wanted = {t.encode(): t for t in tokens}
    seen: set[str] = set()
    lock = threading.Lock()

    def on_packet(pkt) -> None:
        if Raw not in pkt:
            return
        load = bytes(pkt[Raw].load)
        for raw, tok in wanted.items():
            if raw in load:
                with lock:
                    if tok not in seen:
                        seen.add(tok)
                        print(f"SEEN {tok}", flush=True)

    sniffer = AsyncSniffer(iface=iface, store=False, prn=on_packet,
                           started_callback=lambda: print("READY", flush=True))
    sniffer.start()
    sys.stdin.read()          # parent closes stdin when it is done waiting
    sniffer.stop()


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("send")
    s.add_argument("--iface", default="eth0")
    r = sub.add_parser("sniff")
    r.add_argument("--iface", default="eth0")
    r.add_argument("--tokens", required=True, help="comma-separated tokens to wait for")
    args = p.parse_args()
    if args.cmd == "send":
        send(args.iface)
    else:
        sniff(args.iface, [t for t in args.tokens.split(",") if t])


if __name__ == "__main__":
    main()
