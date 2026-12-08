"""Verification Gate. Owner: Member 1.

Checks a compiled P4 program + its table entries against the ACL spec for
EVERY packet, not just sampled ones, and returns a counterexample if one
exists.

How it works:
  1. inject_entries: build a verification-only copy of the program where the
     entries to be installed are `const entries` (and runtime default actions
     are written into the table). Tables that get no entries get an empty
     `const entries = { }`. P4Testgen then treats every table as fixed instead
     of inventing entries of its own.
  2. instrument: append assertions generated from the spec to the end of
     the ingress and egress apply blocks. Ingress: a packet dropped there
     must be one the spec drops. Egress: dropped == spec_says_drop. So drops
     in either control are judged correctly. Only in-scope packets are
     checked: IPv4 to a known host, with protocol TCP/UDP (header present)
     or ICMP.
  3. Run P4Testgen over all paths (--max-tests 0). It forks on each assert,
     so a test whose trace says "ASSERT: false condition" exists exactly when
     some in-scope packet violates the spec. Z3 solves for that packet.
  4. Decode that test's input packet and return it as a counterexample
     (nl2dp/schemas/counterexample.schema.json), named after the first
     property from property_gen it breaks.
  5. If the decision on some path depends on an undefined value (e.g. a table
     key reading hdr.tcp.dstPort of a UDP packet), P4Testgen abandons the
     path or marks it "[Tainted ...]". Those paths are never counted as
     verified or used as counterexamples; the result is an error explaining
     the undefined behaviour.

Requirements on the program (state them in the synthesis prompt):
  - v1model; headers reached as <hdr>.ipv4.{srcAddr,dstAddr,protocol},
    <hdr>.tcp.dstPort, <hdr>.udp.dstPort, where <hdr> is the first parameter
    of the ingress/egress controls. IPv4 options are not parsed.
  - Drop with mark_to_drop (egress_spec = 511), in ingress or egress.
  - No `exit` or `return` in the ingress or egress control (they would skip
    the assertion). Tables must not already declare `entries`.
  - Table keys must not read fields of headers that may be invalid.

P4Testgen workaround: it crashes on `const entries` in lpm tables, so lpm
keys of tables that receive entries become ternary in the verification copy,
with entries ordered longest prefix first (same behaviour).

Not covered: which port a forwarded packet leaves on (the functional test on
BMv2 checks that), header rewriting between ingress and egress (e.g. NAT),
non-IPv4 traffic.
"""

from __future__ import annotations

import ipaddress
import json
import re
import shutil
import time
from dataclasses import dataclass
from pathlib import Path

from .config import ROOT, load_config
from .contracts import ContractError, validate_counterexample, validate_entries
from .p4tools import run_tool
from .property_gen import (
    AmbiguousSpecError,
    Packet,
    expected_outcome,
    first_violation,
    generate_properties,
)

FLIP = {"drop": "forward", "forward": "drop"}
_PROTO_NAMES = {1: "icmp", 6: "tcp", 17: "udp"}


class VerifyInputError(ValueError):
    """The program or entries can't be verified as given (actionable for the LLM)."""


@dataclass
class VerifyResult:
    ok: bool
    counterexample: dict | None   # validated with contracts.validate_counterexample
    time_s: float
    error: str = ""               # set when verification could not run; ok is then False
    n_tests: int = 0              # paths P4Testgen explored
    # Only meaningful with `error`: True when the error is about the candidate
    # (program or entries) and is written so the LLM can fix it, so the
    # orchestrator should send it back as repair feedback. False for problems
    # the LLM can't fix (tool timeout or crash, bad spec, missing P4Info).
    repairable: bool = False


_TOOL_BUG_MARKERS = ("P4Testgen Bug", "Internal error", "Please submit a bug report")


# --- P4Info ------------------------------------------------------------------

def load_p4info(path: str | Path) -> dict:
    """Read the JSON P4Info written by `p4c --p4runtime-files x.p4info.json`."""
    path = Path(path)
    if path.suffix != ".json":
        raise VerifyInputError(f"{path}: the Verification Gate needs the .json P4Info")
    d = json.loads(path.read_text())
    actions = {}
    for a in d.get("actions", []):
        actions[a["preamble"]["name"]] = {
            "id": a["preamble"]["id"],
            "params": [(p["name"], p["bitwidth"]) for p in a.get("params", [])],
        }
    tables = {}
    for t in d.get("tables", []):
        tables[t["preamble"]["name"]] = {
            "match_fields": [(m["name"], m["bitwidth"], m.get("matchType", "EXACT"))
                             for m in t.get("matchFields", [])],
            "action_ids": {r["id"] for r in t.get("actionRefs", [])},
        }
    return {"tables": tables, "actions": actions}


# --- P4 source scanning -------------------------------------------------------

def _mask_comments(src: str) -> str:
    """Same length as src, with comments and string contents blanked out."""
    out = list(src)
    i, n = 0, len(src)
    while i < n:
        if src.startswith("//", i):
            j = src.find("\n", i)
            j = n if j == -1 else j
        elif src.startswith("/*", i):
            j = src.find("*/", i + 2)
            j = n if j == -1 else j + 2
        elif src[i] == '"':
            j = i + 1
            while j < n and src[j] != '"':
                j += 2 if src[j] == "\\" else 1
            j = min(j + 1, n)
        else:
            i += 1
            continue
        for k in range(i, j):
            if out[k] != "\n":
                out[k] = " "
        i = j
    return "".join(out)


def _match_close(masked: str, open_idx: int, open_ch: str = "{", close_ch: str = "}") -> int:
    depth = 0
    for i in range(open_idx, len(masked)):
        if masked[i] == open_ch:
            depth += 1
        elif masked[i] == close_ch:
            depth -= 1
            if depth == 0:
                return i
    raise VerifyInputError(f"unbalanced '{open_ch}{close_ch}' in program")


def _find_control(masked: str, name: str) -> tuple[str, int, int]:
    """(parameter list text, body open brace, body close brace) of a control."""
    m = re.search(rf"\bcontrol\s+{re.escape(name)}\s*(<[^>]*>)?\s*\(", masked)
    if not m:
        raise VerifyInputError(f"control {name} not found")
    p_open = m.end() - 1
    p_close = _match_close(masked, p_open, "(", ")")
    b_open = masked.index("{", p_close)
    return masked[p_open + 1:p_close], b_open, _match_close(masked, b_open)


def _find_table(masked: str, name: str, lo: int, hi: int) -> tuple[int, int]:
    m = re.compile(rf"\btable\s+{re.escape(name)}\s*\{{").search(masked, lo, hi)
    if not m:
        raise VerifyInputError(f"table {name} not found")
    t_open = m.end() - 1
    return t_open, _match_close(masked, t_open)


def _pipeline_names(masked: str) -> tuple[str, str]:
    """(ingress, egress) control names from `V1Switch(...) main;`."""
    m = re.search(r"\bV1Switch\s*\((.*?)\)\s*main\s*;", masked, re.S)
    if not m:
        raise VerifyInputError("no `V1Switch(...) main;` found (v1model required)")
    args, depth, cur = [], 0, ""
    for ch in m.group(1):
        if ch == "," and depth == 0:
            args.append(cur)
            cur = ""
            continue
        depth += ch == "("
        depth -= ch == ")"
        cur += ch
    args.append(cur)
    if len(args) != 6:
        raise VerifyInputError("V1Switch must have 6 arguments")
    names = [re.match(r"\s*(\w+)", a) for a in (args[2], args[3])]
    if not all(names):
        raise VerifyInputError("can't read the ingress/egress controls from V1Switch(...)")
    return names[0].group(1), names[1].group(1)


# --- entries -> const entries ---------------------------------------------------

_IPV4 = re.compile(r"^(\d{1,3}\.){3}\d{1,3}$")
_MAC = re.compile(r"^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$")


def _to_int(v: int | str, bw: int, where: str) -> int:
    if isinstance(v, int):
        x = v
    elif _IPV4.match(v):
        x = int(ipaddress.IPv4Address(v))
    elif _MAC.match(v):
        x = int(v.replace(":", ""), 16)
    elif v.lower().startswith("0x"):
        x = int(v, 16)
    else:
        raise VerifyInputError(f"{where}: can't read value {v!r}")
    if x >= 1 << bw:
        raise VerifyInputError(f"{where}: value {v!r} does not fit in {bw} bits")
    return x


def _lit(x: int, bw: int) -> str:
    return f"{bw}w{x:#x}"


def _key_expr(field: tuple[str, int, str], raw, where: str) -> tuple[str, int]:
    """P4 keyset expression for one match field, plus its prefix length (lpm)."""
    name, bw, kind = field
    where = f"{where} {name}"
    if raw is None:
        if kind == "EXACT":
            raise VerifyInputError(f"{where}: exact field needs a value")
        return "_", 0
    if kind in ("EXACT", "OPTIONAL"):
        if isinstance(raw, list):
            raise VerifyInputError(f"{where}: {kind.lower()} field takes a single value")
        return _lit(_to_int(raw, bw, where), bw), 0
    if not isinstance(raw, list):
        raise VerifyInputError(f"{where}: {kind.lower()} field takes [value, {'prefix_len' if kind == 'LPM' else 'mask' if kind == 'TERNARY' else 'hi'}]")
    a = _to_int(raw[0], bw, where)
    if kind == "RANGE":
        return f"{_lit(a, bw)} .. {_lit(_to_int(raw[1], bw, where), bw)}", 0
    if kind == "LPM":
        plen = raw[1]
        if not isinstance(plen, int) or not 0 <= plen <= bw:
            raise VerifyInputError(f"{where}: bad prefix length {plen!r}")
        mask = ((1 << plen) - 1) << (bw - plen)
    elif kind == "TERNARY":
        mask, plen = _to_int(raw[1], bw, where), 0
    else:
        raise VerifyInputError(f"{where}: unsupported match kind {kind}")
    if a & ~mask:
        raise VerifyInputError(f"{where}: value {raw[0]!r} has bits set outside the mask "
                               f"(P4Runtime rejects this entry)")
    return ("_" if mask == 0 else f"{_lit(a, bw)} &&& {_lit(mask, bw)}"), plen


def _action_call(p4info: dict, table: str, entry: dict, where: str) -> str:
    name = entry["action_name"]
    action = p4info["actions"].get(name)
    if action is None:
        raise VerifyInputError(f"{where}: unknown action {name!r}")
    if action["id"] not in p4info["tables"][table]["action_ids"]:
        raise VerifyInputError(f"{where}: action {name!r} is not allowed in table {table}")
    params = entry.get("action_params") or {}
    unknown = set(params) - {p for p, _ in action["params"]}
    if unknown:
        raise VerifyInputError(f"{where}: unknown parameter(s) {sorted(unknown)} for {name}")
    args = []
    for pname, bw in action["params"]:
        if pname not in params:
            raise VerifyInputError(f"{where}: missing parameter {pname!r} for {name}")
        args.append(_lit(_to_int(params[pname], bw, f"{where} {pname}"), bw))
    return f"{name.rsplit('.', 1)[-1]}({', '.join(args)})"


def _const_entries(p4info: dict, table: str, entries: list[dict]) -> list[str]:
    fields = p4info["tables"][table]["match_fields"]
    names = {f[0] for f in fields}
    needs_priority = any(k in ("TERNARY", "RANGE", "OPTIONAL") for _, _, k in fields)
    rows = []
    for n, (idx, e) in enumerate(entries):
        where = f"entry {idx} ({table})"
        match = e.get("match") or {}
        unknown = set(match) - names
        if unknown:
            raise VerifyInputError(f"{where}: unknown match field(s) {sorted(unknown)}")
        if needs_priority and "priority" not in e:
            raise VerifyInputError(f"{where}: ternary/range tables need a priority")
        keys, plen = [], 0
        for f in fields:
            expr, p = _key_expr(f, match.get(f[0]), where)
            keys.append(expr)
            plen += p
        keyset = keys[0] if len(keys) == 1 else f"({', '.join(keys)})"
        rows.append(((-e.get("priority", 0), -plen, n),
                     f"{keyset} : {_action_call(p4info, table, e, where)};"))
    # P4 const entries: earlier entry = higher priority.
    return [r for _, r in sorted(rows)]


def inject_entries(program: str, p4info: dict, entries: list[dict]) -> str:
    """Verification-only copy of `program` with `entries` as const entries."""
    try:
        validate_entries(entries)
    except ContractError as e:
        raise VerifyInputError(str(e)) from None
    # Every table in the program, not only those that receive entries: a table
    # without const entries is "control-plane programmable" to P4Testgen, which
    # then invents entries for it (e.g. a drop entry in an ACL that only got a
    # default action) and reports violations that can't happen on the switch.
    by_table: dict[str, list[tuple[int, dict]]] = {t: [] for t in p4info["tables"]}
    for i, e in enumerate(entries):
        if e["table"] not in p4info["tables"]:
            raise VerifyInputError(f"entry {i}: unknown table {e['table']!r}")
        by_table[e["table"]].append((i, e))

    masked = _mask_comments(program)
    edits = []
    for table, items in by_table.items():
        ctrl, _, local = table.rpartition(".")
        try:
            lo, hi = (0, len(masked)) if not ctrl else _find_control(masked, ctrl)[1:]
            t_open, t_close = _find_table(masked, local, lo, hi)
        except VerifyInputError:
            if not items:   # e.g. renamed with @name: can't be located, and nothing to install
                continue
            raise
        mbody = masked[t_open + 1:t_close]
        body = program[t_open + 1:t_close]
        km = re.search(r"\bkey\s*=\s*\{", mbody)
        has_entries = re.search(r"\bentries\s*=", mbody)
        if not items:
            # Nothing installed: on the switch only the default action runs.
            # Keyless tables and tables with their own entries are fixed already.
            if has_entries or km is None or not mbody[km.end():_match_close(mbody, km.end() - 1)].strip():
                continue
        elif has_entries:
            raise VerifyInputError(f"table {table} already declares entries, so runtime "
                                   f"entries can't be installed; remove them from the program")

        defaults = [(i, e) for i, e in items if e.get("default_action")]
        normal = [(i, e) for i, e in items if not e.get("default_action")]
        body_edits = []  # (start, end, text) relative to body

        if km:
            k_close = _match_close(mbody, km.end() - 1)
            for lm in re.finditer(r"\blpm\b", mbody[km.end():k_close]):
                s = km.end() + lm.start()
                body_edits.append((s, s + 3, "ternary"))

        if defaults:
            i, e = defaults[-1]
            text = f"default_action = {_action_call(p4info, table, e, f'entry {i} ({table})')};"
            dm = re.search(r"(\bconst\s+)?\bdefault_action\s*=[^;]*;", mbody)
            if dm:
                body_edits.append((dm.start(), dm.end(), text))
            else:
                body_edits.append((len(body), len(body), f"    {text}\n    "))

        if normal:
            rows = "\n".join(f"            {r}" for r in _const_entries(p4info, table, normal))
            body_edits.append((len(body), len(body),
                               f"    const entries = {{\n{rows}\n        }}\n    "))
        else:   # no entries installed: an empty const list keeps P4Testgen from inventing some
            body_edits.append((len(body), len(body), "    const entries = { }\n    "))

        for s, e_, text in sorted(body_edits, key=lambda x: x[0], reverse=True):
            body = body[:s] + text + body[e_:]
        edits.append((t_open + 1, t_close, body))

    for s, e_, text in sorted(edits, reverse=True):
        program = program[:s] + text + program[e_:]
    return program


# --- spec -> assertion ----------------------------------------------------------

def _rule_condition(rule: dict, hdr: str) -> str:
    parts = []
    for field, key in (("srcAddr", "src_prefix"), ("dstAddr", "dst_prefix")):
        net = ipaddress.IPv4Network(rule[key])
        if net.prefixlen:
            parts.append(f"({hdr}.ipv4.{field} & {_lit(int(net.netmask), 32)}) == "
                         f"{_lit(int(net.network_address), 32)}")
    if rule["protocol"] != "any":
        parts.append(f"{hdr}.ipv4.protocol == 8w{6 if rule['protocol'] == 'tcp' else 17}")
    if rule["dst_port"] is not None:
        parts.append(f"nl2dp_l4 && nl2dp_dport == 16w{rule['dst_port']}")
    return " && ".join(parts) or "true"


def spec_assertion(spec: dict, hosts: list[str], hdr: str, std: str, stage: str) -> str:
    """P4 statements asserting that the drop decision matches the spec.

    stage "ingress": a packet dropped by the end of ingress must be one the
    spec drops (it never reaches egress). stage "egress": at the end of
    egress, dropped must equal what the spec says. Together they cover drops
    made in either control.

    Mirrors property_gen.expected_outcome; tests check they agree."""
    rules = sorted(spec["rules"], key=lambda r: -r["priority"])  # stable for ties
    chain = []
    for n, r in enumerate(rules):
        kw = "if" if n == 0 else "} else if"
        chain.append(f"            {kw} ({_rule_condition(r, hdr)}) {{\n"
                     f"                nl2dp_exp_drop = {str(r['action'] == 'deny').lower()};")
    chain_text = ("\n".join(chain) + "\n            }\n") if chain else ""
    dst = " || ".join(f"{hdr}.ipv4.dstAddr == {_lit(int(ipaddress.IPv4Address(h)), 32)}"
                      for h in hosts) or "true"
    default_drop = str(spec["default_action"] == "deny").lower()
    dropped = f"{std}.egress_spec == 9w511"
    check = (f"if ({dropped}) {{ assert(nl2dp_exp_drop); }}" if stage == "ingress"
             else f"assert(({dropped}) == nl2dp_exp_drop);")
    return f"""
        // ---- NL2DP verification instrumentation, {stage} (generated) ----
        if ({hdr}.ipv4.isValid()) {{ if ({dst}) {{
            bool nl2dp_ok = true;
            bool nl2dp_l4 = false;
            bit<16> nl2dp_dport = 0;
            if ({hdr}.ipv4.protocol == 8w6) {{
                if ({hdr}.tcp.isValid()) {{ nl2dp_l4 = true; nl2dp_dport = {hdr}.tcp.dstPort; }} else {{ nl2dp_ok = false; }}
            }} else if ({hdr}.ipv4.protocol == 8w17) {{
                if ({hdr}.udp.isValid()) {{ nl2dp_l4 = true; nl2dp_dport = {hdr}.udp.dstPort; }} else {{ nl2dp_ok = false; }}
            }} else if ({hdr}.ipv4.protocol != 8w1) {{
                nl2dp_ok = false;
            }}
            if (nl2dp_ok) {{
            bool nl2dp_exp_drop = {default_drop};
{chain_text}            {check}
            }}
        }} }}
"""


def _instrument_control(program: str, control: str, stage: str, spec: dict,
                        hosts: list[str]) -> str:
    masked = _mask_comments(program)
    params, c_open, c_close = _find_control(masked, control)
    names = [re.findall(r"\w+", p)[-1] for p in params.split(",") if p.strip()]
    if len(names) != 3:
        raise VerifyInputError(f"{stage} control {control} must have 3 parameters")
    hdr, std = names[0], names[2]

    body = masked[c_open:c_close]
    for kw in ("exit", "return"):
        if re.search(rf"\b{kw}\b", body):
            raise VerifyInputError(f"`{kw}` in {stage} control {control} is not allowed: "
                                   f"it would skip the verification check")
    apply_close = None
    for m in re.finditer(r"\bapply\s*\{", masked[c_open:c_close]):
        start = c_open + m.start()
        depth = masked[c_open:start].count("{") - masked[c_open:start].count("}")
        if depth == 1:
            apply_close = _match_close(masked, c_open + m.end() - 1)
    if apply_close is None:
        raise VerifyInputError(f"apply block of {control} not found")
    code = spec_assertion(spec, hosts, hdr, std, stage)
    return program[:apply_close] + code + "    " + program[apply_close:]


def instrument(program: str, spec: dict, hosts: list[str]) -> str:
    """Append the spec assertions to the end of the ingress and egress apply blocks."""
    ingress, egress = _pipeline_names(_mask_comments(program))
    program = _instrument_control(program, ingress, "ingress", spec, hosts)
    return _instrument_control(program, egress, "egress", spec, hosts)


# --- P4Testgen output -------------------------------------------------------------

def decode_packet(hexstr: str) -> Packet | None:
    """Wire bytes -> {"src","dst","proto","dport"}; None if out of scope.

    Offsets follow the required parser: Ethernet(14) | IPv4(20, no options) | TCP/UDP.
    """
    b = bytes.fromhex(hexstr.replace(" ", ""))
    if len(b) < 34 or b[12:14] != b"\x08\x00":
        return None
    proto = _PROTO_NAMES.get(b[23])
    if proto is None:
        return None
    dport = None
    if proto in ("tcp", "udp"):
        if len(b) < 38:
            return None
        dport = int.from_bytes(b[36:38], "big")
    return {"src": str(ipaddress.IPv4Address(b[26:30])),
            "dst": str(ipaddress.IPv4Address(b[30:34])),
            "proto": proto, "dport": dport}


@dataclass
class _Test:
    path: Path
    packet_hex: str | None
    assert_reached: bool
    assert_failed: bool
    tainted: bool          # a decision on this path used an undefined value


def read_tests(outdir: Path) -> list[_Test]:
    def num(p: Path) -> int:
        m = re.search(r"(\d+)$", p.stem)
        return int(m.group(1)) if m else 0

    tests = []
    for p in sorted(outdir.glob("*.stf"), key=num):
        text = p.read_text()
        m = re.search(r"^packet\s+\d+\s+([0-9A-Fa-f ]+)$", text, re.M)
        tests.append(_Test(p, m.group(1) if m else None,
                           "[ASSERT" in text, "[ASSERT: false condition]" in text,
                           "[Tainted" in text))
    return tests


def default_hosts() -> list[str]:
    topo = load_config().get("verify", {}).get("hosts_from", "testbed/topology.json")
    hosts = json.loads((ROOT / topo).read_text())["hosts"]
    return [h["ip"].split("/")[0] for h in hosts.values()]


def verify(program: str, entries: list[dict], spec: dict, p4info: str | Path,
           workdir: str | Path, hosts: list[str] | None = None,
           timeout_s: float | None = None) -> VerifyResult:
    """Verify `program` + `entries` against `spec`.

    p4info: the .json P4Info from the Compile Gate.
    workdir: scratch directory for this run (verify.p4 and testgen/ go here).
    hosts: destination IPs in scope; default = hosts in the testbed topology.
    """
    t0 = time.monotonic()

    def fail(msg: str, n: int = 0, repairable: bool = True) -> VerifyResult:
        return VerifyResult(False, None, time.monotonic() - t0, error=msg, n_tests=n,
                            repairable=repairable)

    try:
        info = load_p4info(p4info)
    except (VerifyInputError, OSError, ValueError) as e:
        return fail(f"could not read P4Info: {e}", repairable=False)
    try:
        src = instrument(inject_entries(program, info, entries), spec,
                         default_hosts() if hosts is None else hosts)
    except VerifyInputError as e:
        return fail(str(e))

    workdir = Path(workdir)
    workdir.mkdir(parents=True, exist_ok=True)
    (workdir / "verify.p4").write_text(src)
    shutil.rmtree(workdir / "testgen", ignore_errors=True)
    timeout_s = timeout_s or load_config().get("verify", {}).get("timeout_s", 120)
    r = run_tool("p4testgen", ["--target", "bmv2", "--arch", "v1model", "--std", "p4-16",
                               "--max-tests", "0", "--test-backend", "STF",
                               "--out-dir", "testgen", "verify.p4"],
                 workdir, timeout_s)
    if r.timed_out:
        return fail(f"p4testgen timed out after {timeout_s}s", repairable=False)
    if r.returncode != 0:
        log = "\n".join(l for l in (r.stderr + r.stdout).splitlines()
                        if l.strip() and not l.startswith("====="))
        if any(m in log for m in _TOOL_BUG_MARKERS):
            return fail(f"p4testgen crashed on the verification copy (verify.p4):\n"
                        f"{log[-2000:]}", repairable=False)
        return fail("The verifier could not compile its instrumented copy of the program. "
                    "It adds checks at the end of the ingress and egress apply blocks that "
                    "read hdr.ipv4.srcAddr, hdr.ipv4.dstAddr, hdr.ipv4.protocol, "
                    "hdr.tcp.dstPort and hdr.udp.dstPort (hdr = the control's first "
                    "parameter), so these headers and fields must exist with these names. "
                    f"Compiler output:\n{log[-1500:]}")

    tests = read_tests(workdir / "testgen")
    if not tests:
        return fail("p4testgen produced no tests", repairable=False)
    if not any(t.assert_reached for t in tests):
        return fail("No IPv4 packet addressed to a testbed host ever reached the end of the "
                    "ingress apply block, so nothing could be checked. Apply the forwarding "
                    "and ACL tables to IPv4 packets and do not stop processing early.",
                    len(tests))

    props = generate_properties(spec)
    for t in tests:
        if not t.assert_failed or t.tainted:
            continue
        pkt = decode_packet(t.packet_hex or "")
        if pkt is None:
            return fail("A packet violates the spec, but it could not be decoded as "
                        "Ethernet (14 bytes) -> IPv4 (20 bytes, no options) -> TCP/UDP. "
                        "The parser must extract the headers in that layout.", len(tests))
        try:
            expected = expected_outcome(spec, pkt)
        except AmbiguousSpecError as e:
            return fail(f"spec is ambiguous: {e}", len(tests), repairable=False)
        observed = FLIP[expected]
        prop = first_violation(props, pkt, observed)
        cex = {
            "violated_property": f"{prop.name}: {prop.description}" if prop
                                 else "packet decision differs from the spec",
            "packet": pkt,
            "expected": expected,
            "observed": observed,
        }
        validate_counterexample(cex)
        return VerifyResult(False, cex, time.monotonic() - t0, n_tests=len(tests))

    incomplete = _incomplete_paths(r.stdout + r.stderr, sum(t.tainted for t in tests))
    if incomplete:
        return fail(incomplete, len(tests))
    return VerifyResult(True, None, time.monotonic() - t0, n_tests=len(tests))


def _incomplete_paths(log: str, tainted_tests: int) -> str:
    """Explain paths whose outcome is undefined, or "" if every path was checked.

    When a decision depends on an undefined value, typically a field of a
    header that is not valid for that packet (e.g. hdr.tcp.dstPort of a UDP
    packet used as a table key), P4Testgen either abandons the path (no test
    file is written) or marks it "[Tainted ...]" and picks arbitrary values,
    which can produce fake violations. Neither may count as verified, and
    neither is used as a counterexample.
    """
    aborted = len(re.findall(r"Aborting Test", log))
    unimplemented = len(re.findall(r"Path encountered unimplemented feature", log))
    n = max(aborted, unimplemented) + tainted_tests
    if not n:
        return ""
    tables = sorted(set(re.findall(r"Key \S+ of table (\S+) is tainted", log)))
    if tables:
        return (f"{n} path(s) could not be checked: the key of table {', '.join(tables)} "
                f"reads a field of a header that is not valid for some packets (for example "
                f"hdr.tcp.dstPort of a UDP or ICMP packet). That value is undefined, so the "
                f"drop decision is undefined. Copy such fields into metadata in the parser, "
                f"or apply the table only when the header is valid.")
    reasons = sorted({l.strip() for l in log.splitlines()
                      if "Aborting Test" in l or "Unimplemented compiler support" in l})
    return (f"{n} path(s) could not be checked: the program's decision depends on undefined "
            f"values (e.g. fields of headers that are not valid). P4Testgen said:\n"
            + "\n".join(reasons[:5]))
