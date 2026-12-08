"""P4Runtime Client. Owner: Member 3.

Uses testbed/p4runtime_lib (copied from p4lang/tutorials): connect to
simple_switch_grpc, push P4Info + BMv2 JSON, write table entries.

Entries use the format in nl2dp/schemas/entries.schema.json. Before they are
sent, every value is turned into an integer (p4runtime_lib cannot encode
"0x..." strings) and "don't care" fields (ternary mask 0, lpm prefix 0, full
range) are left out, as P4Runtime requires. Nothing else is changed: an entry
that P4Runtime rejects (e.g. value bits outside the mask, missing priority)
makes deploy fail, the same way a real controller would.
"""

from __future__ import annotations

import ipaddress
import re
import sys
from pathlib import Path

from .config import ROOT, load_config


class DeployError(RuntimeError):
    """The program or an entry could not be installed on the switch."""


_IPV4 = re.compile(r"^(\d{1,3}\.){3}\d{1,3}$")
_MAC = re.compile(r"^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$")


def to_int(value: int | str, bitwidth: int, where: str) -> int:
    """Integer, IPv4, MAC or 0x-hex value -> int that fits in bitwidth."""
    if isinstance(value, bool):
        raise DeployError(f"{where}: boolean {value!r} is not a valid value")
    if isinstance(value, int):
        x = value
    elif isinstance(value, str) and _IPV4.match(value):
        try:
            x = int(ipaddress.IPv4Address(value))
        except ValueError as e:
            raise DeployError(f"{where}: {e}") from None
    elif isinstance(value, str) and _MAC.match(value):
        x = int(value.replace(":", ""), 16)
    elif isinstance(value, str) and value.lower().startswith("0x"):
        try:
            x = int(value, 16)
        except ValueError:
            raise DeployError(f"{where}: can't read value {value!r}") from None
    else:
        raise DeployError(f"{where}: can't read value {value!r}")
    if not 0 <= x < 1 << bitwidth:
        raise DeployError(f"{where}: value {value!r} does not fit in {bitwidth} bits")
    return x


def _check_masked(value: int, mask: int, raw, where: str) -> None:
    # Same rule as verify_gate: P4Runtime rejects these, so fail with a clear message.
    if value & ~mask:
        raise DeployError(f"{where}: value {raw[0]!r} has bits set outside the mask/prefix "
                          f"{raw[1]!r} (P4Runtime rejects this entry)")


def _match_kinds() -> dict[int, str]:
    from p4.config.v1 import p4info_pb2
    mf = p4info_pb2.MatchField
    return {mf.EXACT: "exact", mf.LPM: "lpm", mf.TERNARY: "ternary",
            mf.RANGE: "range", mf.OPTIONAL: "optional"}


def normalize_entry(helper, entry: dict, where: str) -> dict:
    """Return buildTableEntry kwargs for one entry, with integer values."""
    table = entry["table"]
    try:
        helper.get_tables_id(table)
    except AttributeError:
        raise DeployError(f"{where}: unknown table {table!r}") from None

    kinds = _match_kinds()
    match = {}
    for name, raw in (entry.get("match") or {}).items():
        try:
            mf = helper.get_match_field(table, name)
        except AttributeError:
            raise DeployError(f"{where}: table {table} has no match field {name!r}") from None
        kind, bw, w = kinds.get(mf.match_type), mf.bitwidth, f"{where} {name}"
        pair = isinstance(raw, list)
        if kind == "exact":
            if pair:
                raise DeployError(f"{w}: exact field takes a single value")
            match[name] = to_int(raw, bw, w)
        elif kind in ("lpm", "ternary", "range"):
            if not pair:
                raise DeployError(f"{w}: {kind} field takes a [value, "
                                  f"{ {'lpm': 'prefix_len', 'ternary': 'mask', 'range': 'hi'}[kind] }] pair")
            a = to_int(raw[0], bw, w)
            if kind == "lpm":
                plen = raw[1]
                if isinstance(plen, bool) or not isinstance(plen, int) or not 0 <= plen <= bw:
                    raise DeployError(f"{w}: bad prefix length {plen!r}")
                _check_masked(a, ((1 << plen) - 1) << (bw - plen), raw, w)
                if plen:
                    match[name] = (a, plen)
            elif kind == "ternary":
                mask = to_int(raw[1], bw, w)
                _check_masked(a, mask, raw, w)
                if mask:
                    match[name] = (a, mask)
            else:
                hi = to_int(raw[1], bw, w)
                if (a, hi) != (0, (1 << bw) - 1):
                    match[name] = (a, hi)
        else:
            raise DeployError(f"{w}: match kind {kind or mf.match_type} is not supported")

    action = entry["action_name"]
    try:
        helper.get_actions_id(action)
    except AttributeError:
        raise DeployError(f"{where}: unknown action {action!r}") from None
    params = {}
    for pname, value in (entry.get("action_params") or {}).items():
        try:
            bw = helper.get_action_param(action, pname).bitwidth
        except (AttributeError, UnboundLocalError):
            raise DeployError(f"{where}: action {action} has no parameter {pname!r}") from None
        params[pname] = to_int(value, bw, f"{where} {pname}")

    kwargs = {"table_name": table, "action_name": action, "action_params": params or None}
    if entry.get("default_action"):
        kwargs["default_action"] = True
    else:
        kwargs["match_fields"] = match or None
        kwargs["priority"] = entry.get("priority")
    return kwargs


def _grpc_error_text(err) -> str:
    from testbed.p4runtime_lib.error_utils import parseGrpcErrorBinaryDetails
    text = f"{err.code().name}: {err.details()}"
    try:
        details = parseGrpcErrorBinaryDetails(err) or []
    except Exception:   # malformed error details: keep the top-level message
        details = []
    for _, p4_error in details:
        text += f"; {p4_error.message}"
    return text


def deploy(p4info: Path, bmv2_json: Path, entries: list[dict],
           address: str | None = None, device_id: int | None = None,
           timeout_s: float = 10.0) -> None:
    """Install the program and its entries on the running simple_switch_grpc.

    Raises DeployError when the switch is unreachable or rejects the program
    or an entry. SetForwardingPipelineConfig replaces the previous program and
    clears all tables, so every call starts from an empty switch.
    """
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    import grpc
    from testbed.p4runtime_lib import bmv2, helper as p4helper

    tb = load_config().get("testbed", {})
    address = address or tb.get("grpc_addr", "127.0.0.1:50051")
    device_id = int(tb.get("device_id", 0) if device_id is None else device_id)

    try:
        info = p4helper.P4InfoHelper(str(p4info))
    except Exception as e:
        raise DeployError(f"can't read P4Info {p4info}: {e}") from e
    built = []
    for i, entry in enumerate(entries):
        kwargs = normalize_entry(info, entry, f"entry {i} ({entry.get('table')})")
        try:
            built.append(info.buildTableEntry(**kwargs))
        except Exception as e:   # p4runtime_lib raises plain Exception / AssertionError
            raise DeployError(f"entry {i} ({entry.get('table')}): {e}") from e

    # Probe first: SwitchConnection opens its stream immediately, and its
    # background thread dies with a traceback if nothing is listening.
    probe = grpc.insecure_channel(address)
    try:
        grpc.channel_ready_future(probe).result(timeout=timeout_s)
    except grpc.FutureTimeoutError:
        raise DeployError(f"switch at {address} is not reachable (is the testbed up?)") from None
    finally:
        probe.close()

    sw = bmv2.Bmv2SwitchConnection(name="s1", address=address, device_id=device_id)
    try:
        sw.requests_stream.put(_arbitration_request(device_id))
        try:
            reply = sw.dispatcher.arbitration_queue.get(timeout=timeout_s)
        except Exception:
            raise DeployError(f"no arbitration reply from {address}") from None
        if reply.status.code != 0:   # another controller is primary
            raise DeployError(f"switch refused primary arbitration: {reply.status.message}")
        try:
            sw.SetForwardingPipelineConfig(p4info=info.p4info,
                                           bmv2_json_file_path=str(bmv2_json))
        except grpc.RpcError as e:
            raise DeployError(f"SetForwardingPipelineConfig failed: {_grpc_error_text(e)}") from e
        for i, (entry, te) in enumerate(zip(entries, built)):
            try:
                sw.WriteTableEntry(te)
            except grpc.RpcError as e:
                raise DeployError(f"entry {i} ({entry['table']}, {entry['action_name']}) "
                                  f"rejected: {_grpc_error_text(e)}") from e
    finally:
        sw.shutdown()                       # half-closes the stream; the switch then ends it
        sw.dispatcher.thread.join(timeout=2)
        sw.channel.close()
        from testbed.p4runtime_lib import switch
        if sw in switch.connections:
            switch.connections.remove(sw)


def _arbitration_request(device_id: int):
    """Same request as SwitchConnection.MasterArbitrationUpdate, which waits forever."""
    from p4.v1 import p4runtime_pb2
    req = p4runtime_pb2.StreamMessageRequest()
    req.arbitration.device_id = device_id
    req.arbitration.election_id.high = 0
    req.arbitration.election_id.low = 1
    return req
