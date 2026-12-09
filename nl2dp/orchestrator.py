"""Run the K1/K2/K3 generate, compile, verify, and repair experiment.

K1 generates once and compiles for measurement/deployment, without feeding
compiler or verifier feedback back to the model. K2 repairs compiler failures.
K3 repairs compiler failures and verification counterexamples.

Usage: python -m nl2dp.orchestrator --mode K3 dataset/intents/D01.json
"""

import argparse
import csv
import json
import re
import sys
from pathlib import Path

from .compile_gate import CompileResult, compile_p4
from .config import ROOT, load_config
from .contracts import RESULTS_COLUMNS, load_intent, validate_entries, validate_spec
from .deploy import DeployError, deploy
from .spec_agent import generate_spec
from .synthesis_agent import Candidate, synthesize
from .verify_gate import VerifyResult, verify

MODES = ("K1", "K2", "K3")


def _repo_path(path: str | Path) -> Path:
    path = Path(path)
    return path if path.is_absolute() else ROOT / path


def _forwarding_entries(topology_path: str | Path) -> list[dict]:
    topology = json.loads(Path(topology_path).read_text(encoding="utf-8"))
    hosts = topology.get("hosts", {})
    ports: dict[str, int] = {}
    for link in topology.get("links", []):
        if not isinstance(link, list) or len(link) != 2:
            raise ValueError(f"Invalid topology link: {link!r}")
        left, right = link
        if left in hosts:
            host_name, switch_port = left, right
        elif right in hosts:
            host_name, switch_port = right, left
        else:
            continue
        match = re.search(r"-p(\d+)$", switch_port)
        if match is None:
            raise ValueError(f"Cannot determine switch port from {switch_port!r}.")
        ports[host_name] = int(match.group(1))

    entries = []
    for name, host in hosts.items():
        if name not in ports:
            raise ValueError(f"Host {name!r} has no switch link in the topology.")
        address = host.get("ip", "").split("/", 1)[0]
        mac = host.get("mac")
        if not address or not mac:
            raise ValueError(f"Host {name!r} must define an IPv4 address and MAC.")
        entries.append(
            {
                "table": "MyIngress.ipv4_lpm",
                "match": {"hdr.ipv4.dstAddr": [address, 32]},
                "action_name": "MyIngress.ipv4_forward",
                "action_params": {"dstAddr": mac, "port": ports[name]},
            }
        )
    if not entries:
        raise ValueError("The testbed topology contains no hosts.")
    return entries


def _write_json(path: Path, value: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(
        json.dumps(value, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    temporary.replace(path)


def _append_result(path: Path, row: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    has_content = path.is_file() and path.stat().st_size > 0
    if has_content:
        with path.open("r", newline="", encoding="utf-8") as file:
            header = next(csv.reader(file), None)
        if header != RESULTS_COLUMNS:
            raise ValueError(
                f"{path} has an unexpected CSV header; expected {RESULTS_COLUMNS!r}."
            )

    with path.open("a", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=RESULTS_COLUMNS)
        if not has_content:
            writer.writeheader()
        writer.writerow({key: "" if row[key] is None else row[key] for key in RESULTS_COLUMNS})


def run(
    intent_path: str,
    mode: str,
    run_idx: int = 0,
    skip_deploy: bool = False,
) -> dict:
    """Run one intent end-to-end and return a results.csv row
    (columns: nl2dp.contracts.RESULTS_COLUMNS).

    K1 generates once and compiles only to measure the result and obtain
    deployment artifacts; it never feeds compiler output back to the model.
    """
    if mode not in MODES:
        raise ValueError(f"mode must be one of {MODES}, not {mode!r}.")
    if run_idx < 0:
        raise ValueError("run_idx cannot be negative.")

    cfg = load_config()
    orchestrator_cfg = cfg.get("orchestrator", {})
    experiment_cfg = cfg.get("experiment", {})
    max_iter = int(orchestrator_cfg.get("max_iter", 5))
    if max_iter < 1:
        raise ValueError("orchestrator.max_iter must be at least one.")

    intent_file = Path(intent_path)
    if not intent_file.is_absolute():
        intent_file = ROOT / intent_file
    intent = load_intent(intent_file)

    logs_root = _repo_path(experiment_cfg.get("logs_dir", "experiments/logs"))
    runs_root = _repo_path(experiment_cfg.get("runs_dir", "experiments/runs"))
    log_dir = logs_root / intent["id"] / mode / f"run_{run_idx:03d}"
    work_dir = runs_root / intent["id"] / mode / f"run_{run_idx:03d}"
    log_dir.mkdir(parents=True, exist_ok=True)
    work_dir.mkdir(parents=True, exist_ok=True)

    tokens_in = 0
    tokens_out = 0
    if experiment_cfg.get("use_spec_ref", True):
        spec = validate_spec(intent["spec_ref"])
        spec_source = "dataset.spec_ref"
    else:
        spec, spec_tokens_in, spec_tokens_out = generate_spec(
            intent["intent"], log_dir=log_dir / "spec"
        )
        tokens_in += spec_tokens_in
        tokens_out += spec_tokens_out
        spec_source = "spec_agent"

    topology_path = _repo_path(cfg.get("testbed", {}).get(
        "topology", "testbed/topology.json"
    ))
    forwarding = _forwarding_entries(topology_path)
    trace = {
        "intent_id": intent["id"],
        "mode": mode,
        "run": run_idx,
        "spec_source": spec_source,
        "spec": spec,
        "iterations": [],
    }

    previous: Candidate | None = None
    feedback: str | dict | None = None
    compiled = False
    compile_result: CompileResult | None = None
    verified: bool | None = None if mode != "K3" else False
    verify_time_s = 0.0
    iteration_count = 0

    for iteration in range(1, max_iter + 1):
        iteration_count = iteration
        iteration_log = log_dir / f"iteration_{iteration:02d}"
        iteration_work = work_dir / f"iteration_{iteration:02d}"
        candidate = synthesize(
            spec,
            previous=previous,
            feedback=feedback,
            log_dir=iteration_log,
        )
        tokens_in += candidate.tokens_in
        tokens_out += candidate.tokens_out
        all_entries = forwarding + candidate.entries
        validate_entries(all_entries)

        compile_result = compile_p4(candidate.program, iteration_work / "compile")
        compiled = compile_result.ok
        iteration_record = {
            "iteration": iteration,
            "program": candidate.program,
            "entries": candidate.entries,
            "tokens_in": candidate.tokens_in,
            "tokens_out": candidate.tokens_out,
            "compile": {
                "ok": compile_result.ok,
                "error": compile_result.error,
            },
        }
        trace["iterations"].append(iteration_record)

        if not compile_result.ok:
            if mode != "K1" and iteration < max_iter:
                previous = candidate
                feedback = compile_result.error
                iteration_record["feedback_for_next_attempt"] = feedback
                _write_json(log_dir / "run.json", trace)
                continue
            _write_json(log_dir / "run.json", trace)
            break

        if mode != "K3":
            _write_json(log_dir / "run.json", trace)
            break

        if compile_result.p4info_json is None:
            raise RuntimeError("Compile Gate passed without producing JSON P4Info.")
        verify_result: VerifyResult = verify(
            candidate.program,
            all_entries,
            spec,
            compile_result.p4info_json,
            iteration_work / "verify",
            timeout_s=float(cfg.get("verify", {}).get("timeout_s", 120)),
        )
        verify_time_s += verify_result.time_s
        iteration_record["verify"] = {
            "ok": verify_result.ok,
            "time_s": verify_result.time_s,
            "n_tests": verify_result.n_tests,
            "error": verify_result.error,
            "repairable": verify_result.repairable,
            "counterexample": verify_result.counterexample,
        }

        if verify_result.ok:
            verified = True
            _write_json(log_dir / "run.json", trace)
            break
        if verify_result.counterexample is not None:
            verified = False
            if iteration < max_iter:
                previous = candidate
                feedback = verify_result.counterexample
                iteration_record["feedback_for_next_attempt"] = feedback
                _write_json(log_dir / "run.json", trace)
                continue
            _write_json(log_dir / "run.json", trace)
            break
        if verify_result.error:
            verified = False
            if verify_result.repairable and iteration < max_iter:
                # The program or entries can't be verified as written (e.g. undefined
                # behaviour, early exit, wrong header names): ask the model to fix it.
                previous = candidate
                feedback = f"Verification could not certify this candidate: {verify_result.error}"
                iteration_record["feedback_for_next_attempt"] = feedback
                _write_json(log_dir / "run.json", trace)
                continue
            iteration_record["verification_blocked"] = True
            print(
                f"Verification could not complete for {intent['id']} "
                f"(iteration {iteration}): {verify_result.error}",
                file=sys.stderr,
            )
            _write_json(log_dir / "run.json", trace)
            break
        raise RuntimeError("Verification returned neither success, error, nor counterexample.")

    # K3 candidates must pass formal verification before deployment. An
    # unverified candidate is not a functional-test failure; functional tests
    # are skipped because deploying it is unsafe.
    functional_pass: bool | None = None
    if not skip_deploy and not compiled:
        functional_pass = False
        trace["functional_tests"] = {"passed": False, "skipped": "did not compile"}
    elif not skip_deploy and mode == "K3" and verified is not True:
        trace["functional_tests"] = {
            "passed": None,
            "skipped": "K3 verification did not pass",
        }
    elif compiled and compile_result is not None and not skip_deploy:
        if compile_result.p4info is None or compile_result.bmv2_json is None:
            raise RuntimeError("Compile Gate passed without producing deployment artifacts.")
        all_entries = forwarding + candidate.entries
        try:
            deploy(compile_result.p4info, compile_result.bmv2_json, all_entries)
        except DeployError as exc:
            functional_pass = False
            trace["functional_tests"] = {"passed": False, "deploy_error": str(exc)}
        else:
            from experiments.run_tests import run_tests

            functional_pass, packet_results = run_tests(intent)
            trace["functional_tests"] = {
                "passed": functional_pass,
                "packets": packet_results,
            }

    row = {
        "intent_id": intent["id"],
        "level": intent["level"],
        "config": mode,
        "run": run_idx,
        "compiled": compiled,
        "verified": verified,
        "functional_pass": functional_pass,
        "iterations": iteration_count,
        "verify_time_s": round(verify_time_s, 6) if mode == "K3" else None,
        "tokens_in": tokens_in,
        "tokens_out": tokens_out,
    }
    trace["result"] = row
    trace["skip_deploy"] = skip_deploy
    _write_json(log_dir / "run.json", trace)
    result_path = _repo_path(experiment_cfg.get("results_csv", "experiments/results.csv"))
    _append_result(result_path, row)
    return row


def main() -> None:
    default_mode = load_config().get("orchestrator", {}).get("default_mode", "K3")
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("intent", help="path to a dataset/intents/*.json file")
    p.add_argument("--mode", choices=MODES, default=default_mode)
    p.add_argument("--run", type=int, default=0)
    p.add_argument(
        "--skip-deploy",
        action="store_true",
        help="stop after generation/compile/verification without BMv2 functional tests",
    )
    args = p.parse_args()
    print(run(args.intent, args.mode, args.run, skip_deploy=args.skip_deploy))


if __name__ == "__main__":
    main()
