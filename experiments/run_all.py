"""Run every intent x K1/K2/K3 x N runs and append rows to results.csv. Owner: Member 3.

15 intents x 3 configs x 3 runs = 135 runs. Keep all logs (prompts, outputs,
errors, counterexamples) under experiments/logs/ for later analysis.

nl2dp.orchestrator.run does one run and appends its row to results.csv; this
script loops over the runs, starts the testbed once (unless --skip-deploy or
--external-testbed) and keeps going when a run fails:

  - the LLM output can't be parsed (SynthesisOutputError): the run counts as
    a failure and gets a row with compiled/functional_pass = False;
  - any other error (LLM API down, testbed problem): no row is written, the
    traceback goes to experiments/logs/errors.jsonl, and --resume retries it.

From the repo root, on the testbed machine (root is needed for the testbed):

    sudo .venv/bin/python -m experiments.run_all
    sudo .venv/bin/python -m experiments.run_all --resume          # continue after a crash
    .venv/bin/python -m experiments.run_all --skip-deploy --modes K2,K3 --runs 1 dataset/intents/D05.json
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
import time
import traceback
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from nl2dp import orchestrator  # noqa: E402
from nl2dp.config import load_config  # noqa: E402
from nl2dp.contracts import RESULTS_COLUMNS, load_intent  # noqa: E402
from nl2dp.synthesis_agent import SynthesisOutputError  # noqa: E402

MODES = orchestrator.MODES


def _repo_path(path: str | Path) -> Path:
    path = Path(path)
    return path if path.is_absolute() else ROOT / path


def _modes(text: str) -> list[str]:
    modes = [m.strip().upper() for m in text.split(",") if m.strip()]
    bad = [m for m in modes if m not in MODES]
    if bad or not modes:
        raise argparse.ArgumentTypeError(f"modes must be a comma-separated subset of {MODES}")
    return list(dict.fromkeys(modes))


def done_runs(results_csv: Path) -> set[tuple[str, str, int]]:
    """(intent_id, config, run) already in results.csv."""
    if not results_csv.is_file() or results_csv.stat().st_size == 0:
        return set()
    with results_csv.open(newline="", encoding="utf-8") as f:
        return {(r["intent_id"], r["config"], int(r["run"])) for r in csv.DictReader(f)}


def schedule(intent_paths: list[Path], modes: list[str], runs: int) -> list[tuple[Path, dict, str, int]]:
    """Run-major order (all intents x modes for run 0, then run 1, ...), so a
    partial experiment still covers every intent and mode evenly."""
    intents = [(p, load_intent(p)) for p in intent_paths]
    ids = [i["id"] for _, i in intents]
    dupes = sorted({x for x in ids if ids.count(x) > 1})
    if dupes:
        raise SystemExit(f"duplicate intent ids: {dupes}")
    return [(p, intent, mode, r) for r in range(runs) for p, intent in intents for mode in modes]


def failure_row(intent: dict, mode: str, run: int, skip_deploy: bool) -> dict:
    """Row for a run whose LLM output could not be parsed into a candidate."""
    return {
        "intent_id": intent["id"], "level": intent["level"], "config": mode, "run": run,
        "compiled": False, "verified": False if mode == "K3" else None,
        "functional_pass": None if skip_deploy else False,
        "iterations": None, "verify_time_s": None, "tokens_in": None, "tokens_out": None,
    }


def _log_error(path: Path, intent_id: str, mode: str, run: int, exc: BaseException,
               recorded: bool) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as f:
        f.write(json.dumps({
            "time": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "intent_id": intent_id, "config": mode, "run": run,
            "error": f"{type(exc).__name__}: {exc}", "row_written": recorded,
            "traceback": traceback.format_exc(),
        }, ensure_ascii=False) + "\n")


def run_schedule(jobs, results_csv: Path, errors_log: Path, skip_deploy: bool) -> tuple[int, int]:
    """Run the jobs; return (rows written, runs that errored without a row)."""
    written = errored = 0
    for n, (path, intent, mode, run) in enumerate(jobs, 1):
        tag = f"[{n}/{len(jobs)}] {intent['id']} {mode} run {run}"
        print(f"{tag} ...", flush=True)
        t0 = time.monotonic()
        try:
            row = orchestrator.run(str(path), mode, run, skip_deploy=skip_deploy)
        except KeyboardInterrupt:
            raise
        except SynthesisOutputError as exc:
            orchestrator._append_result(results_csv, failure_row(intent, mode, run, skip_deploy))
            _log_error(errors_log, intent["id"], mode, run, exc, recorded=True)
            written += 1
            print(f"{tag}: unparseable LLM output, recorded as failure ({exc})", flush=True)
            continue
        except Exception as exc:
            _log_error(errors_log, intent["id"], mode, run, exc, recorded=False)
            errored += 1
            print(f"{tag}: ERROR {type(exc).__name__}: {exc} (not recorded; see {errors_log})",
                  flush=True)
            continue
        written += 1
        print(f"{tag}: compiled={row['compiled']} verified={row['verified']} "
              f"functional={row['functional_pass']} iter={row['iterations']} "
              f"({time.monotonic() - t0:.1f} s)", flush=True)
    return written, errored


def main(argv: list[str] | None = None) -> int:
    cfg = load_config()
    exp = cfg.get("experiment", {})
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("intents", nargs="*", help="intent files (default: dataset/intents/*.json)")
    p.add_argument("--modes", type=_modes, default=list(MODES),
                   help="comma-separated, e.g. K2,K3 (default: K1,K2,K3)")
    p.add_argument("--runs", type=int, default=int(exp.get("runs_per_intent", 3)))
    p.add_argument("--resume", action="store_true",
                   help="skip (intent, config, run) already in results.csv")
    p.add_argument("--skip-deploy", action="store_true",
                   help="no testbed: functional_pass stays empty")
    p.add_argument("--external-testbed", action="store_true",
                   help="the testbed is already up (python -m testbed.network up)")
    args = p.parse_args(argv)
    if args.runs < 1:
        p.error("--runs must be at least 1")

    paths = [Path(x) for x in args.intents] or sorted((ROOT / "dataset" / "intents").glob("*.json"))
    if not paths:
        p.error("no intents found in dataset/intents/")
    results_csv = _repo_path(exp.get("results_csv", "experiments/results.csv"))
    errors_log = _repo_path(exp.get("logs_dir", "experiments/logs")) / "errors.jsonl"

    if results_csv.is_file():
        with results_csv.open(newline="", encoding="utf-8") as f:
            header = next(csv.reader(f), None)
        if header is not None and header != RESULTS_COLUMNS:
            p.error(f"{results_csv} has an unexpected header (expected {RESULTS_COLUMNS})")

    jobs = schedule(paths, args.modes, args.runs)
    done = done_runs(results_csv)
    if done and not args.resume:
        p.error(f"{results_csv} already has {len(done)} rows. Use --resume to continue, "
                f"or move the file away to start a new experiment.")
    jobs = [j for j in jobs if (j[1]["id"], j[2], j[3]) not in done]
    print(f"{len(jobs)} runs to do ({len(done)} already in {results_csv.name}); "
          f"model {cfg.get('llm', {}).get('model')}, max_iter "
          f"{cfg.get('orchestrator', {}).get('max_iter')}", flush=True)
    if not jobs:
        return 0

    testbed = None
    if not args.skip_deploy and not args.external_testbed:
        from testbed.network import Testbed, TestbedError
        testbed = Testbed.from_config()
        try:
            testbed.up()
        except TestbedError as e:
            print(f"error: {e}", file=sys.stderr)
            return 1
    try:
        written, errored = run_schedule(jobs, results_csv, errors_log, args.skip_deploy)
    except KeyboardInterrupt:
        print("interrupted; continue later with --resume", file=sys.stderr)
        return 130
    finally:
        if testbed is not None:
            testbed.down()
    print(f"done: {written} rows written, {errored} runs errored (retry with --resume)")
    return 1 if errored else 0


if __name__ == "__main__":
    sys.exit(main())
