"""Spec Agent accuracy: LLM-written spec vs the dataset's spec_ref. Owner: Member 1.

For each intent, ask the Spec Agent for a spec N times and check with Z3
(nl2dp.spec_equiv) whether it decides every packet the same way as
spec_ref. Reported separately from K1/K2/K3, which use spec_ref directly so
Spec Agent mistakes don't mix into that comparison.

    python -m experiments.spec_accuracy                 # all intents, runs from config
    python -m experiments.spec_accuracy --runs 1 dataset/intents/D01.json

Output: one row per (intent, run) in experiments/spec_accuracy.csv
    valid       the agent returned a schema-valid spec
    equivalent  that spec decides every packet like spec_ref (empty if not valid)
    difference  a packet decided differently, or why it is not comparable
"""

from __future__ import annotations

import argparse
import csv
import json
from collections import defaultdict
from pathlib import Path

from nl2dp.config import ROOT, load_config
from nl2dp.contracts import load_intent
from nl2dp.spec_agent import SpecGenerationError, generate_spec
from nl2dp.spec_equiv import compare_specs
from nl2dp.verify_gate import default_hosts

COLUMNS = ["intent_id", "level", "run", "valid", "equivalent", "difference",
           "tokens_in", "tokens_out"]


def score_run(intent: dict, run: int, log_dir: Path, hosts: list[str] | None) -> dict:
    row = {"intent_id": intent["id"], "level": intent["level"], "run": run,
           "valid": False, "equivalent": "", "difference": "", "tokens_in": "",
           "tokens_out": ""}
    log_dir.mkdir(parents=True, exist_ok=True)
    try:
        spec, tokens_in, tokens_out = generate_spec(intent["intent"], log_dir=log_dir)
    except SpecGenerationError as e:
        row["difference"] = f"invalid spec: {e}"
        return row
    row.update(valid=True, tokens_in=tokens_in, tokens_out=tokens_out)
    cmp = compare_specs(intent["spec_ref"], spec, hosts)
    row["equivalent"] = cmp.equivalent
    if cmp.ambiguous:
        row["difference"] = f"ambiguous: {cmp.ambiguous}"
    elif not cmp.equivalent:
        row["difference"] = json.dumps({"packet": cmp.packet, "spec_ref": cmp.outcome_a,
                                        "generated": cmp.outcome_b})
    (log_dir / "comparison.json").write_text(
        json.dumps({"spec_ref": intent["spec_ref"], "generated": spec, "result": row},
                   indent=2) + "\n", encoding="utf-8")
    return row


def summarize(rows: list[dict]) -> str:
    by_level: dict[str, list[dict]] = defaultdict(list)
    for r in rows:
        by_level[r["level"]].append(r)
    lines = ["level      runs  valid  equivalent"]
    for level in ("dasar", "menengah", "lanjut"):
        rs = by_level.get(level, [])
        if rs:
            valid = sum(r["valid"] for r in rs)
            equiv = sum(r["equivalent"] is True for r in rs)
            lines.append(f"{level:<9} {len(rs):5}  {valid / len(rs):5.0%}  {equiv / len(rs):10.0%}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> list[dict]:
    cfg = load_config().get("experiment", {})
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("intents", nargs="*", help="intent files (default: dataset/intents/*.json)")
    p.add_argument("--runs", type=int, default=int(cfg.get("runs_per_intent", 3)))
    p.add_argument("--out", default="experiments/spec_accuracy.csv")
    p.add_argument("--hosts-only", action="store_true",
                   help="only compare packets addressed to the testbed hosts")
    args = p.parse_args(argv)

    paths = [Path(x) for x in args.intents] or sorted((ROOT / "dataset" / "intents").glob("*.json"))
    if not paths:
        raise SystemExit("no intents found in dataset/intents/")
    hosts = default_hosts() if args.hosts_only else None
    logs = ROOT / cfg.get("logs_dir", "experiments/logs") / "spec_accuracy"

    rows = []
    for path in paths:
        intent = load_intent(path if path.is_absolute() else ROOT / path)
        for run in range(args.runs):
            row = score_run(intent, run, logs / intent["id"] / f"run_{run:03d}", hosts)
            rows.append(row)
            print(f"{row['intent_id']} run {run}: valid={row['valid']} "
                  f"equivalent={row['equivalent']} {row['difference'][:120]}")

    out = Path(args.out)
    out = out if out.is_absolute() else ROOT / out
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=COLUMNS)
        writer.writeheader()
        writer.writerows(rows)
    print(summarize(rows))
    return rows


if __name__ == "__main__":
    main()
