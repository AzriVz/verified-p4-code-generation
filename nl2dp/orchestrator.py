"""Orchestrator: generate -> verify -> repair loop. Owner: Member 2.

    for iter in 1..MAX_ITER:
        prog, entries = synthesis(spec, feedback)
        if mode == K1: break                 # no feedback at all
        ok, err = compile(prog)
        if not ok: feedback = err; continue
        if mode == K2: break
        res = verify_gate.verify(prog, fwd_entries + entries, spec, p4info_json, workdir)
        if not res.ok: feedback = res.counterexample or res.error; continue
        break
    deploy + run_tests (all modes)
    append one row to results.csv

Usage: python -m nl2dp.orchestrator --mode K3 dataset/intents/D01.json
"""

import argparse

MODES = ("K1", "K2", "K3")


def run(intent_path: str, mode: str, run_idx: int = 0) -> dict:
    """Run one intent end-to-end and return a results.csv row
    (columns: nl2dp.contracts.RESULTS_COLUMNS)."""
    raise NotImplementedError


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("intent", help="path to a dataset/intents/*.json file")
    p.add_argument("--mode", choices=MODES, default="K3")
    p.add_argument("--run", type=int, default=0)
    args = p.parse_args()
    print(run(args.intent, args.mode, args.run))


if __name__ == "__main__":
    main()
