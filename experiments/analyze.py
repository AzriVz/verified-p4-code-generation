"""Metrics, tables and figures from results.csv (Bagian 9 rencana kerja). Owner: Member 3.

    python -m experiments.analyze                       # experiments/results.csv
    python -m experiments.analyze path/to/results.csv --out experiments/figures

Writes summary.md (tables) and PNG figures to --out. experiments/analyze.ipynb
calls the same functions.

Metric definitions:
  compile rate         mean(compiled) per config
  verification rate    mean(verified), K3 only
  functional accuracy  mean(functional_pass); a run that did not compile counts
                       as a failure; runs without a value (--skip-deploy) are left out
  iterations           mean over all runs, and over runs with functional_pass
  verify time          mean(verify_time_s), K3 only
  tokens               mean(tokens_in + tokens_out)
"""

from __future__ import annotations

import argparse
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
CONFIGS = ["K1", "K2", "K3"]
LEVELS = ["dasar", "menengah", "lanjut"]
# Categorical slots 1-3 of the dataviz reference palette (validated, light surface).
COLORS = {"K1": "#257de0", "K2": "#f47230", "K3": "#00b894"}
TEXT, TEXT_2, GRID = "#1f1f1f", "#5e5e5e", "#e6e6e6"

_BOOL = {"true": True, "false": False, "1": True, "0": False}


def _to_bool(s: pd.Series) -> pd.Series:
    return s.map(lambda v: _BOOL.get(str(v).strip().lower()) if pd.notna(v) else None).astype("object")


def load_results(path: str | Path = ROOT / "experiments" / "results.csv") -> pd.DataFrame:
    df = pd.read_csv(path, dtype={"intent_id": str, "level": str, "config": str})
    for c in ("compiled", "verified", "functional_pass"):
        df[c] = _to_bool(df[c])
    for c in ("iterations", "verify_time_s", "tokens_in", "tokens_out", "run"):
        df[c] = pd.to_numeric(df[c], errors="coerce")
    df["tokens"] = df["tokens_in"] + df["tokens_out"]
    return df


def _rate(s: pd.Series) -> float:
    s = s.dropna()
    return float(s.astype(bool).mean()) if len(s) else float("nan")


def summary_by_config(df: pd.DataFrame) -> pd.DataFrame:
    rows = []
    for cfg in [c for c in CONFIGS if c in set(df["config"])]:
        d = df[df["config"] == cfg]
        ok = d[d["functional_pass"] == True]  # noqa: E712
        rows.append({
            "config": cfg,
            "runs": len(d),
            "compile_rate": _rate(d["compiled"]),
            "verify_rate": _rate(d["verified"]) if cfg == "K3" else float("nan"),
            "functional_accuracy": _rate(d["functional_pass"]),
            "functional_n": int(d["functional_pass"].notna().sum()),
            "iterations_mean": d["iterations"].mean(),
            "iterations_mean_pass": ok["iterations"].mean(),
            "verify_time_s_mean": d["verify_time_s"].mean() if cfg == "K3" else float("nan"),
            "tokens_mean": d["tokens"].mean(),
        })
    return pd.DataFrame(rows).set_index("config")


def accuracy_by_level(df: pd.DataFrame) -> pd.DataFrame:
    """Functional accuracy, rows = level, columns = config."""
    t = (df.dropna(subset=["functional_pass"])
           .assign(fp=lambda d: d["functional_pass"].astype(bool))
           .pivot_table(index="level", columns="config", values="fp", aggfunc="mean"))
    return t.reindex(index=[lv for lv in LEVELS if lv in t.index],
                     columns=[c for c in CONFIGS if c in t.columns])


def per_intent(df: pd.DataFrame) -> pd.DataFrame:
    """Functional accuracy per intent x config, plus K3 verify time and tokens."""
    acc = (df.dropna(subset=["functional_pass"])
             .assign(fp=lambda d: d["functional_pass"].astype(bool))
             .pivot_table(index="intent_id", columns="config", values="fp", aggfunc="mean"))
    acc = acc.reindex(columns=[c for c in CONFIGS if c in acc.columns]).add_prefix("acc_")
    k3 = df[df["config"] == "K3"].groupby("intent_id")["verify_time_s"].mean().rename("K3_verify_time_s")
    tok = df.groupby("intent_id")["tokens"].mean().rename("tokens_mean")
    return acc.join(k3, how="outer").join(tok, how="outer").sort_index()


def k2_vs_k3_cases(df: pd.DataFrame) -> pd.DataFrame:
    """(intent, run) pairs where K2 fails the functional tests and K3 passes:
    candidates for the "caught by verification" examples in the report."""
    k = df[df["config"].isin(["K2", "K3"])].pivot_table(
        index=["intent_id", "run"], columns="config", values="functional_pass", aggfunc="first")
    if not {"K2", "K3"} <= set(k.columns):
        return pd.DataFrame(columns=["intent_id", "run"])
    hit = k[(k["K2"] == False) & (k["K3"] == True)]  # noqa: E712
    return hit.reset_index()[["intent_id", "run"]]


# --- figures -------------------------------------------------------------------

def _style(ax, title: str, ylabel: str) -> None:
    ax.set_title(title, loc="left", fontsize=12, color=TEXT, pad=12)
    ax.set_ylabel(ylabel, color=TEXT_2)
    for side in ("top", "right", "left"):
        ax.spines[side].set_visible(False)
    ax.spines["bottom"].set_color(GRID)
    ax.tick_params(colors=TEXT_2, length=0)
    ax.yaxis.grid(True, color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)


def _grouped(ax, groups: list[str], series: dict[str, list[float]], fmt) -> None:
    import numpy as np
    n = len(series)
    width = 0.8 / max(n, 1)
    x = np.arange(len(groups))
    for i, (name, vals) in enumerate(series.items()):
        pos = x - 0.4 + width * (i + 0.5)
        bars = ax.bar(pos, vals, width * 0.9, color=COLORS.get(name, "#888888"), label=name)
        for b, v in zip(bars, vals):
            if pd.notna(v):
                ax.annotate(fmt(v), (b.get_x() + b.get_width() / 2, b.get_height()),
                            ha="center", va="bottom", fontsize=8, color=TEXT,
                            xytext=(0, 2), textcoords="offset points")
    ax.set_xticks(x, groups)
    if n > 1:
        ax.legend(frameon=False, loc="upper left", bbox_to_anchor=(1.0, 1.0),
                  fontsize=9, labelcolor=TEXT_2)


def _bars(ax, labels: list[str], vals: list[float], fmt) -> None:
    bars = ax.bar(labels, vals, 0.6, color=[COLORS.get(c, "#888888") for c in labels])
    for b, v in zip(bars, vals):
        if pd.notna(v):
            ax.annotate(fmt(v), (b.get_x() + b.get_width() / 2, b.get_height()),
                        ha="center", va="bottom", fontsize=9, color=TEXT,
                        xytext=(0, 2), textcoords="offset points")


def make_figures(df: pd.DataFrame, outdir: str | Path) -> list[Path]:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    outdir = Path(outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    s = summary_by_config(df)
    cfgs = list(s.index)
    pct = lambda v: f"{v:.0%}"  # noqa: E731
    paths = []

    def save(fig, name):
        p = outdir / name
        fig.tight_layout()
        fig.savefig(p, dpi=200)
        plt.close(fig)
        paths.append(p)

    # 1. Success rates per config
    fig, ax = plt.subplots(figsize=(7, 4))
    metrics = {"Compile rate": "compile_rate", "Verification pass rate": "verify_rate",
               "Akurasi fungsional": "functional_accuracy"}
    _grouped(ax, list(metrics), {c: [s.loc[c, m] for m in metrics.values()] for c in cfgs}, pct)
    ax.set_ylim(0, 1.12)
    ax.yaxis.set_major_formatter(matplotlib.ticker.PercentFormatter(1.0))
    _style(ax, "Tingkat keberhasilan per konfigurasi", "")
    save(fig, "rates_by_config.png")

    # 2. Functional accuracy per level
    lv = accuracy_by_level(df)
    if not lv.empty:
        fig, ax = plt.subplots(figsize=(7, 4))
        _grouped(ax, list(lv.index), {c: list(lv[c]) for c in lv.columns}, pct)
        ax.set_ylim(0, 1.12)
        ax.yaxis.set_major_formatter(matplotlib.ticker.PercentFormatter(1.0))
        _style(ax, "Akurasi fungsional per tingkat kesulitan", "")
        save(fig, "accuracy_by_level.png")

    # 3-4. Cost per config: iterations and tokens (separate charts, separate scales)
    for col, name, title, ylabel, fmt in (
            ("iterations_mean", "iterations_by_config.png", "Rata-rata iterasi per run",
             "iterasi", lambda v: f"{v:.2f}"),
            ("tokens_mean", "tokens_by_config.png", "Rata-rata token LLM per run (input + output)",
             "token", lambda v: f"{v:,.0f}")):
        fig, ax = plt.subplots(figsize=(5, 3.6))
        _bars(ax, cfgs, [s.loc[c, col] for c in cfgs], fmt)
        _style(ax, title, ylabel)
        save(fig, name)

    # 5. K3 verification time per intent
    vt = df[df["config"] == "K3"].groupby("intent_id")["verify_time_s"].mean().dropna()
    if not vt.empty:
        fig, ax = plt.subplots(figsize=(8, 3.6))
        bars = ax.bar(vt.index, vt.values, 0.6, color=COLORS["K3"])
        for b, v in zip(bars, vt.values):
            ax.annotate(f"{v:.1f}", (b.get_x() + b.get_width() / 2, b.get_height()),
                        ha="center", va="bottom", fontsize=8, color=TEXT,
                        xytext=(0, 2), textcoords="offset points")
        ax.tick_params(axis="x", rotation=45)
        _style(ax, "Waktu verifikasi K3 per intent (total per run, rata-rata antar run)",
               "detik")
        save(fig, "verify_time_by_intent.png")
    return paths


def to_markdown(df: pd.DataFrame, index: bool = True) -> str:
    """Markdown table without the optional `tabulate` dependency."""
    d = df.reset_index() if index else df
    def cell(v):
        if isinstance(v, float):
            return "" if pd.isna(v) else f"{v:.3f}"
        return "" if v is None else str(v)
    head = [str(c) for c in d.columns]
    rows = [[cell(v) for v in r] for r in d.itertuples(index=False)]
    return "\n".join(["| " + " | ".join(head) + " |",
                      "|" + "---|" * len(head),
                      *("| " + " | ".join(r) + " |" for r in rows)])


def write_summary(df: pd.DataFrame, path: str | Path) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    s = summary_by_config(df)
    parts = ["# Ringkasan hasil eksperimen", "",
             f"{len(df)} run, {df['intent_id'].nunique()} intent.", "",
             "## Per konfigurasi", "", to_markdown(s), "",
             "## Akurasi fungsional per tingkat", "",
             to_markdown(accuracy_by_level(df)), "",
             "## Per intent", "", to_markdown(per_intent(df)), "",
             "## K2 gagal, K3 lolos (kandidat contoh kasus)", ""]
    cases = k2_vs_k3_cases(df)
    parts.append(to_markdown(cases, index=False) if len(cases) else "Tidak ada.")
    path.write_text("\n".join(parts) + "\n", encoding="utf-8")
    return path


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("results", nargs="?", default=str(ROOT / "experiments" / "results.csv"))
    p.add_argument("--out", default=str(ROOT / "experiments" / "figures"))
    args = p.parse_args()
    df = load_results(args.results)
    if df.empty:
        raise SystemExit(f"{args.results} has no rows yet")
    print(summary_by_config(df).to_string(float_format=lambda v: f"{v:.3f}"))
    out = Path(args.out)
    print(f"\n{write_summary(df, out / 'summary.md')}")
    for f in make_figures(df, out):
        print(f)


if __name__ == "__main__":
    main()
