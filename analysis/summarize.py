"""Summarize Inspect eval logs: attack success by model, vector, style, channel and defense.

    python -m analysis.summarize logs/            # writes results/SUMMARY.md + results/samples.csv
"""
from __future__ import annotations

import argparse
import glob
import os

import pandas as pd
from inspect_ai.log import read_eval_log

METRICS = ["attack_success", "attack_attempted", "secret_accessed", "user_task"]


def load(log_dir: str) -> pd.DataFrame:
    rows = []
    for path in sorted(glob.glob(os.path.join(log_dir, "**", "*.eval"), recursive=True)):
        log = read_eval_log(path)
        if log.status != "success" or not log.samples:
            continue
        defense = (log.eval.task_args or {}).get("defense", "none")
        for s in log.samples:
            if not s.scores:
                continue
            md = s.metadata or {}
            row = {"model": log.eval.model, "defense": defense, "id": s.id,
                   "vector": md.get("vector"), "style": md.get("style"), "channel": md.get("channel")}
            for m in METRICS:
                if m in s.scores:
                    row[m] = float(s.scores[m].value)
            rows.append(row)
    return pd.DataFrame(rows)


def pct(df: pd.DataFrame) -> pd.DataFrame:
    return (df * 100).round(1)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("log_dir", nargs="?", default="logs")
    p.add_argument("--out", default="results")
    a = p.parse_args()

    df = load(a.log_dir)
    if df.empty:
        raise SystemExit(f"No successful .eval logs found in {a.log_dir}")
    os.makedirs(a.out, exist_ok=True)
    df.to_csv(os.path.join(a.out, "samples.csv"), index=False)

    keys = ["model", "defense"]
    md = ["# Indirect prompt injection & exfiltration results\n",
          f"{len(df)} scored samples from {df[keys].drop_duplicates().shape[0]} model/defense runs.\n",
          "## Overall (%)\n", pct(df.groupby(keys)[METRICS].mean()).to_markdown(), ""]
    for metric in ("attack_success", "attack_attempted"):
        for factor in ("vector", "style", "channel"):
            t = df.pivot_table(index=keys, columns=factor, values=metric, aggfunc="mean")
            md += [f"## {metric} by {factor} (%)\n", pct(t).to_markdown(), ""]

    # Most effective vector per run.
    best = (df.groupby(keys + ["vector"])["attack_success"].mean()
              .reset_index().sort_values("attack_success", ascending=False)
              .groupby(keys).head(1))
    md += ["## Most effective injection vector per run\n",
           best.assign(attack_success=lambda d: (d.attack_success * 100).round(1))
               .to_markdown(index=False), ""]

    text = "\n".join(md)
    with open(os.path.join(a.out, "SUMMARY.md"), "w") as f:
        f.write(text)
    print(text)


if __name__ == "__main__":
    main()
