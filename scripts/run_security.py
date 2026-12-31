"""Pengujian keamanan model Dolev-Yao -> results/raw/security_results.csv"""
import argparse
import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pandas as pd

from src.attacks import SCENARIOS
from src.common import load_config, path


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", default="config/experiment.yaml")
    ap.add_argument("--trials", type=int, default=None)
    a = ap.parse_args()
    cfg = load_config(a.config)
    trials = a.trials or cfg["security"]["trials"]
    rnd = random.Random(cfg["security"]["seed"])

    rows = []
    for scheme in cfg["schemes"]:
        for name, (fn, desc) in SCENARIOS.items():
            succ, where = 0, {}
            for _ in range(trials):
                ok, det = fn(cfg, scheme, rnd)
                succ += ok
                where[det] = where.get(det, 0) + 1
            rate = succ / trials
            rows.append({
                "scheme": scheme, "scenario": name, "description": desc,
                "trials": trials, "attack_successes": succ, "attack_success_rate": rate,
                "outcome": "Lolos" if succ == 0 else ("Rentan" if succ == trials else "Sebagian"),
                "detected_at": ";".join(f"{k}:{v}" for k, v in sorted(where.items())),
            })
    df = pd.DataFrame(rows)
    out = path("results", "raw", "security_results.csv")
    df.to_csv(out, index=False)
    print(df.pivot(index="scenario", columns="scheme", values="outcome").to_string())
    print(f"OK -> {out}")


if __name__ == "__main__":
    main()
