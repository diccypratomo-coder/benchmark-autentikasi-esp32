"""Statistik deskriptif + uji hipotesis (Bab 2.3.3) -> results/processed/"""
import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import numpy as np
import pandas as pd
from scipy import stats

from src.common import load_config, path

METRICS = ["device_ms", "server_ms", "total_ms"]


def cliffs_delta(x, y):
    u = stats.mannwhitneyu(x, y, alternative="two-sided").statistic
    return 2 * u / (len(x) * len(y)) - 1


def magnitude(d):
    d = abs(d)
    return "diabaikan" if d < .147 else "kecil" if d < .33 else "sedang" if d < .474 else "besar"


def boot_median_diff(x, y, n, rng):
    d = [np.median(rng.choice(x, len(x))) - np.median(rng.choice(y, len(y))) for _ in range(n)]
    return [float(np.percentile(d, 2.5)), float(np.percentile(d, 97.5))]


def holm(pvals):
    order = np.argsort(pvals); m = len(pvals); out = np.empty(m); run = 0
    for rank, i in enumerate(order):
        run = max(run, (m - rank) * pvals[i]); out[i] = min(1, run)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--source", choices=["sim", "esp32"], default="sim")
    src = ap.parse_args().source
    P = "" if src == "sim" else "esp32_"          # awalan nama file untuk data ESP32 asli
    cfg = load_config()
    alpha = cfg["analysis"]["alpha"]
    rng = np.random.default_rng(cfg["benchmark"]["seed"])
    raw = pd.read_csv(path("results", "raw", f"{P}handshake_raw.csv"))
    raw["device_ms"], raw["server_ms"], raw["total_ms"] = (raw.device_ns / 1e6, raw.server_ns / 1e6, raw.total_ns / 1e6)
    if "e2e_ns" in raw:
        raw["e2e_ms"] = raw.e2e_ns / 1e6
        METRICS.append("e2e_ms")
    raw = raw[raw.get("ok", 1) == 1] if "ok" in raw else raw
    schemes = [s for s in cfg["schemes"] if s in set(raw.scheme)]

    # ---- ringkasan
    rows = []
    for s in schemes:
        d = raw[raw.scheme == s]
        r = {"scheme": s, "n": len(d)}
        for m in METRICS:
            r[f"{m}_mean"], r[f"{m}_std"] = d[m].mean(), d[m].std()
            r[f"{m}_median"] = d[m].median()
            r[f"{m}_p95"] = d[m].quantile(.95)
        r["handshake_bytes"] = int(d.handshake_bytes.iloc[0])
        r["data_packet_bytes"] = int(d.data_packet_bytes.iloc[0])
        r["data_gen_us_median"] = d.data_gen_ns.median() / 1e3
        r["data_verify_us_median"] = d.data_verify_ns.median() / 1e3
        rows.append(r)
    summ = pd.DataFrame(rows)
    hp = path("results", "raw", "heap_raw.csv")
    if src == "sim" and os.path.exists(hp):
        h = pd.read_csv(hp).groupby("scheme").median(numeric_only=True)
        summ["device_heap_kb"] = summ.scheme.map(h.device_heap_bytes / 1024)
        summ["server_heap_kb"] = summ.scheme.map(h.server_heap_bytes / 1024)
    summ["server_handshake_per_s"] = 1000 / summ["server_ms_median"]
    summ.round(5).to_csv(path("results", "processed", f"{P}summary.csv"), index=False)

    # overhead teramortisasi (byte total per sesi dengan M paket data)
    ov = [{"scheme": r.scheme, "M": M, "total_bytes": r.handshake_bytes + M * r.data_packet_bytes,
           "payload_bytes": M * 6, "bytes_per_message": (r.handshake_bytes + M * r.data_packet_bytes) / M}
          for r in summ.itertuples() for M in cfg["benchmark"]["session_messages"]]
    pd.DataFrame(ov).to_csv(path("results", "processed", f"{P}overhead.csv"), index=False)

    # ---- uji hipotesis
    out = {"alpha": alpha, "normality_shapiro": {}, "pairwise_hmac_vs_ka": {}, "kruskal_wallis": {}, "pairwise_mwu_holm": {}}
    for m in METRICS:
        groups = {s: raw.loc[raw.scheme == s, m].to_numpy() for s in schemes}
        out["normality_shapiro"][m] = {}
        for s, x in groups.items():
            sample = x if len(x) <= 5000 else rng.choice(x, 5000, replace=False)
            p = stats.shapiro(sample).pvalue
            out["normality_shapiro"][m][s] = {"p": float(p), "normal": bool(p > alpha)}
        if {"hmac_auth", "x25519_ka"} <= set(groups):
            a, b = groups["hmac_auth"], groups["x25519_ka"]
            normal = all(out["normality_shapiro"][m][s]["normal"] for s in ("hmac_auth", "x25519_ka"))
            if normal:
                t = stats.ttest_ind(a, b, equal_var=False)
                test, p = "Welch t-test", float(t.pvalue)
            else:
                u = stats.mannwhitneyu(a, b, alternative="two-sided")
                test, p = "Mann-Whitney U", float(u.pvalue)
            dlt = float(cliffs_delta(a, b))
            out["pairwise_hmac_vs_ka"][m] = {
                "test": test, "p": p, "significant": bool(p < alpha),
                "median_hmac_auth": float(np.median(a)), "median_x25519_ka": float(np.median(b)),
                "median_diff_hmac_minus_ka": float(np.median(a) - np.median(b)),
                "median_diff_ci95": boot_median_diff(a, b, cfg["analysis"]["bootstrap_resamples"], rng),
                "cliffs_delta": dlt, "effect_size": magnitude(dlt),
                "ratio_ka_over_hmac": float(np.median(b) / np.median(a)),
            }
        if len(groups) >= 3:
            kw = stats.kruskal(*groups.values())
            out["kruskal_wallis"][m] = {"H": float(kw.statistic), "p": float(kw.pvalue), "significant": bool(kw.pvalue < alpha)}
            names = list(groups); pairs, ps = [], []
            for i in range(len(names)):
                for j in range(i + 1, len(names)):
                    pairs.append(f"{names[i]} vs {names[j]}")
                    ps.append(stats.mannwhitneyu(groups[names[i]], groups[names[j]]).pvalue)
            adj = holm(np.array(ps))
            out["pairwise_mwu_holm"][m] = {p: {"p_raw": float(r), "p_holm": float(a_), "significant": bool(a_ < alpha)}
                                           for p, r, a_ in zip(pairs, ps, adj)}
    with open(path("results", "processed", f"{P}hypothesis_tests.json"), "w") as f:
        json.dump(out, f, indent=2)
    print(summ[["scheme", "n", "device_ms_median", "server_ms_median", "total_ms_median", "handshake_bytes"]].round(4).to_string(index=False))
    print("OK -> results/processed/")


if __name__ == "__main__":
    main()
