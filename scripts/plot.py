"""6 grafik untuk Bab 4 -> results/figures/"""
import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

from src.common import load_config, path

COL = {"hmac_auth": "#1f77b4", "x25519_ka": "#d95f02", "x25519_anon": "#7f7f7f"}
plt.rcParams.update({"figure.dpi": 130, "axes.spines.top": False, "axes.spines.right": False, "font.size": 10})


P = ""


def save(fig, name):
    fig.tight_layout(); fig.savefig(path("results", "figures", P + name)); plt.close(fig)


def main():
    global P
    ap = argparse.ArgumentParser()
    ap.add_argument("--source", choices=["sim", "esp32"], default="sim")
    src = ap.parse_args().source
    P = "" if src == "sim" else "esp32_"
    cfg = load_config()
    raw = pd.read_csv(path("results", "raw", f"{P}handshake_raw.csv"))
    summ = pd.read_csv(path("results", "processed", f"{P}summary.csv"))
    ov = pd.read_csv(path("results", "processed", f"{P}overhead.csv"))
    schemes = list(summ.scheme)

    # 1. bar waktu handshake (median, skala log), per pihak
    fig, ax = plt.subplots(figsize=(7, 4)); w = .38; x = np.arange(len(schemes))
    ax.bar(x - w / 2, summ.device_ms_median, w, label="Device", color="#4c72b0")
    ax.bar(x + w / 2, summ.server_ms_median, w, label="Server", color="#dd8452")
    ax.set_yscale("log"); ax.set_xticks(x, schemes); ax.set_ylabel("Waktu CPU median (ms, skala log)")
    ax.set_title("Waktu komputasi handshake per pihak"); ax.legend()
    save(fig, "1_handshake_time_bar.png")

    # 2. boxplot total
    fig, ax = plt.subplots(figsize=(7, 4))
    data = [raw.loc[raw.scheme == s, "total_ns"] / 1e6 for s in schemes]
    bp = ax.boxplot(data, tick_labels=schemes, showfliers=False, patch_artist=True)
    for p, s in zip(bp["boxes"], schemes): p.set_facecolor(COL[s]); p.set_alpha(.6)
    ax.set_yscale("log"); ax.set_ylabel("Total waktu CPU handshake (ms)"); ax.set_title("Sebaran waktu handshake (outlier disembunyikan)")
    save(fig, "2_handshake_time_boxplot.png")

    # 3. overhead per pesan vs jumlah paket data
    fig, ax = plt.subplots(figsize=(7, 4))
    for s in schemes:
        d = ov[ov.scheme == s]; ax.plot(d.M, d.bytes_per_message, marker="o", label=s, color=COL[s])
    ax.set_xscale("log"); ax.set_xlabel("Jumlah paket data per sesi (M)"); ax.set_ylabel("Byte per pesan (teramortisasi)")
    ax.set_title("Overhead komunikasi: biaya handshake teramortisasi"); ax.legend()
    save(fig, "3_overhead_vs_payload.png")

    # 4. heap
    if "device_heap_kb" in summ:
        fig, ax = plt.subplots(figsize=(7, 4)); x = np.arange(len(schemes))
        ax.bar(x - w / 2, summ.device_heap_kb, w, label="Device", color="#4c72b0")
        ax.bar(x + w / 2, summ.server_heap_kb, w, label="Server", color="#dd8452")
        ax.set_xticks(x, schemes); ax.set_ylabel("Puncak heap Python (KB)")
        ax.set_title("Alokasi heap saat handshake (tracemalloc)"); ax.legend()
        save(fig, "4_heap_usage.png")

    # 5. throughput server
    fig, ax = plt.subplots(figsize=(7, 4))
    ax.bar(schemes, summ.server_handshake_per_s, color=[COL[s] for s in schemes])
    ax.set_yscale("log"); ax.set_ylabel("Handshake per detik (1 core, skala log)"); ax.set_title("Kapasitas handshake server")
    save(fig, "5_server_throughput.png")

    # 6. heatmap keamanan
    sp = path("results", "raw", f"{P}security_results.csv")
    if os.path.exists(sp):
        sec = pd.read_csv(sp)
        sec = sec[sec.scenario != "control"]
        cols = [s for s in schemes if s in set(sec.scheme)]
        piv = sec.pivot(index="scenario", columns="scheme", values="attack_success_rate")[cols]
        fig, ax = plt.subplots(figsize=(7, 4.6))
        im = ax.imshow(piv.values, cmap="RdYlGn_r", vmin=0, vmax=1, aspect="auto")
        ax.set_xticks(range(len(cols)), cols); ax.set_yticks(range(len(piv)), piv.index)
        for i in range(piv.shape[0]):
            for j in range(piv.shape[1]):
                v = piv.values[i, j]; ax.text(j, i, "Rentan" if v == 1 else "Lolos" if v == 0 else f"{v:.0%}",
                                              ha="center", va="center", fontsize=9)
        ax.set_title("Matriks keamanan (hijau = serangan gagal)"); fig.colorbar(im, label="Tingkat keberhasilan serangan")
        save(fig, "6_security_matrix_heatmap.png")
    print("OK -> results/figures/")


if __name__ == "__main__":
    main()
