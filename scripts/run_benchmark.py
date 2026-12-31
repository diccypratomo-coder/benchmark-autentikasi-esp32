"""Benchmark kinerja: waktu CPU handshake per pihak, ukuran pesan, heap, biaya paket data.

Output: results/raw/handshake_raw.csv, results/raw/heap_raw.csv
Catatan: ini pengukuran di laptop (Python). Angka absolut BUKAN angka ESP32; yang valid
untuk dibandingkan adalah rasio antar-skema. Angka ESP32 diambil nanti dari firmware.
"""
import argparse
import gc
import os
import random
import sys
import time
import tracemalloc

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pandas as pd

from src import crypto as C
from src.channel import SimulatedChannel, run_handshake
from src.common import load_config, make_pair, path
from src.protocols import Reject


def one_rep(cfg, scheme):
    dev, srv = make_pair(cfg, scheme)
    res = run_handshake(dev, srv)
    assert res["ok"], f"handshake gagal pada {scheme}: {res['error']}"
    pc = time.perf_counter_ns
    t = pc(); pkt = dev.send(25.3); t_gen = pc() - t
    t = pc(); srv.receive(pkt); t_ver = pc() - t
    sizes = res["channel"].sizes
    return {
        "scheme": scheme,
        "device_ns": res["device_ns"], "server_ns": res["server_ns"],
        "total_ns": res["device_ns"] + res["server_ns"],
        "bytes_m1": sizes.get("M1", 0), "bytes_m2": sizes.get("M2", 0), "bytes_m3": sizes.get("M3", 0),
        "handshake_bytes": res["bytes"], "data_packet_bytes": len(pkt),
        "data_gen_ns": t_gen, "data_verify_ns": t_ver,
    }


def heap_rep(cfg, scheme):
    """Puncak alokasi heap Python per pihak (tracemalloc). Memori C milik OpenSSL tidak terhitung."""
    dev, srv = make_pair(cfg, scheme)
    peaks = {}
    ch = SimulatedChannel()
    tracemalloc.start()
    tracemalloc.reset_peak()
    base = tracemalloc.get_traced_memory()[0]
    m1 = dev.start(); peaks["device"] = tracemalloc.get_traced_memory()[1] - base
    tracemalloc.reset_peak()
    m2 = srv.on_m1(m1); peaks["server"] = tracemalloc.get_traced_memory()[1] - base
    tracemalloc.reset_peak()
    m3 = dev.on_m2(m2); peaks["device"] = max(peaks["device"], tracemalloc.get_traced_memory()[1] - base)
    tracemalloc.reset_peak()
    if m3 is not None:
        srv.on_m3(m3)
    peaks["server"] = max(peaks["server"], tracemalloc.get_traced_memory()[1] - base)
    tracemalloc.stop()
    return {"scheme": scheme, "device_heap_bytes": peaks["device"], "server_heap_bytes": peaks["server"]}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", default="config/experiment.yaml")
    ap.add_argument("--repetitions", type=int, default=None)
    a = ap.parse_args()
    cfg = load_config(a.config)
    b = cfg["benchmark"]
    reps = a.repetitions or b["repetitions"]
    rnd = random.Random(b["seed"])
    schemes = list(cfg["schemes"])

    # warm-up (tidak dicatat)
    for _ in range(b["warmup"]):
        for s in schemes:
            one_rep(cfg, s)

    rows = []
    gc.collect(); gc.disable()
    try:
        for i in range(reps):
            order = schemes[:]; rnd.shuffle(order)     # urutan acak: hindari bias drift/termal
            for s in order:
                r = one_rep(cfg, s); r["rep"] = i; rows.append(r)
    finally:
        gc.enable()
    df = pd.DataFrame(rows)
    out = path("results", "raw", "handshake_raw.csv")
    df.to_csv(out, index=False)

    heap = [heap_rep(cfg, s) for _ in range(min(reps, b["heap_repetitions"])) for s in schemes]
    pd.DataFrame(heap).to_csv(path("results", "raw", "heap_raw.csv"), index=False)
    print(f"OK: {len(df)} baris handshake -> {out}")


if __name__ == "__main__":
    main()
