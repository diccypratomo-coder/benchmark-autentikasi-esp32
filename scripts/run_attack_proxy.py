"""Proxy penyerang Dolev-Yao di MacBook untuk uji keamanan ESP32 asli.

    python scripts/run_attack_proxy.py --port 5051 --trials 200
Lalu di Serial Monitor ESP32:  sec hmac_auth   (lalu sec x25519_ka, sec x25519_anon)
Hasil: results/raw/esp32_security_raw.csv dan results/raw/esp32_security_results.csv
(grafik: python scripts/plot.py --source esp32)
"""
import argparse
import os
import socket
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.attackproxy import aggregate, handle_conn
from src.common import load_config, path
from src.wire import make_listener


def local_ips():
    try:
        return sorted({i[4][0] for i in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET)})
    except OSError:
        return []


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", default="config/experiment.yaml")
    ap.add_argument("--port", type=int, default=5051)
    ap.add_argument("--trials", type=int, default=None, help="percobaan per skenario (default dari config: 200)")
    ap.add_argument("--aggregate-only", action="store_true", help="hanya hitung ulang ringkasan dari file mentah")
    a = ap.parse_args()
    cfg = load_config(a.config)
    raw = path("results", "raw", "esp32_security_raw.csv")
    res = path("results", "raw", "esp32_security_results.csv")
    if a.aggregate_only:
        print(aggregate(raw, res).to_string(index=False))
        return
    trials = a.trials or cfg["security"]["trials"]
    lst = make_listener("0.0.0.0", a.port)
    print(f"Proxy penyerang siap di port {a.port} ({trials} percobaan per skenario).")
    print("Alamat IP komputer ini:", local_ips() or "cek System Settings > Network")
    print("Di Serial Monitor ESP32 ketik:  sec hmac_auth   (lalu sec x25519_ka, sec x25519_anon). Ctrl+C untuk berhenti.")
    try:
        while True:
            conn, addr = lst.accept()
            print(f"[proxy] koneksi dari {addr[0]}")
            handle_conn(conn, cfg, trials, raw, res, listener=lst)
    except KeyboardInterrupt:
        print("\nberhenti.")


if __name__ == "__main__":
    main()
