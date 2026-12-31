"""Server TCP di MacBook untuk eksperimen ESP32 asli. Jalankan SEBELUM menyalakan benchmark di ESP32.

    python scripts/run_server.py            # default port 5000
Hasil: results/raw/esp32_handshake_raw.csv  (lalu: python scripts/analyze.py --source esp32)
"""
import argparse
import os
import socket
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.common import load_config, path
from src.wire import make_listener, serve_forever


def local_ips():
    try:
        return sorted({i[4][0] for i in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET)})
    except OSError:
        return []


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", default="config/experiment.yaml")
    ap.add_argument("--port", type=int, default=5000)
    ap.add_argument("--csv", default=None)
    a = ap.parse_args()
    cfg = load_config(a.config)
    csv_path = a.csv or path("results", "raw", "esp32_handshake_raw.csv")
    lst = make_listener("0.0.0.0", a.port)
    print(f"Server siap di port {a.port}. Hasil -> {csv_path}")
    print("Alamat IP komputer ini (pakai yang satu jaringan dengan ESP32):", local_ips() or "cek System Settings > Network")
    print("Tekan Ctrl+C untuk berhenti.")
    try:
        serve_forever(lst, cfg, csv_path)
    except KeyboardInterrupt:
        print("\nberhenti.")


if __name__ == "__main__":
    main()
