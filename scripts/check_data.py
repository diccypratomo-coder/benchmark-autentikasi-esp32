"""Cek kelengkapan data final ESP32.   python scripts/check_data.py [--jenis kinerja|keamanan|semua]"""
import argparse, os, sys
import pandas as pd
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCHEMES = ["hmac_auth", "x25519_ka", "x25519_anon"]
ok = True

def kinerja(n):
    global ok
    p = os.path.join(ROOT, "results/raw/esp32_handshake_raw.csv")
    if not os.path.exists(p):
        print("KINERJA: berkas belum ada"); ok = False; return
    d = pd.read_csv(p)
    print(f"KINERJA (target {n} handshake per skema):")
    for s in SCHEMES:
        c = int((d["scheme"] == s).sum()) if "scheme" in d else 0
        flag = "OK" if c == n else ("KURANG" if c < n else "BERLEBIH (data lama tercampur?)")
        if c != n: ok = False
        print(f"  {s:12s} {c:5d}  {flag}")

def keamanan(n):
    global ok
    p = os.path.join(ROOT, "results/raw/esp32_security_raw.csv")
    if not os.path.exists(p):
        print("KEAMANAN: berkas belum ada"); ok = False; return
    d = pd.read_csv(p)
    d = d[d["valid"] == 1] if "valid" in d else d
    print(f"KEAMANAN (target {n} percobaan sah per skenario):")
    for s in SCHEMES:
        sub = d[d["scheme"] == s]
        if sub.empty:
            print(f"  {s}: belum ada data"); ok = False; continue
        cnt = sub.groupby("scenario").size()
        bad = cnt[cnt != n]
        print(f"  {s:12s} {len(cnt)} skenario, " + ("semua lengkap" if bad.empty else "tidak lengkap: " + ", ".join(f"{k}={v}" for k, v in bad.items())))
        if len(cnt) < 10 or not bad.empty: ok = False

ap = argparse.ArgumentParser()
ap.add_argument("--jenis", default="semua")
ap.add_argument("--n-kinerja", type=int, default=1000)
ap.add_argument("--n-keamanan", type=int, default=200)
a = ap.parse_args()
if a.jenis in ("kinerja", "semua"): kinerja(a.n_kinerja)
if a.jenis in ("keamanan", "semua"): keamanan(a.n_keamanan)
print("\nHASIL: " + ("LENGKAP" if ok else "BELUM LENGKAP"))
