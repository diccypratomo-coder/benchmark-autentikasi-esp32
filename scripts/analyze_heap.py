"""Ringkasan heap per handshake.  python scripts/analyze_heap.py [berkas.csv]
Masukan bawaan: results/raw/esp32_heap_raw.csv (hasil firmware stage3_heap)."""
import sys
import pandas as pd
from scipy import stats

p = sys.argv[1] if len(sys.argv) > 1 else "results/raw/esp32_heap_raw.csv"
d = pd.read_csv(p)
d["puncak"] = d.heap_free_before - d.heap_min_after
order = [s for s in ("hmac_auth", "x25519_ka", "x25519_anon") if s in set(d.scheme)]
g = d.groupby("scheme").puncak
t = pd.DataFrame({"n": g.size(), "median": g.median(), "min": g.min(), "P95": g.quantile(.95), "maks": g.max()}).loc[order]
print("Pemakaian heap puncak per handshake (byte)")
print(t.to_string())
if (d.groupby("scheme").run_id.nunique() > 1).any():
    print("PERINGATAN: ada skema yang diukur lebih dari sekali. Hapus baris run_id yang lama dulu.")
for i in range(len(order)):
    for j in range(i + 1, len(order)):
        a, b = (d[d.scheme == order[k]].puncak for k in (i, j))
        u = stats.mannwhitneyu(a, b)
        print(f"{order[i]} vs {order[j]}: selisih median {a.median() - b.median():.0f} byte, "
              f"Cliff's delta {2 * u.statistic / (len(a) * len(b)) - 1:.3f}, p mentah {u.pvalue:.2g}")
