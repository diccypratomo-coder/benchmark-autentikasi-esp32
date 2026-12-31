"""Test vector deterministik (satu JSON per skema) untuk validasi firmware ESP32 (mbedTLS).

Semua nilai acak (N_D, N_S, esk) diganti byte tetap sehingga output bisa dicocokkan
byte-per-byte dengan firmware. Format: hex.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.channel import run_handshake
from src.common import load_config, make_pair, path
from src.protocols import USES_ECDH


class FixedRng:
    """Menghasilkan byte tetap berurutan: dipanggil urut N_D, esk_D, N_S, esk_S (sesuai alur)."""
    def __init__(self, seed_byte):
        self.i = seed_byte
        self.calls = []   # urutan keluaran: [nonce, (esk)]

    def __call__(self, n):
        self.i += 1
        out = bytes([(self.i * 17 + k) % 256 for k in range(n)])
        self.calls.append(out)
        return out


def main():
    cfg = load_config()
    for scheme in cfg["schemes"]:
        dev, srv = make_pair(cfg, scheme)
        rd, rs = FixedRng(0x10), FixedRng(0x80)
        dev.rng, srv.rng = rd, rs
        res = run_handshake(dev, srv)
        ch = res["channel"]
        pkt = dev.send(25.3)
        tv = {
            "scheme": scheme, "psk": cfg["psk_hex"],
            "id_d_ascii": cfg["identities"]["id_d"], "id_s_ascii": cfg["identities"]["id_s"],
            "M1": ch.sent("M1").hex(), "M2": ch.sent("M2").hex(),
            "k_session": dev.k_session.hex(), "k_session_equal_on_server": dev.k_session == srv.k_session,
            "transcript": dev.last_transcript.hex(),
            "n_d": rd.calls[0].hex(), "n_s": rs.calls[0].hex(),
            "esk_d": rd.calls[1].hex() if scheme in USES_ECDH else "00" * 32,
            "esk_s": rs.calls[1].hex() if scheme in USES_ECDH else "00" * 32,
            "data_packet_seq1_temp25.3": pkt.hex(),
        }
        try:
            tv["M3"] = ch.sent("M3").hex()
        except StopIteration:
            tv["M3"] = None
        with open(path("test_vectors", f"{scheme}.json"), "w") as f:
            json.dump(tv, f, indent=2)
        print("OK", scheme)


if __name__ == "__main__":
    main()
