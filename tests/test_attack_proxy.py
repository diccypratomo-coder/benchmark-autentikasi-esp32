"""Uji proxy penyerang memakai ESP32 tiruan yang mengikuti alur firmware (kode status sama)."""
import os, sys, socket, threading, csv
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest
from src import attackproxy as A
from src import wire
from src.common import load_config
from src.protocols import SCHEMES, Device, Reject

CFG = load_config()
CODE = {"format": 1, "identity": 2, "replay": 3, "bad_tag": 4, "bad_epk": 5}


def _connect(port, scheme):
    s = socket.create_connection(("127.0.0.1", port))
    wire.send_frame(s, wire.T_START, bytes([SCHEMES.index(scheme), 0, 0, 0, 0]))
    assert wire.recv_frame(s)[0] == wire.T_OK
    return s


def fake_esp32(port, scheme, drop_at=()):
    """drop_at: nomor percobaan (urutan handshake) di mana koneksi diputus mendadak setelah M1."""
    s = _connect(port, scheme)
    dev = Device(scheme, CFG["_id_d"], CFG["_id_s"], CFG["_psk"])
    n = 0
    k = 0
    while True:
        wire.send_frame(s, wire.T_SEC_NEXT)
        t, _ = wire.recv_frame(s)
        if t == wire.T_END:
            break
        status = 0
        wire.send_frame(s, wire.T_M1, dev.start())
        k += 1
        if k in drop_at:                      # gangguan jaringan: koneksi mati, ESP32 sambung ulang
            s.close()
            s = _connect(port, scheme)
            continue
        t, m2 = wire.recv_frame(s)
        if t != wire.T_M2:
            status = 6
        else:
            try:
                m3 = dev.on_m2(m2)
            except Reject as exc:
                status = CODE[exc.code]
            else:
                if m3 is not None:
                    wire.send_frame(s, wire.T_M3, m3)
                    if wire.recv_frame(s)[0] != wire.T_OK:
                        status = 7
                if status == 0:
                    wire.send_frame(s, wire.T_DATA, dev.send(25.3))
                    if wire.recv_frame(s)[0] != wire.T_OK:
                        status = 8
        wire.send_frame(s, wire.T_SEC_RESULT, bytes([status, 0]))
        n += 1
    s.close()
    return n


def run(tmp_path, scheme, trials, drop_at=()):
    raw, res = str(tmp_path / "raw.csv"), str(tmp_path / "res.csv")
    lst = wire.make_listener("127.0.0.1", 0)
    port = lst.getsockname()[1]

    def serve():
        conn, _ = lst.accept()
        A.handle_conn(conn, dict(CFG, security={"seed": 7}), trials, raw, res, lambda *_: None, listener=lst)

    th = threading.Thread(target=serve, daemon=True); th.start()
    fake_esp32(port, scheme, drop_at)
    th.join(5); lst.close()
    return {(r["scenario"]): r for r in csv.DictReader(open(res))}


# hasil yang diharapkan = hasil simulasi (src/attacks.py), ditambah replay_m2 dan kontrol
EXPECT = {
    "hmac_auth": {"replay_handshake": "Lolos", "replay_m2": "Lolos", "replay_data": "Lolos", "tampering_handshake": "Lolos",
                  "tampering_data": "Lolos", "mitm": "Lolos", "impersonation": "Lolos",
                  "key_compromise_impersonation": "Rentan", "forward_secrecy": "Rentan"},
    "x25519_ka": {"replay_handshake": "Lolos", "replay_m2": "Lolos", "replay_data": "Lolos", "tampering_handshake": "Lolos",
                  "tampering_data": "Lolos", "mitm": "Lolos", "impersonation": "Lolos",
                  "key_compromise_impersonation": "Rentan", "forward_secrecy": "Lolos"},
    "x25519_anon": {"replay_handshake": "Lolos", "replay_m2": "Lolos", "replay_data": "Lolos", "tampering_handshake": "Lolos",
                    "tampering_data": "Lolos", "mitm": "Rentan", "impersonation": "Rentan",
                    "key_compromise_impersonation": "Rentan", "forward_secrecy": "Lolos"},
}


@pytest.mark.parametrize("scheme", SCHEMES)
def test_proxy_matches_simulation(tmp_path, scheme):
    res = run(tmp_path, scheme, trials=12)
    assert res["control"]["invalid"] == "0" and res["control"]["attack_successes"] == "12"
    for sc, want in EXPECT[scheme].items():
        assert res[sc]["outcome"] == want, (scheme, sc, res[sc])
        assert res[sc]["invalid"] == "0"


def test_reconnect_after_network_drop(tmp_path):
    """Koneksi putus beberapa kali di tengah uji: percobaan yang terganggu diulang, jumlah percobaan sah tetap penuh."""
    res = run(tmp_path, "hmac_auth", trials=6, drop_at=(3, 17, 40))
    for sc, row in res.items():
        assert row["trials"] == "6", (sc, row)               # jumlah percobaan sah tetap 6
    assert sum(int(r["invalid"]) for r in res.values()) == 3  # tiga gangguan tercatat tidak sah
    for sc, want in EXPECT["hmac_auth"].items():
        assert res[sc]["outcome"] == want
