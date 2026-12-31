"""Uji end-to-end server TCP memakai klien Python yang meniru urutan frame firmware ESP32."""
import os, sys, socket, struct, threading, csv
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest
from src import wire
from src.common import load_config
from src.protocols import SCHEMES, Device

CFG = load_config()


def fake_esp32(port, scheme, warm, reps):
    s = socket.create_connection(("127.0.0.1", port))
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    wire.send_frame(s, wire.T_START, struct.pack(">BHH", SCHEMES.index(scheme), warm, reps))
    assert wire.recv_frame(s)[0] == wire.T_OK
    dev = Device(scheme, CFG["_id_d"], CFG["_id_s"], CFG["_psk"])
    for rep in range(warm + reps):
        wire.send_frame(s, wire.T_M1, dev.start())
        t, m2 = wire.recv_frame(s)
        assert t == wire.T_M2
        m3 = dev.on_m2(m2)
        if m3 is not None:
            wire.send_frame(s, wire.T_M3, m3)
            assert wire.recv_frame(s)[0] == wire.T_OK
        wire.send_frame(s, wire.T_DATA, dev.send(25.3))
        assert wire.recv_frame(s)[0] == wire.T_OK
        wire.send_frame(s, wire.T_REPORT, wire.REPORT.pack(rep, 100 + rep, 500, 7, 200000, 190000, -55))
    wire.send_frame(s, wire.T_END)
    s.close()


def test_server_logs_all_schemes(tmp_path):
    csv_path = str(tmp_path / "esp32.csv")
    lst = wire.make_listener("127.0.0.1", 0)
    port, stop = lst.getsockname()[1], threading.Event()
    th = threading.Thread(target=wire.serve_forever, args=(lst, CFG, csv_path, stop, lambda *_: None), daemon=True)
    th.start()
    for s in SCHEMES:
        fake_esp32(port, s, warm=2, reps=5)
    import time; time.sleep(0.3)
    stop.set(); th.join(2); lst.close()
    rows = list(csv.DictReader(open(csv_path)))
    assert len(rows) == 15                                  # warm-up tidak tercatat
    assert all(r["ok"] == "1" for r in rows)
    by = {s: [r for r in rows if r["scheme"] == s] for s in SCHEMES}
    assert {s: int(by[s][0]["handshake_bytes"]) for s in SCHEMES} == {"hmac_auth": 112, "x25519_ka": 176, "x25519_anon": 112}
    assert all(int(r["data_packet_bytes"]) == 38 for r in rows)
    assert [int(r["rep"]) for r in by["hmac_auth"]] == [0, 1, 2, 3, 4]
