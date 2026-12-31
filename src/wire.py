"""Protokol kawat (wire) antara ESP32 dan server Python lewat TCP + server pencatat hasil.

Bingkai (frame): [tipe:1][panjang:2 big-endian][payload]. Isi M1/M2/M3/DATA = byte persis seperti
di src/protocols.py. Frame header (3 byte) TIDAK dihitung sebagai byte handshake.

  ESP32 -> server : START(skema:1, warmup:2, reps:2) | M1 | M3 | DATA | REPORT | END
  server -> ESP32 : OK | ERR(kode:1) | M2
REPORT (24 byte, big-endian): rep:u16, cpu_us:u32, e2e_us:u32, data_gen_us:u32, heap_free:u32,
                              heap_min:u32, rssi:i16
Waktu CPU server = hanya waktu komputasi protokol (on_m1 + on_m3), tanpa I/O socket.
"""
import csv
import os
import socket
import struct
import threading
import time

from .protocols import SCHEMES, Reject, Server

T_START, T_M1, T_M2, T_M3, T_DATA, T_REPORT, T_END = 1, 2, 3, 4, 5, 6, 7
T_SEC_NEXT, T_SEC_RESULT = 8, 9            # hanya untuk mode uji keamanan (proxy penyerang)
T_OK, T_ERR = 0x80, 0x81
ERR_CODES = {"format": 1, "identity": 2, "replay": 3, "bad_epk": 4, "bad_tag": 5, "seq": 6}
REPORT = struct.Struct(">HIIIIIh")
CSV_COLS = ["run_id", "scheme", "rep", "device_ns", "server_ns", "total_ns", "e2e_ns", "handshake_bytes",
            "data_packet_bytes", "data_gen_ns", "data_verify_ns", "rssi", "heap_free_before", "heap_min_after", "ok"]


def recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("koneksi ditutup")
        buf += chunk
    return buf


def recv_frame(sock):
    t, n = struct.unpack(">BH", recv_exact(sock, 3))
    return t, (recv_exact(sock, n) if n else b"")


def send_frame(sock, t, payload=b""):
    sock.sendall(struct.pack(">BH", t, len(payload)) + payload)   # satu sendall = satu segmen kecil


def _new_acc():
    return {"srv_ns": 0, "bytes": 0, "verify_ns": 0, "data_ok": False, "pkt_len": 0}


def handle_conn(conn, cfg, csv_path, log=print):
    conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    srv, scheme, warm, run_id, acc, logged = None, None, 0, 0, _new_acc(), 0
    new_file = not os.path.exists(csv_path)
    os.makedirs(os.path.dirname(csv_path), exist_ok=True)
    f = open(csv_path, "a", newline="")
    w = csv.DictWriter(f, CSV_COLS)
    if new_file:
        w.writeheader()
    pc = time.perf_counter_ns
    try:
        while True:
            try:
                t, p = recv_frame(conn)
            except (ConnectionError, OSError):
                break
            try:
                if t == T_START:
                    sid, warm, reps = struct.unpack(">BHH", p)
                    scheme = SCHEMES[sid]
                    srv = Server(scheme, cfg["_id_s"], {cfg["_id_d"]}, cfg["_psk"])
                    run_id, acc, logged = int(time.time()), _new_acc(), 0
                    log(f"[server] mulai: {scheme}, warm-up={warm}, reps={reps}")
                    send_frame(conn, T_OK)
                elif t == T_M1:
                    acc = _new_acc()
                    t0 = pc()
                    m2 = srv.on_m1(p)
                    acc["srv_ns"] += pc() - t0
                    acc["bytes"] += len(p) + len(m2)
                    send_frame(conn, T_M2, m2)
                elif t == T_M3:
                    t0 = pc()
                    srv.on_m3(p)
                    acc["srv_ns"] += pc() - t0
                    acc["bytes"] += len(p)
                    send_frame(conn, T_OK)
                elif t == T_DATA:
                    t0 = pc()
                    srv.receive(p)
                    acc["verify_ns"] = pc() - t0
                    acc["data_ok"], acc["pkt_len"] = True, len(p)
                    send_frame(conn, T_OK)
                elif t == T_REPORT:
                    rep, cpu_us, e2e_us, gen_us, hfree, hmin, rssi = REPORT.unpack(p)
                    if rep >= warm:                       # warm-up tidak dicatat
                        w.writerow({
                            "run_id": run_id, "scheme": scheme, "rep": rep - warm,
                            "device_ns": cpu_us * 1000, "server_ns": acc["srv_ns"],
                            "total_ns": cpu_us * 1000 + acc["srv_ns"], "e2e_ns": e2e_us * 1000,
                            "handshake_bytes": acc["bytes"], "data_packet_bytes": acc["pkt_len"],
                            "data_gen_ns": gen_us * 1000, "data_verify_ns": acc["verify_ns"],
                            "rssi": rssi, "heap_free_before": hfree, "heap_min_after": hmin,
                            "ok": int(srv.complete and acc["data_ok"])})
                        f.flush()
                        logged += 1
                        if logged % 50 == 0:
                            log(f"[server] {scheme}: {logged} rep tercatat")
                elif t == T_END:
                    log(f"[server] selesai: {scheme}, {logged} rep tercatat")
                    break
            except Reject as exc:
                log(f"[server] REJECT {scheme}: {exc}")
                send_frame(conn, T_ERR, bytes([ERR_CODES.get(exc.code, 255)]))
    finally:
        f.close()
        conn.close()


def make_listener(host="0.0.0.0", port=5000):
    return socket.create_server((host, port), reuse_port=False)


def serve_forever(listener, cfg, csv_path, stop=None, log=print):
    listener.settimeout(0.5)
    while not (stop and stop.is_set()):
        try:
            conn, addr = listener.accept()
        except socket.timeout:
            continue
        log(f"[server] koneksi dari {addr[0]}")
        threading.Thread(target=handle_conn, args=(conn, cfg, csv_path, log), daemon=True).start()
