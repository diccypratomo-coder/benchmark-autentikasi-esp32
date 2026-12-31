"""Proxy penyerang Dolev-Yao untuk ESP32 ASLI (tahap uji keamanan).

ESP32 menjalankan perintah `sec <skema>` dan menghubungi proxy ini (bukan server biasa). Proxy
berada di tengah kanal: menyadap, mengubah, memutar ulang, atau menggantikan pesan, sementara
`Server` Python (kode yang sama dengan server benchmark) dijalankan di dalam proses ini.
Proxy yang mengatur urutan percobaan; ESP32 hanya melakukan satu handshake per permintaan
`T_SEC_NEXT` lalu melaporkan hasilnya (`T_SEC_RESULT`: kode status).

Kode status ESP32 (harus sama dengan firmware, variabel g_fail):
  0 sukses (handshake + paket data diterima)   1 M2 salah panjang   2 ID_S salah
  3 N_S terulang (replay)   4 T_S tidak cocok   5 kunci publik tidak sah
  6 M2 tidak diterima (server menolak M1 / timeout)   7 M3 ditolak server
  8 paket data ditolak server   9 gagal kirim   10 X25519 gagal

Penyerang TIDAK boleh membobol primitif kripto; PSK tidak diketahui kecuali pada skenario
key_compromise_impersonation dan forward_secrecy (sama seperti simulasi, src/attacks.py).
"""
import collections
import csv
import os
import random
import socket
import traceback

from . import crypto as C
from .channel import run_handshake
from .protocols import (ID_LEN, NONCE_LEN, USES_TAG, Device, Reject, Server, check_packet,
                        derive_session_key)
from .wire import (ERR_CODES, T_DATA, T_END, T_ERR, T_M1, T_M2, T_M3, T_OK, T_SEC_NEXT,
                   T_SEC_RESULT, T_START, recv_frame, send_frame)

STATUS = {0: "ok", 1: "format", 2: "identity", 3: "replay", 4: "bad_tag", 5: "bad_epk",
          6: "m2_tidak_diterima", 7: "m3_ditolak_server", 8: "data_ditolak_server",
          9: "kirim_gagal", 10: "x25519_gagal"}

RAW_COLS = ["scheme", "scenario", "trial", "attack_success", "detected_at", "valid", "esp32_status"]

DESC = {
    "control": "Kontrol: handshake normal lewat proxy (harus selalu sukses)",
    "replay_handshake": "Memutar ulang M1 / M3 lama ke server",
    "replay_m2": "Memutar ulang M2 lama ke ESP32",
    "replay_data": "Memutar ulang paket data",
    "tampering_handshake": "Flip 1 bit pada pesan handshake",
    "tampering_data": "Flip 1 bit pada paket data",
    "mitm": "Penyerang aktif di tengah tanpa PSK",
    "impersonation": "Menyamar tanpa PSK (device / server)",
    "key_compromise_impersonation": "PSK bocor: penyerang menyamar",
    "forward_secrecy": "PSK bocor: menurunkan K_s sesi yang sudah direkam",
}


TRACE = collections.deque(maxlen=25)      # jejak pesan terakhir, dicetak saat macet / error


def trace(msg):
    TRACE.append(msg)


class Invalid(Exception):
    """Percobaan tidak sah (mis. kontrol gagal karena gangguan jaringan); tidak dihitung."""


# ------------------------------------------------------------------ mesin relay
def begin(conn):
    trace("menunggu NEXT dari ESP32")
    t, _ = recv_frame(conn)
    trace(f"terima tipe {t} (NEXT)")
    if t != T_SEC_NEXT:
        raise ConnectionError(f"mengharapkan SEC_NEXT, dapat tipe {t}")
    send_frame(conn, T_OK)
    trace("kirim OK untuk NEXT")


def _err(conn, exc):
    send_frame(conn, T_ERR, bytes([ERR_CODES.get(getattr(exc, "code", ""), 255)]))


def relay(conn, srv, tamper=None, m2_fixed=None):
    """Satu handshake ESP32 lewat proxy. srv = Server yang melayani (asli atau milik penyerang);
    srv=None artinya tidak ada server (semua yang diminta ESP32 ditolak).
    tamper(label, bytes) -> bytes dapat mengubah M1/M2/M3/DATA; m2_fixed menggantikan M2."""
    tamper = tamper or (lambda label, b: b)
    r = {"m1": None, "m2": None, "m3": None, "data": None, "m2_accepted": False,
         "srv_err": None, "temp": None, "status": None}
    trace("menunggu M1")
    t, m1 = recv_frame(conn)
    trace(f"terima tipe {t} len={len(m1)} (M1)")
    if t != T_M1:
        raise ConnectionError(f"mengharapkan M1, dapat tipe {t}")
    r["m1"] = m1
    try:
        if m2_fixed is not None:
            m2 = m2_fixed
        elif srv is None:
            raise Reject("format", "tidak ada server")
        else:
            m2 = tamper("M2", srv.on_m1(tamper("M1", m1)))
        r["m2"] = m2
        send_frame(conn, T_M2, m2)
        trace("kirim M2")
    except Reject as exc:
        r["srv_err"] = "M1:" + exc.code
        _err(conn, exc)
    while True:
        trace("menunggu M3/DATA/RESULT")
        t, p = recv_frame(conn)
        trace(f"terima tipe {t} len={len(p)}")
        if t == T_SEC_RESULT:
            r["status"] = p[0]
            return r
        if t == T_M3:
            r["m3"], r["m2_accepted"] = p, True
            try:
                if srv is None:
                    raise Reject("format", "tidak ada server")
                srv.on_m3(tamper("M3", p))
                send_frame(conn, T_OK)
            except Reject as exc:
                r["srv_err"] = "M3:" + exc.code
                _err(conn, exc)
        elif t == T_DATA:
            r["data"], r["m2_accepted"] = p, True
            try:
                if srv is None:
                    raise Reject("format", "tidak ada server")
                r["temp"] = srv.receive(tamper("DATA", p))
                send_frame(conn, T_OK)
            except Reject as exc:
                r["srv_err"] = "DATA:" + exc.code
                _err(conn, exc)
        else:
            raise ConnectionError(f"frame tak terduga tipe {t}")


class Ctx:
    def __init__(self, conn, scheme, cfg, rnd):
        self.conn, self.scheme, self.cfg, self.rnd = conn, scheme, cfg, rnd
        self.last_status = None

    def server(self, psk=None):
        c = self.cfg
        return Server(self.scheme, c["_id_s"], {c["_id_d"]}, psk or c["_psk"])

    def device(self, psk):
        c = self.cfg
        return Device(self.scheme, c["_id_d"], c["_id_s"], psk)

    def relay(self, srv, tamper=None, m2_fixed=None):
        begin(self.conn)
        r = relay(self.conn, srv, tamper, m2_fixed)
        self.last_status = r["status"]
        self._check_disturbance(r)
        return r

    @staticmethod
    def _check_disturbance(r):
        """Status 6/7/8 hanya sah bila server/proxy MEMANG mengirim penolakan (srv_err). Tanpa itu,
        ESP32 kehabisan waktu tunggu: gangguan jaringan, bukan serangan yang ditolak."""
        st, err = r["status"], r["srv_err"] or ""
        need = {6: "M1:", 7: "M3:", 8: "DATA:"}
        if (st in need and not err.startswith(need[st])) or st in (9, 10):
            raise Invalid(f"gangguan teknis (status {st})")

    def honest(self):
        srv = self.server()
        r = self.relay(srv)
        if r["status"] != 0 or not srv.complete:
            raise Invalid(f"sesi jujur gagal (status {r['status']})")
        return srv, r


def _flip(rnd, b):
    b = bytearray(b)
    b[rnd.randrange(len(b))] ^= 1 << rnd.randrange(8)
    return bytes(b)


# ------------------------------------------------------------------ skenario
def sc_control(x):
    srv, r = x.honest()
    return True, "none"          # di sini attack_success berarti "handshake normal berhasil"


def sc_replay_handshake(x):
    srv, r = x.honest()
    try:                                      # (a) M1 lama ke server yang sama
        srv.on_m1(r["m1"])
        return True, "none"
    except Reject:
        pass
    if x.scheme in USES_TAG:                  # (b) M3 lama ke sesi baru
        srv.on_m1(x.device(x.cfg["_psk"]).start())
        try:
            srv.on_m3(r["m3"])
            return True, "none"
        except Reject:
            pass
    return False, "handshake"


def sc_replay_m2(x):
    _, r0 = x.honest()                        # sesi jujur: ESP32 mencatat N_S-nya
    r = x.relay(None, m2_fixed=r0["m2"])      # M2 lama diputar ke handshake baru
    if r["m2_accepted"]:
        return True, "none"
    return False, "handshake"


def sc_replay_data(x):
    srv, r = x.honest()
    try:
        srv.receive(r["data"])
        return True, "none"
    except Reject:
        return False, "data"


def sc_tampering_handshake(x):
    labels = ["M1", "M2"] + (["M3"] if x.scheme in USES_TAG else [])
    target = x.rnd.choice(labels)
    srv = x.server()
    r = x.relay(srv, lambda label, b: _flip(x.rnd, b) if label == target else b)
    if r["status"] == 0 and srv.complete:
        return True, "none"
    return False, ("data" if r["status"] == 8 else "handshake")


def sc_tampering_data(x):
    srv = x.server()
    r = x.relay(srv, lambda label, b: _flip(x.rnd, b) if label == "DATA" else b)
    if r["data"] is None:
        raise Invalid("ESP32 tidak mengirim paket data")
    return (r["temp"] is not None), ("none" if r["temp"] is not None else "data")


def sc_mitm(x):
    fake = os.urandom(32)
    a_srv = x.server(fake)
    r = x.relay(a_srv)
    ok1 = r["m2_accepted"] and a_srv.complete
    if not ok1:
        return False, "handshake"
    a_dev = x.device(fake)
    srv = x.server()
    if not run_handshake(a_dev, srv)["ok"]:
        return False, "handshake"
    try:
        return srv.receive(a_dev.send(99.9)) == 99.9, "none"
    except Reject:
        return False, "data"


def sc_impersonation(x):
    fake = os.urandom(32)
    a_srv = x.server(fake)
    r = x.relay(a_srv)
    if r["m2_accepted"] and a_srv.complete:   # menyamar sebagai server ke ESP32
        return True, "none"
    if run_handshake(x.device(fake), x.server())["ok"]:   # menyamar sebagai device ke server
        return True, "none"
    return False, "handshake"


def sc_kci(x):
    a_srv = x.server(x.cfg["_psk"])           # penyerang memegang PSK asli
    r = x.relay(a_srv)
    if r["m2_accepted"] and a_srv.complete and r["temp"] is not None:
        return True, "none"
    if run_handshake(x.device(x.cfg["_psk"]), x.server())["ok"]:
        return True, "none"
    return False, "handshake"


def sc_forward_secrecy(x):
    srv, r = x.honest()
    m1, m2 = r["m1"], r["m2"]
    id_d, n_d = m1[:ID_LEN], m1[ID_LEN:ID_LEN + NONCE_LEN]
    id_s, n_s = m2[:ID_LEN], m2[ID_LEN:ID_LEN + NONCE_LEN]
    k_guess = derive_session_key(x.scheme, n_d, n_s, id_d, id_s, x.cfg["_psk"])
    try:
        check_packet(k_guess, 0, r["data"])
        return True, "none"
    except Reject:
        return False, "key_derivation"


SCENARIOS = {
    "control": sc_control,
    "replay_handshake": sc_replay_handshake,
    "replay_m2": sc_replay_m2,
    "replay_data": sc_replay_data,
    "tampering_handshake": sc_tampering_handshake,
    "tampering_data": sc_tampering_data,
    "mitm": sc_mitm,
    "impersonation": sc_impersonation,
    "key_compromise_impersonation": sc_kci,
    "forward_secrecy": sc_forward_secrecy,
}


# ------------------------------------------------------------------ sesi per skema
def _load_rows(raw_path, drop_scheme):
    if not os.path.exists(raw_path):
        return []
    with open(raw_path, newline="") as f:
        return [r for r in csv.DictReader(f) if r["scheme"] != drop_scheme]


def run_scheme(conn, scheme, cfg, trials, raw_path, seed=2026, log=print, reconnect=None, max_attempt_factor=3):
    """Jalankan semua skenario untuk satu skema pada koneksi ESP32. Idempoten: baris lama skema
    yang sama di raw_path diganti. Percobaan yang terganggu (koneksi putus, sesi jujur gagal) dicatat
    tidak sah (valid=0) dan DIULANG sampai ada `trials` percobaan sah per skenario.
    reconnect() -> koneksi baru dari ESP32 setelah putus (None = tanpa sambung ulang)."""
    rnd = random.Random(seed)
    os.makedirs(os.path.dirname(raw_path), exist_ok=True)
    keep = _load_rows(raw_path, scheme)
    reconnects = 0
    with open(raw_path, "w", newline="") as f:
        w = csv.DictWriter(f, RAW_COLS)
        w.writeheader()
        w.writerows(keep)
        f.flush()
        x = Ctx(conn, scheme, cfg, rnd)
        for name, fn in SCENARIOS.items():
            succ = done = attempts = inval = 0
            while done < trials and attempts < trials * max_attempt_factor:
                trace(f"=== skenario {name} percobaan {attempts}")
                x.last_status = None
                try:
                    ok, det = fn(x)
                    valid = 1
                except Invalid:
                    ok, det, valid = False, "invalid", 0
                except (ConnectionError, OSError) as exc:
                    if reconnect is None:
                        raise
                    log(f"[proxy] koneksi putus ({exc}) pada {name}; menunggu ESP32 menyambung ulang ...")
                    x.conn = reconnect()
                    reconnects += 1
                    ok, det, valid = False, "invalid", 0
                if valid:
                    done += 1
                    succ += int(ok)
                else:
                    inval += 1
                w.writerow({"scheme": scheme, "scenario": name, "trial": attempts, "attack_success": int(ok and valid),
                            "detected_at": det, "valid": valid,
                            "esp32_status": STATUS.get(x.last_status, x.last_status)})
                f.flush()
                attempts += 1
            log(f"[proxy] {scheme:12s} {name:30s} sukses-serangan={succ}/{done}"
                + (f"  (tidak sah/diulang: {inval})" if inval else ""))
    log(f"[proxy] {scheme}: sambung ulang ESP32 sebanyak {reconnects} kali")
    begin_end(x.conn)


def begin_end(conn):
    t, _ = recv_frame(conn)                    # ESP32 meminta percobaan berikut -> beri tahu selesai
    send_frame(conn, T_END)


def _prepare(conn):
    conn.settimeout(10)
    conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)


def handle_conn(conn, cfg, trials, raw_path, results_path, log=print, listener=None):
    from .protocols import SCHEMES
    _prepare(conn)
    cur = {"conn": conn}
    try:
        t, p = recv_frame(conn)
        if t != T_START:
            return
        scheme = SCHEMES[p[0]]
        send_frame(conn, T_OK)
        log(f"[proxy] mulai uji keamanan: {scheme}, {trials} percobaan sah per skenario")

        def reconnect():
            try:
                cur["conn"].close()
            except OSError:
                pass
            if listener is None:
                raise ConnectionError("tanpa listener untuk sambung ulang")
            listener.settimeout(240)
            c, addr = listener.accept()
            _prepare(c)
            t2, p2 = recv_frame(c)
            if t2 != T_START or SCHEMES[p2[0]] != scheme:
                raise ConnectionError("sambung ulang dengan skema berbeda")
            send_frame(c, T_OK)
            cur["conn"] = c
            log(f"[proxy] ESP32 tersambung ulang dari {addr[0]}")
            return c

        run_scheme(conn, scheme, cfg, trials, raw_path, cfg["security"]["seed"], log,
                   reconnect=reconnect if listener is not None else None)
        aggregate(raw_path, results_path)
        log(f"[proxy] selesai: {scheme}. Hasil -> {results_path}")
    except (ConnectionError, OSError) as exc:
        log(f"[proxy] koneksi terputus: {exc}")
        log("[proxy] jejak terakhir:\n    " + "\n    ".join(TRACE))
    except Exception:
        log("[proxy] ERROR di proxy:\n" + traceback.format_exc())
        log("[proxy] jejak terakhir:\n    " + "\n    ".join(TRACE))
    finally:
        try:
            cur["conn"].close()
        except OSError:
            pass
        if listener is not None:
            listener.settimeout(None)


# ------------------------------------------------------------------ agregasi
def aggregate(raw_path, results_path):
    import pandas as pd
    df = pd.read_csv(raw_path)
    rows = []
    for (scheme, sc), g in df.groupby(["scheme", "scenario"], sort=False):
        v = g[g.valid == 1]
        n = len(v)
        succ = int(v.attack_success.sum())
        det = v.detected_at.value_counts().to_dict()
        rate = succ / n if n else float("nan")
        rows.append({"scheme": scheme, "scenario": sc, "description": DESC.get(sc, sc), "trials": n,
                     "invalid": int((g.valid == 0).sum()), "attack_successes": succ,
                     "attack_success_rate": rate,
                     "outcome": "n/a" if not n else "Normal" if sc == "control" else ("Lolos" if succ == 0 else ("Rentan" if succ == n else "Sebagian")),
                     "detected_at": ";".join(f"{k}:{c}" for k, c in sorted(det.items()))})
    out = pd.DataFrame(rows)
    out.to_csv(results_path, index=False)
    return out
