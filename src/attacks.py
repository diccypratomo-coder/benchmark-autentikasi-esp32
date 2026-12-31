"""Skenario serangan model Dolev-Yao pada kanal perangkat <-> server.

Penyerang boleh: menyadap, memodifikasi, menyisipkan, memutar ulang, menunda pesan.
Penyerang TIDAK boleh: membobol primitif kriptografi (HMAC, X25519, HKDF).
Kecuali pada skenario key compromise, penyerang TIDAK tahu PSK.

Setiap fungsi skenario menerima (cfg, scheme, rng_py) dan mengembalikan
(attack_success: bool, detected_at: str). attack_success=True artinya serangan BERHASIL
(skema rentan pada percobaan itu).
"""
import os
import random

from . import crypto as C
from .channel import SimulatedChannel, run_handshake
from .common import make_pair
from .protocols import (DATA_PACKET_LEN, ID_LEN, NONCE_LEN, TAG_LEN, USES_ECDH, USES_TAG,
                        Device, Reject, Server, derive_session_key, make_packet,
                        check_packet)


def _legit_session(cfg, scheme, n_packets=2):
    dev, srv = make_pair(cfg, scheme)
    res = run_handshake(dev, srv)
    assert res["ok"], "handshake sah harus berhasil"
    pkts = []
    for i in range(n_packets):
        p = dev.send(20.0 + i)
        srv.receive(p)
        pkts.append(p)
    return dev, srv, res["channel"], pkts


def _wrong_psk():
    return os.urandom(32)


# ------------------------------------------------------------------ skenario
def replay_handshake(cfg, scheme, rnd):
    """Putar ulang M1 (ke server yang sama) dan M3 lama (ke sesi baru)."""
    dev, srv, ch, _ = _legit_session(cfg, scheme)
    old_m1 = ch.sent("M1")
    try:                                   # (a) replay M1
        srv.on_m1(old_m1)
        return True, "none"
    except Reject:
        pass
    if scheme in USES_TAG:                 # (b) replay M3 lama ke sesi baru
        old_m3 = ch.sent("M3")
        dev2 = Device(scheme, cfg["_id_d"], cfg["_id_s"], cfg["_psk"])
        m1 = dev2.start()
        srv.on_m1(m1)
        try:
            srv.on_m3(old_m3)
            return True, "none"
        except Reject:
            pass
    return False, "handshake"


def replay_data(cfg, scheme, rnd):
    """Kirim ulang paket data yang sudah diterima (nomor urut harus menolak)."""
    dev, srv, ch, pkts = _legit_session(cfg, scheme)
    try:
        srv.receive(pkts[0])
        return True, "none"
    except Reject:
        return False, "data"


def tampering_handshake(cfg, scheme, rnd):
    """Balik 1 bit acak pada satu pesan handshake. Sukses = sesi tetap 'sah' di KEDUA sisi
    dengan kunci sama (modifikasi tak terdeteksi dan tak berdampak)."""
    labels = ["M1", "M2"] + (["M3"] if scheme in USES_TAG else [])
    target = rnd.choice(labels)

    def hook(direction, label, msg):
        if label != target:
            return msg
        b = bytearray(msg)
        b[rnd.randrange(len(b))] ^= 1 << rnd.randrange(8)
        return bytes(b)

    dev, srv = make_pair(cfg, scheme)
    res = run_handshake(dev, srv, SimulatedChannel(hook))
    if res["ok"] and dev.k_session == srv.k_session:
        return True, "none"
    if res["ok"]:                          # sesi 'selesai' tapi kunci beda -> terdeteksi di fase data
        try:
            srv.receive(dev.send(21.0))
            return True, "none"
        except Reject:
            return False, "data"
    return False, "handshake"


def tampering_data(cfg, scheme, rnd):
    """Balik 1 bit pada paket data. Sukses = server menerima paket yang sudah diubah."""
    dev, srv, _, _ = _legit_session(cfg, scheme, 0)
    p = bytearray(dev.send(22.5))
    p[rnd.randrange(len(p))] ^= 1 << rnd.randrange(8)
    try:
        srv.receive(bytes(p))
        return True, "none"
    except Reject:
        return False, "data"


def mitm(cfg, scheme, rnd):
    """Penyerang aktif di tengah: berperan sebagai server palsu ke device DAN device palsu ke server,
    tanpa PSK. Sukses = kedua handshake lolos DAN server menerima suhu palsu."""
    dev, srv = make_pair(cfg, scheme)
    fake_psk = _wrong_psk()
    a_srv = Server(scheme, cfg["_id_s"], {cfg["_id_d"]}, fake_psk)       # ke arah device asli
    a_dev = Device(scheme, cfg["_id_d"], cfg["_id_s"], fake_psk)         # ke arah server asli
    r1 = run_handshake(dev, a_srv)
    r2 = run_handshake(a_dev, srv)
    if not (r1["ok"] and r2["ok"]):
        return False, "handshake"
    # penyerang membaca suhu asli dari device lalu menyuntikkan nilai palsu ke server asli
    a_srv.receive(dev.send(25.0))
    try:
        temp = srv.receive(a_dev.send(99.9))
        return (temp == 99.9), "none"
    except Reject:
        return False, "data"


def impersonation(cfg, scheme, rnd):
    """Penyerang tanpa PSK menyamar sebagai device ke server, atau sebagai server ke device.
    Sukses = pihak jujur menyelesaikan handshake dengan penyerang."""
    fake = _wrong_psk()
    # sebagai device (ID_D diketahui publik)
    a_dev = Device(scheme, cfg["_id_d"], cfg["_id_s"], fake)
    _, srv = make_pair(cfg, scheme)
    if run_handshake(a_dev, srv)["ok"]:
        return True, "none"
    # sebagai server
    dev, _ = make_pair(cfg, scheme)
    a_srv = Server(scheme, cfg["_id_s"], {cfg["_id_d"]}, fake)
    if run_handshake(dev, a_srv)["ok"]:
        return True, "none"
    return False, "handshake"


def key_compromise_impersonation(cfg, scheme, rnd):
    """PSK bocor: apakah penyerang pemegang PSK bisa menyamar? (handshake tidak menolaknya;
    tidak ada mekanisme revokasi pada desain proposal)."""
    a_dev = Device(scheme, cfg["_id_d"], cfg["_id_s"], cfg["_psk"])   # PSK asli (bocor)
    _, srv = make_pair(cfg, scheme)
    return (True, "none") if run_handshake(a_dev, srv)["ok"] else (False, "handshake")


def forward_secrecy(cfg, scheme, rnd):
    """PSK bocor SETELAH sesi berakhir. Penyerang punya rekaman transkrip + paket data + PSK.
    Sukses = penyerang bisa menurunkan K_s sesi lama (terbukti: tag paket data lama valid)."""
    dev, srv, ch, pkts = _legit_session(cfg, scheme)
    m1, m2 = ch.sent("M1"), ch.sent("M2")
    id_d, n_d = m1[:ID_LEN], m1[ID_LEN:ID_LEN + NONCE_LEN]
    id_s, n_s = m2[:ID_LEN], m2[ID_LEN:ID_LEN + NONCE_LEN]
    # IKM terbaik yang dapat dihitung penyerang: PSK. Z tak bisa dihitung (esk sudah terhapus
    # dan X25519 tidak boleh dibobol).
    k_guess = derive_session_key(scheme, n_d, n_s, id_d, id_s, cfg["_psk"])
    try:
        check_packet(k_guess, 0, pkts[0])
        return True, "none"
    except Reject:
        return False, "key_derivation"


SCENARIOS = {
    "replay_handshake": (replay_handshake, "Memutar ulang M1 / M3 lama"),
    "replay_data": (replay_data, "Memutar ulang paket data"),
    "tampering_handshake": (tampering_handshake, "Flip 1 bit pada pesan handshake"),
    "tampering_data": (tampering_data, "Flip 1 bit pada paket data"),
    "mitm": (mitm, "Penyerang aktif di tengah tanpa PSK"),
    "impersonation": (impersonation, "Menyamar tanpa PSK (device / server)"),
    "key_compromise_impersonation": (key_compromise_impersonation, "PSK bocor: penyerang menyamar sebagai device"),
    "forward_secrecy": (forward_secrecy, "PSK bocor: menurunkan K_s sesi yang sudah direkam"),
}
