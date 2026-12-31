"""Implementasi tiga skema handshake sesuai Bab 2.3.1 proposal.

  hmac_auth    : M1=ID_D||N_D ; M2=ID_S||N_S||T_S ; M3=T_D ; K_s dari PSK (Pers. 1-5)
  x25519_ka    : + epk_D / epk_S di transkrip, K_s dari Z=X25519(...) (Pers. 6-11)
  x25519_anon  : seperti x25519_ka tanpa T_S dan T_D (baseline MITM)

Peran: Device (D, ESP32) dan Server (S). Kondisi reject mengikuti Tabel 2.6.
"""
import os
import struct

from . import crypto as C

SCHEMES = ("hmac_auth", "x25519_ka", "x25519_anon")
USES_ECDH = {"x25519_ka", "x25519_anon"}
USES_TAG = {"hmac_auth", "x25519_ka"}

ID_LEN, NONCE_LEN, KEY_LEN, TAG_LEN = 8, 16, 32, 32
DATA_PAYLOAD = struct.Struct(">Ih")          # seq (uint32) + suhu*10 (int16)
DATA_PACKET_LEN = DATA_PAYLOAD.size + TAG_LEN  # 6 + 32 = 38 byte


class Reject(Exception):
    """Handshake/paket ditolak. code: format|identity|replay|bad_epk|bad_tag|seq"""

    def __init__(self, code, detail=""):
        super().__init__(f"{code}: {detail}")
        self.code = code


def transcript(id_d, n_d, epk_d, id_s, n_s, epk_s):
    """TR_A (Pers. 1) atau TR_K (Pers. 6)."""
    return id_d + n_d + (epk_d or b"") + id_s + n_s + (epk_s or b"")


def derive_session_key(scheme, n_d, n_s, id_d, id_s, ikm):
    """Pers. (4)-(5) / (10)-(11). Label konteks = nama skema."""
    prk = C.hkdf_extract(n_d + n_s, ikm)
    return C.hkdf_expand(prk, scheme.encode() + id_d + id_s)


def _len_m1(scheme):
    return ID_LEN + NONCE_LEN + (32 if scheme in USES_ECDH else 0)


def _len_m2(scheme):
    return (ID_LEN + NONCE_LEN + (32 if scheme in USES_ECDH else 0)
            + (TAG_LEN if scheme in USES_TAG else 0))


# ---------------------------------------------------------------- data phase
def make_packet(k_session: bytes, seq: int, temp_c: float) -> bytes:
    payload = DATA_PAYLOAD.pack(seq, int(round(temp_c * 10)))
    return payload + C.hmac_sha256(k_session, payload)


def check_packet(k_session: bytes, last_seq: int, pkt: bytes):
    if len(pkt) != DATA_PACKET_LEN:
        raise Reject("format", "panjang paket data")
    payload, tag = pkt[:-TAG_LEN], pkt[-TAG_LEN:]
    if not C.ct_equal(tag, C.hmac_sha256(k_session, payload)):
        raise Reject("bad_tag", "tag data tidak cocok")
    seq, t10 = DATA_PAYLOAD.unpack(payload)
    if seq <= last_seq:
        raise Reject("replay", "nomor urut tidak lebih besar")
    return seq, t10 / 10.0


# ---------------------------------------------------------------- device
class Device:
    def __init__(self, scheme, id_d, id_s, psk, rng=os.urandom):
        assert scheme in SCHEMES and len(id_d) == ID_LEN and len(id_s) == ID_LEN
        self.scheme, self.id_d, self.id_s, self.psk, self.rng = scheme, id_d, id_s, psk, rng
        self.seen_ns = set()
        self.k_session = None
        self.complete = False
        self.seq = 0
        self.last_transcript = None

    def start(self) -> bytes:
        self.n_d = self.rng(NONCE_LEN)
        self.k_session, self.complete, self.seq = None, False, 0
        self.epk_d = None
        m1 = self.id_d + self.n_d
        if self.scheme in USES_ECDH:
            self.esk_d, self.epk_d = C.x25519_keypair(self.rng)
            m1 += self.epk_d
        return m1

    def on_m2(self, m2: bytes):
        """Kembalikan M3 (bytes) atau None (x25519_anon). Raise Reject bila gagal."""
        s = self.scheme
        if len(m2) != _len_m2(s):
            raise Reject("format", "panjang M2")
        id_s, n_s = m2[:ID_LEN], m2[ID_LEN:ID_LEN + NONCE_LEN]
        off = ID_LEN + NONCE_LEN
        epk_s = None
        if s in USES_ECDH:
            epk_s, off = m2[off:off + 32], off + 32
        t_s = m2[off:off + TAG_LEN] if s in USES_TAG else None

        if id_s != self.id_s:
            raise Reject("identity", "ID_S tidak sesuai")
        if n_s in self.seen_ns:
            raise Reject("replay", "N_S sudah pernah dipakai")
        if s in USES_ECDH:
            try:
                ikm = C.x25519_shared(self.esk_d, epk_s)
            except C.BadPublicKey as exc:
                raise Reject("bad_epk", str(exc))
        else:
            ikm = self.psk
        tr = transcript(self.id_d, self.n_d, self.epk_d, id_s, n_s, epk_s)
        if s in USES_TAG and not C.ct_equal(t_s, C.hmac_sha256(self.psk, b"S" + tr)):
            raise Reject("bad_tag", "T_S tidak cocok")
        self.seen_ns.add(n_s)
        self.k_session = derive_session_key(s, self.n_d, n_s, self.id_d, id_s, ikm)
        self.esk_d = None  # kunci privat ephemeral dihapus (forward secrecy)
        self.complete = True
        self.last_transcript = tr
        return C.hmac_sha256(self.psk, b"D" + tr) if s in USES_TAG else None

    def send(self, temp_c: float) -> bytes:
        self.seq += 1
        return make_packet(self.k_session, self.seq, temp_c)


# ---------------------------------------------------------------- server
class Server:
    def __init__(self, scheme, id_s, registry, psk, rng=os.urandom):
        assert scheme in SCHEMES and len(id_s) == ID_LEN
        self.scheme, self.id_s, self.registry, self.psk, self.rng = scheme, id_s, set(registry), psk, rng
        self.seen_nd = set()
        self.k_session = None
        self.complete = False
        self.last_seq = 0
        self.id_d = None
        self.last_transcript = None

    def on_m1(self, m1: bytes) -> bytes:
        s = self.scheme
        if len(m1) != _len_m1(s):
            raise Reject("format", "panjang M1")
        id_d, n_d = m1[:ID_LEN], m1[ID_LEN:ID_LEN + NONCE_LEN]
        epk_d = m1[ID_LEN + NONCE_LEN:] if s in USES_ECDH else None
        if id_d not in self.registry:
            raise Reject("identity", "ID_D tidak terdaftar")
        if n_d in self.seen_nd:
            raise Reject("replay", "N_D sudah pernah dipakai")
        self.k_session, self.complete, self.last_seq = None, False, 0
        n_s = self.rng(NONCE_LEN)
        epk_s = None
        if s in USES_ECDH:
            esk_s, epk_s = C.x25519_keypair(self.rng)
            try:
                ikm = C.x25519_shared(esk_s, epk_d)
            except C.BadPublicKey as exc:
                raise Reject("bad_epk", str(exc))
        else:
            ikm = self.psk
        self.seen_nd.add(n_d)
        self.id_d = id_d
        tr = transcript(id_d, n_d, epk_d, self.id_s, n_s, epk_s)
        k = derive_session_key(s, n_d, n_s, id_d, self.id_s, ikm)
        m2 = self.id_s + n_s + (epk_s or b"")
        if s in USES_TAG:
            m2 += C.hmac_sha256(self.psk, b"S" + tr)
            self._pending = (tr, k)
        else:
            self.k_session, self.complete, self.last_transcript = k, True, tr
        return m2

    def on_m3(self, m3: bytes):
        if self.scheme not in USES_TAG or not getattr(self, "_pending", None):
            raise Reject("format", "M3 tidak diharapkan")
        if len(m3) != TAG_LEN:
            raise Reject("format", "panjang M3")
        tr, k = self._pending
        if not C.ct_equal(m3, C.hmac_sha256(self.psk, b"D" + tr)):
            raise Reject("bad_tag", "T_D tidak cocok")
        self.k_session, self.complete, self.last_transcript = k, True, tr
        self._pending = None

    def receive(self, pkt: bytes):
        if not self.complete:
            raise Reject("format", "sesi belum selesai")
        seq, temp = check_packet(self.k_session, self.last_seq, pkt)
        self.last_seq = seq
        return temp
