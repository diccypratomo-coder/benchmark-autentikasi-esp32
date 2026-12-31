"""Primitif kriptografi: HMAC-SHA256, HKDF-SHA256 (extract + 1 blok expand), X25519.

Mengikuti Persamaan (4)-(5), (9)-(11) pada proposal:
  PRK = HMAC-SHA256(salt = N_D || N_S, IKM)
  K_s = HMAC-SHA256(PRK, label || ID_D || ID_S || 0x01)
"""
import hashlib
import hmac as _hmac
import os
from collections import Counter

from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)

OPS = Counter()  # penghitung operasi kripto (analog OpCounter)


def reset_ops():
    OPS.clear()


def hmac_sha256(key: bytes, msg: bytes) -> bytes:
    OPS["hmac"] += 1
    return _hmac.new(key, msg, hashlib.sha256).digest()


def ct_equal(a: bytes, b: bytes) -> bool:
    """Perbandingan constant-time (Tabel 2.6: tag dibandingkan constant-time)."""
    return _hmac.compare_digest(a, b)


def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    OPS["hkdf_extract"] += 1
    return hmac_sha256(salt, ikm)


def hkdf_expand(prk: bytes, info: bytes) -> bytes:
    """Satu blok expand (32 byte) = HMAC(PRK, info || 0x01)."""
    OPS["hkdf_expand"] += 1
    return hmac_sha256(prk, info + b"\x01")


class BadPublicKey(ValueError):
    pass


def x25519_keypair(rng=os.urandom):
    """Kembalikan (esk 32 byte, epk 32 byte). epk = X25519(esk, 9)."""
    OPS["x25519_keygen"] += 1
    esk = rng(32)
    priv = X25519PrivateKey.from_private_bytes(esk)
    epk = priv.public_key().public_bytes_raw()
    return esk, epk


def x25519_shared(esk: bytes, peer_epk: bytes) -> bytes:
    """Z = X25519(esk, epk). Tolak epk salah panjang atau hasil nol semua (Tabel 2.6 no.3)."""
    OPS["x25519_dh"] += 1
    if len(peer_epk) != 32:
        raise BadPublicKey("panjang epk bukan 32 byte")
    try:
        z = X25519PrivateKey.from_private_bytes(esk).exchange(
            X25519PublicKey.from_public_bytes(peer_epk)
        )
    except ValueError as exc:  # OpenSSL menolak titik orde kecil (hasil nol)
        raise BadPublicKey(str(exc)) from exc
    if z == b"\x00" * 32:
        raise BadPublicKey("shared secret bernilai nol semua")
    return z
