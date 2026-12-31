import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest
from src import crypto as C


def test_hmac_rfc4231_case1():
    assert C.hmac_sha256(b"\x0b" * 20, b"Hi There").hex() == \
        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"


def test_hkdf_rfc5869_case1_first_block():
    ikm, salt = b"\x0b" * 22, bytes(range(13))
    info = bytes(range(0xf0, 0xfa))
    prk = C.hkdf_extract(salt, ikm)
    assert prk.hex() == "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
    okm = "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
    assert C.hkdf_expand(prk, info).hex() == okm[:64]   # T(1) = 32 byte pertama OKM


def test_x25519_rfc7748():
    a = bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
    b_pub = bytes.fromhex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
    assert C.x25519_shared(a, b_pub).hex() == "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"


def test_x25519_rejects_zero_point_and_bad_length():
    with pytest.raises(C.BadPublicKey):
        C.x25519_shared(os.urandom(32), b"\x00" * 32)
    with pytest.raises(C.BadPublicKey):
        C.x25519_shared(os.urandom(32), b"\x01" * 31)
