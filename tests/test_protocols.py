import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest
from src.channel import run_handshake
from src.common import load_config, make_pair
from src.protocols import SCHEMES, Reject

CFG = load_config()


@pytest.mark.parametrize("scheme", SCHEMES)
def test_handshake_ok_and_keys_match(scheme):
    dev, srv = make_pair(CFG, scheme)
    res = run_handshake(dev, srv)
    assert res["ok"] and dev.k_session == srv.k_session and len(dev.k_session) == 32
    assert srv.receive(dev.send(26.4)) == 26.4


def test_message_sizes_follow_table_2_5():
    exp = {"hmac_auth": (24, 56, 32), "x25519_ka": (56, 88, 32), "x25519_anon": (56, 56, 0)}
    for s, (m1, m2, m3) in exp.items():
        sizes = run_handshake(*make_pair(CFG, s))["channel"].sizes
        assert (sizes["M1"], sizes["M2"], sizes.get("M3", 0)) == (m1, m2, m3), s


def test_session_keys_differ_between_schemes_and_sessions():
    keys = set()
    for s in SCHEMES:
        for _ in range(2):
            dev, srv = make_pair(CFG, s); run_handshake(dev, srv); keys.add(dev.k_session)
    assert len(keys) == 6


def test_data_replay_and_tamper_rejected():
    dev, srv = make_pair(CFG, "x25519_ka"); run_handshake(dev, srv)
    p = dev.send(20.0); srv.receive(p)
    with pytest.raises(Reject): srv.receive(p)
    bad = bytearray(dev.send(21.0)); bad[0] ^= 1
    with pytest.raises(Reject): srv.receive(bytes(bad))


def test_unregistered_id_rejected():
    dev, srv = make_pair(CFG, "hmac_auth")
    srv.registry = {b"OTHER-ID"}
    assert run_handshake(dev, srv)["error"] == "identity"


def test_zero_epk_rejected():
    dev, srv = make_pair(CFG, "x25519_ka")
    m1 = bytearray(dev.start()); m1[-32:] = b"\x00" * 32
    with pytest.raises(Reject) as e: srv.on_m1(bytes(m1))
    assert e.value.code == "bad_epk"


def test_security_expectations():
    """Hasil yang diharapkan dari teori (inti hipotesis skripsi)."""
    from src.attacks import SCENARIOS
    import random
    r = random.Random(1)
    def rate(s, name, n=20): return sum(SCENARIOS[name][0](CFG, s, r)[0] for _ in range(n)) / n
    for s in ("hmac_auth", "x25519_ka"):
        assert rate(s, "mitm") == 0 and rate(s, "impersonation") == 0
        assert rate(s, "key_compromise_impersonation") == 1      # PSK bocor -> bisa menyamar
    assert rate("x25519_anon", "mitm") == 1 and rate("x25519_anon", "impersonation") == 1
    assert rate("hmac_auth", "forward_secrecy") == 1             # tidak ada PFS
    assert rate("x25519_ka", "forward_secrecy") == 0             # PFS terjaga
    for s in SCHEMES:
        assert rate(s, "replay_data") == 0 and rate(s, "tampering_data") == 0
