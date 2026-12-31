import os
import sys

import yaml

from .protocols import Device, Server

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def load_config(path="config/experiment.yaml"):
    if not os.path.isabs(path):
        path = os.path.join(ROOT, path)
    with open(path) as f:
        cfg = yaml.safe_load(f)
    cfg["_id_d"] = cfg["identities"]["id_d"].encode()
    cfg["_id_s"] = cfg["identities"]["id_s"].encode()
    cfg["_psk"] = bytes.fromhex(cfg["psk_hex"])
    assert len(cfg["_id_d"]) == 8 and len(cfg["_id_s"]) == 8 and len(cfg["_psk"]) == 32
    return cfg


def path(*parts):
    p = os.path.join(ROOT, *parts)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    return p


def make_pair(cfg, scheme, rng=os.urandom, psk=None):
    psk = psk or cfg["_psk"]
    dev = Device(scheme, cfg["_id_d"], cfg["_id_s"], psk, rng)
    srv = Server(scheme, cfg["_id_s"], {cfg["_id_d"]}, psk, rng)
    return dev, srv
