"""Ubah test_vectors/*.json -> firmware/stage1_test/test_vectors.h (dipakai sketch Arduino)."""
import json, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from src.common import load_config, path

def arr(name, hexs):
    b = bytes.fromhex(hexs) if hexs else b"\x00"
    return f"static const uint8_t {name}[] = {{{', '.join('0x%02x' % x for x in b)}}};\n"

def main():
    cfg = load_config()
    out = ["// DIHASILKAN OTOMATIS oleh scripts/gen_firmware_header.py -- jangan diedit manual\n#pragma once\n#include <stdint.h>\n#include <stddef.h>\n\n"]
    out.append(f'static const char ID_D[9] = "{cfg["identities"]["id_d"]}";\n')
    out.append(f'static const char ID_S[9] = "{cfg["identities"]["id_s"]}";\n')
    out.append(arr("PSK", cfg["psk_hex"]) + "\n")
    out.append("struct TV { const char* name; const uint8_t *nd,*esk_d,*ns,*esk_s,*m1,*m2,*m3,*k; size_t l1,l2,l3; };\n")
    names = []
    for s in cfg["schemes"]:
        t = json.load(open(path("test_vectors", f"{s}.json")))
        for f in ("n_d", "esk_d", "n_s", "esk_s", "M1", "M2", "M3", "k_session"):
            out.append(arr(f"{s}_{f}", t[f] if t[f] else ""))
        l3 = len(bytes.fromhex(t["M3"])) if t["M3"] else 0
        names.append(f'  {{"{s}", {s}_n_d, {s}_esk_d, {s}_n_s, {s}_esk_s, {s}_M1, {s}_M2, {s}_M3, {s}_k_session, '
                     f'{len(bytes.fromhex(t["M1"]))}, {len(bytes.fromhex(t["M2"]))}, {l3}}}')
    out.append("\nstatic const TV TVS[] = {\n" + ",\n".join(names) + "\n};\nstatic const int TV_COUNT = %d;\n" % len(names))
    dst = path("firmware", "stage1_test", "test_vectors.h")
    open(dst, "w").write("".join(out)); print("OK ->", dst)

if __name__ == "__main__":
    main()
