"""Kanal simulasi + driver handshake.

SimulatedChannel mencatat semua pesan (untuk penyerang Dolev-Yao: menyadap) dan
boleh diberi `hook` yang dapat mengubah / menjatuhkan pesan (memodifikasi).
Kanal ini TIDAK memodelkan latensi jaringan; latensi Wi-Fi nyata baru terukur pada
tahap ESP32 fisik. Yang diukur di sini adalah biaya komputasi dan ukuran pesan.
"""
import time

from .protocols import Reject


class SimulatedChannel:
    def __init__(self, hook=None):
        self.hook = hook          # hook(direction, label, msg) -> bytes | None
        self.log = []             # [(direction, label, bytes_asli)]
        self.sizes = {}

    def deliver(self, direction, label, msg):
        self.log.append((direction, label, msg))
        self.sizes[label] = len(msg)
        return self.hook(direction, label, msg) if self.hook else msg

    def sent(self, label):
        return next(m for _, l, m in self.log if l == label)

    @property
    def total_bytes(self):
        return sum(self.sizes.values())


def run_handshake(device, server, channel=None):
    """Jalankan M1..M3. Kembalikan dict hasil + waktu CPU per pihak (ns)."""
    ch = channel or SimulatedChannel()
    t_dev = t_srv = 0
    res = {"ok": False, "error": None, "failed_at": None}
    pc = time.perf_counter_ns
    try:
        t = pc(); m1 = device.start(); t_dev += pc() - t
        m1 = ch.deliver("D->S", "M1", m1)
        if m1 is None:
            raise Reject("format", "M1 dijatuhkan")
        t = pc(); m2 = server.on_m1(m1); t_srv += pc() - t
        m2 = ch.deliver("S->D", "M2", m2)
        if m2 is None:
            raise Reject("format", "M2 dijatuhkan")
        t = pc(); m3 = device.on_m2(m2); t_dev += pc() - t
        if m3 is not None:
            m3 = ch.deliver("D->S", "M3", m3)
            if m3 is None:
                raise Reject("format", "M3 dijatuhkan")
            t = pc(); server.on_m3(m3); t_srv += pc() - t
        res["ok"] = device.complete and server.complete
    except Reject as exc:
        res["error"], res["failed_at"] = exc.code, str(exc)
    res.update(device_ns=t_dev, server_ns=t_srv, channel=ch, bytes=ch.total_bytes)
    return res
