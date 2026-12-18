#!/usr/bin/env python3
"""Write synthetic IEEE C37.118.2 captures for the suricata-verify tests.

Usage: make-c37118-pcaps.py <output directory>

The script needs only the Python standard library. It writes:

- c37118-udp.pcap: a wide-area measurement system over UDP. Three PMUs
  (10.0.1.11, .12 and .13) send their CFG-2 then data frames at 10 frames
  per second to a PDC (10.0.0.2) on port 4712: two in floating-point
  polar format, one in 16-bit integer polar format. The PDC sends a CFG-3
  for its output stream, which carries the first two PMUs, then
  concentrated data frames to a control centre (10.0.0.1) on port 4713.
  In the last two of them the second PMU is missing: its block has the
  data error code 2 and NaN values.
- c37118-events.pcap: a TCP connection between a PDC and a PMU, and a
  UDP flow, whose frames are wrong in the ways the parser reports.

All addresses, names and values are made up.
"""

import math
import os
import struct
import sys

T0 = 1797588000  # 2026-12-18T10:00:00Z
TIME_BASE = 1000000

MACS = {
    "10.0.0.1": "02:00:00:00:00:01",
    "10.0.0.2": "02:00:00:00:00:02",
    "10.0.0.3": "02:00:00:00:00:03",
    "10.0.1.11": "02:00:00:00:01:11",
    "10.0.1.12": "02:00:00:00:01:12",
    "10.0.1.13": "02:00:00:00:01:13",
}


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def ip_bytes(ip):
    return bytes(int(x) for x in ip.split("."))


def mac_bytes(mac):
    return bytes(int(x, 16) for x in mac.split(":"))


def ip_frame(src, dst, proto, segment):
    total = 20 + len(segment)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, 0, 0x4000, 64, proto, 0,
                     ip_bytes(src), ip_bytes(dst))
    ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
    eth = mac_bytes(MACS[dst]) + mac_bytes(MACS[src]) + b"\x08\x00"
    return eth + ip + segment


def udp(clock, src, sport, dst, dport, payload):
    seg = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    pseudo = ip_bytes(src) + ip_bytes(dst) + struct.pack("!BBH", 0, 17, len(seg))
    seg = seg[:6] + struct.pack("!H", checksum(pseudo + seg) or 0xFFFF) + seg[8:]
    return (T0 + clock, ip_frame(src, dst, 17, seg))


class TcpSession:
    """A TCP connection that records Ethernet frames."""

    def __init__(self, clock, client, sport, server, dport):
        self.clock = clock
        self.frames = []
        self.client = client
        self.server = server
        self.sport = sport
        self.dport = dport
        self.seq = {True: 1000, False: 5000}  # keyed by "from client"

    def frame(self, from_client, flags, payload=b""):
        src, dst = (self.client, self.server) if from_client else (self.server, self.client)
        sport, dport = (self.sport, self.dport) if from_client else (self.dport, self.sport)
        seq = self.seq[from_client]
        ack = self.seq[not from_client] if flags & 0x10 else 0
        tcp = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags, 64240, 0, 0)
        pseudo = ip_bytes(src) + ip_bytes(dst) + struct.pack("!BBH", 0, 6, len(tcp) + len(payload))
        csum = checksum(pseudo + tcp + payload)
        tcp = tcp[:16] + struct.pack("!H", csum) + tcp[18:]
        self.clock[0] += 0.01
        self.frames.append((T0 + self.clock[0], ip_frame(src, dst, 6, tcp + payload)))
        advance = len(payload) + (1 if flags & 0x03 else 0)
        self.seq[from_client] = (seq + advance) & 0xFFFFFFFF

    def handshake(self):
        self.frame(True, 0x02)
        self.frame(False, 0x12)
        self.frame(True, 0x10)

    def send(self, from_client, payload):
        self.frame(from_client, 0x18, payload)
        self.frame(not from_client, 0x10)

    def close(self):
        self.frame(True, 0x11)
        self.frame(False, 0x11)
        self.frame(True, 0x10)


def write_pcap(path, frames):
    frames = sorted(frames, key=lambda f: f[0])
    with open(path, "wb") as out:
        out.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for ts, data in frames:
            sec = int(ts)
            usec = int(round((ts - sec) * 1e6))
            out.write(struct.pack("<IIII", sec, usec, len(data), len(data)))
            out.write(data)


# C37.118.2 frames.

DATA, HEADER, CFG1, CFG2, COMMAND, CFG3 = range(6)


def crc_ccitt(data):
    """CRC-CCITT of C37.118.2 Annex B."""
    crc = 0xFFFF
    for b in data:
        crc ^= b << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) & 0xFFFF if crc & 0x8000 else (crc << 1) & 0xFFFF
    return crc


def frame(frame_type, idcode, body, soc=T0, fracsec=0, version=2, chk=None):
    """A frame: common header, body and checksum."""
    sync = 0xAA00 | frame_type << 4 | version
    size = 14 + len(body) + 2
    data = struct.pack("!HHHII", sync, size, idcode, soc, fracsec) + body
    if chk is None:
        chk = crc_ccitt(data)
    return data + struct.pack("!H", chk)


def command(idcode, code):
    return frame(COMMAND, idcode, struct.pack("!H", code))


def name16(name):
    return name.encode().ljust(16)


def cfg2(idcode, station, fmt, phasors, analogs=(), digitals=0, fnom_50=True,
         cfgcnt=1, rate=10, num_pmu=1):
    """A CFG-2 for a stream of one PMU, with 16-bit names and units."""
    body = struct.pack("!IH", TIME_BASE, num_pmu)
    body += name16(station) + struct.pack("!HHHHH", idcode, fmt, len(phasors), len(analogs), digitals)
    for n in list(phasors) + list(analogs):
        body += name16(n)
    for d in range(16 * digitals):
        body += name16("BIT%02d" % d)
    # PHUNIT: voltage, 10^-5 V per bit; ANUNIT: point on wave; DIGUNIT.
    body += struct.pack("!I", 0x00000064) * len(phasors)
    body += struct.pack("!I", 0x00000001) * len(analogs)
    body += struct.pack("!I", 0x0000FFFF) * digitals
    body += struct.pack("!HH", 1 if fnom_50 else 0, cfgcnt)
    body += struct.pack("!h", rate)
    return frame(CFG2, idcode, body)


def name8(name):
    return bytes([len(name)]) + name.encode()


def cfg3(idcode, pmus, rate=10):
    """An unfragmented CFG-3: C37.118.2-2011 Table 10."""
    body = struct.pack("!HIH", 0, TIME_BASE, len(pmus))
    for p in pmus:
        body += name8(p["station"]) + struct.pack("!H", p["idcode"]) + p["guid"]
        body += struct.pack("!HHHH", 0x000F, 1, 0, 0)
        body += name8("V1")
        # PHSCALE: flags (positive sequence voltage), scale, angle offset.
        body += struct.pack("!Iff", 0x00000400, 1.0, 0.0)
        body += struct.pack("!fff", p["lat"], p["lon"], p["elev"])
        body += b"M" + struct.pack("!ii", 0, 0)
        body += struct.pack("!HH", 1, 1)
    body += struct.pack("!h", rate)
    return frame(CFG3, idcode, body)


def float_polar_block(stat, magnitude, angle_deg, freq, rocof):
    return struct.pack("!Hffff", stat, magnitude, math.radians(angle_deg), freq, rocof)


def wams(clock):
    """PMUs to a PDC on UDP 4712, the PDC to a control centre on 4713."""
    frames = []
    pmus = [
        ("10.0.1.11", 7101, "POSTE A 400", 0.0),
        ("10.0.1.12", 7102, "POSTE B 400", -12.0),
    ]
    for n, (ip, idcode, station, _) in enumerate(pmus):
        frames.append(udp(clock + 0.001 * n, ip, 50000 + n, "10.0.0.2", 4712,
                          cfg2(idcode, station, 0x000F, ["V1"])))
    # A PMU in 16-bit integer polar format.
    frames.append(udp(clock + 0.003, "10.0.1.13", 50002, "10.0.0.2", 4712,
                      cfg2(7103, "POSTE C 225", 0x0001, ["V1"])))
    frames.append(udp(clock + 0.004, "10.0.0.2", 51000, "10.0.0.1", 4713, cfg3(7000, [
        {"station": "POSTE A 400", "idcode": 7101, "guid": bytes(range(0x10, 0x20)),
         "lat": 48.7, "lon": 2.1, "elev": 90.0},
        {"station": "POSTE B 400", "idcode": 7102, "guid": bytes(range(0x20, 0x30)),
         "lat": 45.75, "lon": 4.85, "elev": 170.0},
    ])))
    for k in range(5):
        t = clock + 0.1 * (k + 1)
        fracsec = 100000 * k
        freq = 50.0 - 0.001 * k
        for n, (ip, idcode, _, angle) in enumerate(pmus):
            body = float_polar_block(0x0000, 231000.0, angle, freq, -0.01)
            frames.append(udp(t + 0.001 * n, ip, 50000 + n, "10.0.0.2", 4712,
                              frame(DATA, idcode, body, fracsec=fracsec)))
        # STAT, magnitude 14000, angle -0.5236 rad, FREQ -15 mHz, DFREQ 3.
        body = struct.pack("!HHhhh", 0x0000, 14000, -5236, -15, 3)
        frames.append(udp(t + 0.003, "10.0.1.13", 50002, "10.0.0.2", 4712,
                          frame(DATA, 7103, body, fracsec=fracsec)))
        # The PDC's output: PMU B is missing from the last two sets.
        body = float_polar_block(0x0000, 231000.0, 0.0, freq, -0.01)
        if k < 3:
            body += float_polar_block(0x0000, 231000.0, -12.0, freq, -0.01)
        else:
            nan = float("nan")
            body += struct.pack("!Hffff", 0x8000, nan, nan, nan, nan)
        frames.append(udp(t + 0.05, "10.0.0.2", 51000, "10.0.0.1", 4713,
                          frame(DATA, 7000, body, fracsec=fracsec)))
    return frames


def events(clock):
    frames = []
    s = TcpSession(clock, "10.0.0.1", 50001, "10.0.0.2", 4712)
    s.handshake()
    s.send(True, command(7201, 5))
    s.send(False, cfg2(7201, "POSTE D 400", 0x000F, ["V1"]))
    # A command whose checksum is wrong.
    good = command(7201, 2)
    s.send(True, good[:-2] + struct.pack("!H", crc_ccitt(good[:-2]) ^ 0xFFFF))
    # A reserved command code.
    s.send(True, command(7201, 7))
    data = float_polar_block(0x0000, 231000.0, 0.0, 50.0, 0.0)
    s.send(False, frame(DATA, 7201, data))
    # A data frame four octets longer than the configuration says.
    s.send(False, frame(DATA, 7201, data + b"\0\0\0\0"))
    # A frame of the reserved type 6.
    s.send(False, frame(6, 7201, b""))
    # A CFG-2 whose NUM_PMU says two PMUs but that carries one.
    bad = bytearray(cfg2(7201, "POSTE D 400", 0x000F, ["V1"])[:-2])
    bad[18:20] = struct.pack("!H", 2)
    s.send(False, bytes(bad) + struct.pack("!H", crc_ccitt(bytes(bad))))
    # Data that is not a frame: the parser stops on this side.
    s.send(False, b"\x16\x03\x01\x00\x05hello")
    s.close()
    frames += s.frames

    t = clock[0] + 0.1
    # A data frame of a stream whose configuration is not seen.
    frames.append(udp(t, "10.0.0.3", 50003, "10.0.0.2", 4713,
                      frame(DATA, 7301, float_polar_block(0x2000, 231000.0, 5.0, 50.0, 0.0))))
    # FRAMESIZE smaller than a header and a checksum.
    frames.append(udp(t + 0.1, "10.0.0.3", 50003, "10.0.0.2", 4713,
                      struct.pack("!HHH", 0xAA02, 12, 7301) + b"\0" * 6))
    # A frame longer than its datagram.
    whole = frame(DATA, 7301, float_polar_block(0x0000, 231000.0, 5.0, 50.0, 0.0))
    frames.append(udp(t + 0.2, "10.0.0.3", 50003, "10.0.0.2", 4713, whole[:20]))
    # The flow goes on.
    frames.append(udp(t + 0.3, "10.0.0.3", 50003, "10.0.0.2", 4713, whole))
    return frames


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else "."
    write_pcap(os.path.join(out, "c37118-udp.pcap"), wams(0.0))
    write_pcap(os.path.join(out, "c37118-events.pcap"), events([0.0]))


if __name__ == "__main__":
    main()
