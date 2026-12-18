#!/usr/bin/env python3
"""Write synthetic IEC 60870-5-104 captures for the suricata-verify tests.

Usage: make-iec104-pcaps.py <output directory>

The script needs only the Python standard library. It writes:

- iec104-session.pcap: one controlling station (10.0.0.1) talking to a
  controlled station (10.0.0.2, port 2404): STARTDT, a station
  interrogation answered with single points, double points with time,
  floats and counters, a select-before-operate single command, a double
  command with time that is refused, a float set-point, a clock
  synchronisation, a spontaneous float with time, TESTFR and STOPDT.
  Several APDUs share TCP segments and one APDU is split across two.
- iec104-invalid.pcap: a second connection whose APDUs are wrong in the
  ways the parser reports, ending with data that is not IEC 104.

All addresses, names and values are made up.
"""

import os
import struct
import sys

T0 = 1797501600  # 2026-12-17T10:00:00Z

CLIENT = ("10.0.0.1", "02:00:00:00:00:01")
SERVER = ("10.0.0.2", "02:00:00:00:00:02")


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


class TcpSession:
    """A TCP connection that records Ethernet frames."""

    def __init__(self, sport, dport=2404):
        self.frames = []
        self.time = 0.0
        self.sport = sport
        self.dport = dport
        self.seq = {True: 1000, False: 5000}  # keyed by "from client"

    def frame(self, from_client, flags, payload=b""):
        src, dst = (CLIENT, SERVER) if from_client else (SERVER, CLIENT)
        sport, dport = (self.sport, self.dport) if from_client else (self.dport, self.sport)
        seq = self.seq[from_client]
        ack = self.seq[not from_client] if flags & 0x10 else 0
        tcp = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags, 64240, 0, 0)
        pseudo = ip_bytes(src[0]) + ip_bytes(dst[0]) + struct.pack("!BBH", 0, 6, len(tcp) + len(payload))
        csum = checksum(pseudo + tcp + payload)
        tcp = tcp[:16] + struct.pack("!H", csum) + tcp[18:]
        total = 20 + len(tcp) + len(payload)
        ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, 0, 0x4000, 64, 6, 0, ip_bytes(src[0]), ip_bytes(dst[0]))
        ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
        eth = mac_bytes(dst[1]) + mac_bytes(src[1]) + b"\x08\x00"
        self.time += 0.01
        self.frames.append((T0 + self.time, eth + ip + tcp + payload))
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
    with open(path, "wb") as out:
        out.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for ts, data in frames:
            sec = int(ts)
            usec = int(round((ts - sec) * 1e6))
            out.write(struct.pack("<IIII", sec, usec, len(data), len(data)))
            out.write(data)


# APDU builders.

def apdu(control, asdu=b""):
    return bytes([0x68, 4 + len(asdu)]) + control + asdu


def u_frame(function):
    return apdu(bytes([function, 0, 0, 0]))


STARTDT_ACT, STARTDT_CON = u_frame(0x07), u_frame(0x0B)
STOPDT_ACT, STOPDT_CON = u_frame(0x13), u_frame(0x23)
TESTFR_ACT, TESTFR_CON = u_frame(0x43), u_frame(0x83)


def s_frame(recv_seq):
    return apdu(struct.pack("<HH", 0x01, recv_seq << 1))


class Station:
    """Keeps the send and receive sequence numbers of one side."""

    def __init__(self):
        self.send_seq = 0
        self.recv_seq = 0

    def i_frame(self, asdu_bytes):
        control = struct.pack("<HH", self.send_seq << 1, self.recv_seq << 1)
        self.send_seq += 1
        return apdu(control, asdu_bytes)


def asdu(type_id, cot, objects, sq=False, ca=1, originator=0, test=False, negative=False, count=None):
    """objects: list of (ioa, element bytes); with sq, only the first ioa is used."""
    n = len(objects) if count is None else count
    cot_octet = cot | (0x40 if negative else 0) | (0x80 if test else 0)
    out = bytes([type_id, (0x80 if sq else 0) | n, cot_octet, originator]) + struct.pack("<H", ca)
    if sq:
        out += struct.pack("<I", objects[0][0])[:3]
        for _, element in objects:
            out += element
    else:
        for ioa, element in objects:
            out += struct.pack("<I", ioa)[:3] + element
    return out


def cp56(seconds_after_t0, ms=0, invalid=False):
    # T0 is 2026-12-17 10:00:00.
    total_ms = seconds_after_t0 * 1000 + ms
    minute = (total_ms // 60000) % 60
    hour = 10 + total_ms // 3600000
    millis = total_ms % 60000
    return struct.pack("<H", millis) + bytes([minute | (0x80 if invalid else 0), hour, 17, 12, 26])


def qds(invalid=False, not_topical=False):
    return bytes([(0x80 if invalid else 0) | (0x40 if not_topical else 0)])


def session_pcap():
    s = TcpSession(40404)
    client, server = Station(), Station()
    s.handshake()

    s.send(True, STARTDT_ACT)
    s.send(False, STARTDT_CON)

    # Station interrogation.
    s.send(True, client.i_frame(asdu(100, 6, [(0, b"\x14")])))
    server.recv_seq = 1
    reply = server.i_frame(asdu(100, 7, [(0, b"\x14")]))
    # Single points 100 to 103 as a sequence.
    reply += server.i_frame(asdu(1, 20, [(100, b"\x01"), (101, b"\x00"), (102, b"\x01"), (103, b"\x90")], sq=True))
    s.send(False, reply)
    # Double point with time; floats; counter; end of interrogation.
    s.send(False, server.i_frame(asdu(31, 20, [(200, b"\x02" + cp56(1, 250))])))
    s.send(False, server.i_frame(asdu(13, 20, [
        (300, struct.pack("<f", 49.98) + qds()),
        (301, struct.pack("<f", 231.5) + qds(invalid=True, not_topical=True)),
    ])))
    s.send(False, server.i_frame(asdu(15, 20, [(400, struct.pack("<i", 123456) + b"\x04")])))
    s.send(False, server.i_frame(asdu(100, 10, [(0, b"\x14")])))
    client.recv_seq = server.send_seq
    s.send(True, s_frame(client.recv_seq))

    # Select, then execute, single command ON at IOA 5000.
    s.send(True, client.i_frame(asdu(45, 6, [(5000, b"\x81")], originator=3)))
    server.recv_seq = client.send_seq
    s.send(False, server.i_frame(asdu(45, 7, [(5000, b"\x81")], originator=3)))
    s.send(True, client.i_frame(asdu(45, 6, [(5000, b"\x01")], originator=3)))
    server.recv_seq = client.send_seq
    s.send(False, server.i_frame(asdu(45, 7, [(5000, b"\x01")], originator=3))
           + server.i_frame(asdu(45, 10, [(5000, b"\x01")], originator=3)))

    # Double command OFF with time at IOA 6000, refused.
    s.send(True, client.i_frame(asdu(59, 6, [(6000, b"\x01" + cp56(5))])))
    server.recv_seq = client.send_seq
    s.send(False, server.i_frame(asdu(59, 7, [(6000, b"\x01" + cp56(5))], negative=True)))

    # Float set-point at IOA 7000, split across two segments.
    setpoint = client.i_frame(asdu(50, 6, [(7000, struct.pack("<f", 0.5) + b"\x00")]))
    s.send(True, setpoint[:7])
    s.send(True, setpoint[7:])
    server.recv_seq = client.send_seq
    s.send(False, server.i_frame(asdu(50, 7, [(7000, struct.pack("<f", 0.5) + b"\x00")])))

    # Clock synchronisation.
    s.send(True, client.i_frame(asdu(103, 6, [(0, cp56(8))])))
    server.recv_seq = client.send_seq
    s.send(False, server.i_frame(asdu(103, 7, [(0, cp56(8))])))

    # Spontaneous float with time, flagged as a test.
    s.send(False, server.i_frame(asdu(36, 3, [(302, struct.pack("<f", 50.01) + qds() + cp56(9, 500))], test=True)))
    client.recv_seq = server.send_seq
    s.send(True, s_frame(client.recv_seq))

    s.send(True, TESTFR_ACT)
    s.send(False, TESTFR_CON)
    s.send(True, STOPDT_ACT)
    s.send(False, STOPDT_CON)
    s.close()
    return s.frames


def invalid_pcap():
    s = TcpSession(40405)
    client = Station()
    s.handshake()
    s.send(True, STARTDT_ACT)
    s.send(False, STARTDT_CON)
    # Unknown type identification 200.
    s.send(True, client.i_frame(asdu(200, 6, [(1, b"\x01")])))
    # Two objects announced, one present.
    s.send(True, client.i_frame(asdu(45, 6, [(5000, b"\x01")], count=2)))
    # A U frame with two functions at once.
    s.send(True, u_frame(0x0F))
    # Length 254: one more than IEC 60870-5-104 allows.
    big = asdu(1, 3, [(1000 + n, b"\x00") for n in range(61)])
    s.send(True, client.i_frame(big))
    # Not IEC 104 at all.
    s.send(True, b"GET / HTTP/1.1\r\nHost: rtu\r\n\r\n")
    s.close()
    return s.frames


def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else "."
    write_pcap(os.path.join(outdir, "iec104-session.pcap"), session_pcap())
    write_pcap(os.path.join(outdir, "iec104-invalid.pcap"), invalid_pcap())


if __name__ == "__main__":
    main()
