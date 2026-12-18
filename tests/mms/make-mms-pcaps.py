#!/usr/bin/env python3
"""Write synthetic MMS captures for the suricata-verify tests.

Usage: make-mms-pcaps.py <output directory>

The script needs only the Python standard library. It writes:

- mms-tase2.pcap: two TASE.2 (ICCP) associations between control
  centres. The first (10.0.0.1 to 10.0.0.2, port 102) authenticates with
  a password, reads TASE2_Version and Supported_Features, lists the
  variables of the bilateral table domain, reads Bilateral_Table_ID and
  an unknown variable, defines a data set and writes a data set transfer
  set, receives two information reports, then concludes and releases the
  association. The second (10.0.0.3) is refused, and its client aborts.
- mms-events.pcap: connections whose data is wrong in the ways the
  parser reports, and a connection that carries S7comm, not MMS, on port
  102.

All addresses, names and values are made up.
"""

import os
import struct
import sys

T0 = 1797501600  # 2026-12-17T10:00:00Z

MACS = {
    "10.0.0.1": "02:00:00:00:00:01",
    "10.0.0.2": "02:00:00:00:00:02",
    "10.0.0.3": "02:00:00:00:00:03",
    "10.0.0.4": "02:00:00:00:00:04",
}
SERVER = "10.0.0.2"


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

    def __init__(self, clock, client, sport, dport=102):
        self.clock = clock
        self.frames = []
        self.client = client
        self.sport = sport
        self.dport = dport
        self.seq = {True: 1000, False: 5000}  # keyed by "from client"

    def frame(self, from_client, flags, payload=b""):
        src, dst = (self.client, SERVER) if from_client else (SERVER, self.client)
        sport, dport = (self.sport, self.dport) if from_client else (self.dport, self.sport)
        seq = self.seq[from_client]
        ack = self.seq[not from_client] if flags & 0x10 else 0
        tcp = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags, 64240, 0, 0)
        pseudo = ip_bytes(src) + ip_bytes(dst) + struct.pack("!BBH", 0, 6, len(tcp) + len(payload))
        csum = checksum(pseudo + tcp + payload)
        tcp = tcp[:16] + struct.pack("!H", csum) + tcp[18:]
        total = 20 + len(tcp) + len(payload)
        ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, 0, 0x4000, 64, 6, 0, ip_bytes(src), ip_bytes(dst))
        ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
        eth = mac_bytes(MACS[dst]) + mac_bytes(MACS[src]) + b"\x08\x00"
        self.clock[0] += 0.01
        self.frames.append((T0 + self.clock[0], eth + ip + tcp + payload))
        advance = len(payload) + (1 if flags & 0x03 else 0)
        self.seq[from_client] = (seq + advance) & 0xFFFFFFFF

    def handshake(self):
        self.frame(True, 0x02)
        self.frame(False, 0x12)
        self.frame(True, 0x10)

    def send(self, from_client, payload):
        # At most 1460 octets per segment.
        for i in range(0, len(payload), 1460):
            self.frame(from_client, 0x18, payload[i:i + 1460])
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


# BER.

def tlv(tag, value):
    if isinstance(tag, int):
        tag = bytes([tag])
    n = len(value)
    if n < 0x80:
        length = bytes([n])
    elif n < 0x100:
        length = bytes([0x81, n])
    else:
        length = bytes([0x82, n >> 8, n & 0xFF])
    return tag + length + value


def integer(tag, n):
    b = n.to_bytes(max(1, (n.bit_length() + 8) // 8), "big", signed=True)
    return tlv(tag, b)


def oid(tag, dotted):
    arcs = [int(x) for x in dotted.split(".")]
    out = bytearray([arcs[0] * 40 + arcs[1]])
    for a in arcs[2:]:
        chunk = [a & 0x7F]
        a >>= 7
        while a:
            chunk.insert(0, 0x80 | (a & 0x7F))
            a >>= 7
        out += bytes(chunk)
    return tlv(tag, bytes(out))


def seq(*items):
    return b"".join(items)


# TPKT and COTP.

def tpkt(tpdu):
    return struct.pack("!BBH", 3, 0, 4 + len(tpdu)) + tpdu


def cotp_connect(code, dst_ref, src_ref):
    params = b"\xc1\x02\x00\x01" + b"\xc2\x02\x00\x01" + b"\xc0\x01\x0a"
    hdr = bytes([code]) + struct.pack("!HH", dst_ref, src_ref) + b"\x00" + params
    return tpkt(bytes([len(hdr)]) + hdr)


def dt(tsdu, seg=4096):
    out = b""
    chunks = [tsdu[i:i + seg] for i in range(0, len(tsdu), seg)] or [b""]
    for n, c in enumerate(chunks):
        eot = 0x80 if n + 1 == len(chunks) else 0x00
        out += tpkt(bytes([2, 0xF0, eot]) + c)
    return out


# Session and presentation.

def spdu(si, params):
    if len(params) < 255:
        return bytes([si, len(params)]) + params
    return bytes([si, 0xFF]) + struct.pack("!H", len(params)) + params


def pgi(code, value):
    if len(value) < 255:
        return bytes([code, len(value)]) + value
    return bytes([code, 0xFF]) + struct.pack("!H", len(value)) + value


def user_data(context, value):
    pdv = integer(0x02, context) + tlv(0xA0, value)
    return tlv(0x61, tlv(0x30, pdv))


def cp(acse):
    normal = seq(
        tlv(0x81, b"\x00\x00\x00\x01"),
        tlv(0x82, b"\x00\x00\x00\x01"),
        tlv(0xA4, seq(
            tlv(0x30, integer(0x02, 1) + oid(0x06, "2.2.1.0.1") + tlv(0x30, oid(0x06, "2.1.1"))),
            tlv(0x30, integer(0x02, 3) + oid(0x06, "1.0.9506.2.1") + tlv(0x30, oid(0x06, "2.1.1"))),
        )),
        user_data(1, acse),
    )
    return tlv(0x31, tlv(0xA0, tlv(0x80, b"\x01")) + tlv(0xA2, normal))


def cpa(acse):
    normal = seq(tlv(0x83, b"\x00\x00\x00\x01"), user_data(1, acse))
    return tlv(0x31, tlv(0xA0, tlv(0x80, b"\x01")) + tlv(0xA2, normal))


def cpr(acse):
    return tlv(0x30, tlv(0x83, b"\x00\x00\x00\x01") + user_data(1, acse))


SESSION_PARAMS = b"\x05\x06\x13\x01\x00\x16\x01\x02" + b"\x14\x02\x00\x02"


def connect_spdu(ppdu):
    return spdu(13, SESSION_PARAMS + pgi(193, ppdu))


def accept_spdu(ppdu):
    return spdu(14, SESSION_PARAMS + pgi(193, ppdu))


def refuse_spdu(reason, ppdu):
    return spdu(12, b"\x14\x02\x00\x02" + pgi(50, bytes([reason]) + ppdu))


def finish_spdu(ppdu):
    return spdu(9, pgi(193, ppdu))


def disconnect_spdu(ppdu):
    return spdu(10, pgi(193, ppdu))


def abort_spdu(ppdu):
    return spdu(25, b"\x11\x01\x03" + pgi(193, ppdu))


def data_spdu(*pdus):
    pdvs = b"".join(tlv(0x30, integer(0x02, 3) + tlv(0xA0, p)) for p in pdus)
    return b"\x01\x00\x01\x00" + tlv(0x61, pdvs)


# ACSE.

def user_information(mms):
    ext = oid(0x06, "2.1.1") + integer(0x02, 3) + tlv(0xA0, mms)
    return tlv(0xBE, tlv(0x28, ext))


def aarq(mms, password=None):
    v = seq(
        tlv(0xA1, oid(0x06, "1.0.9506.2.3")),
        tlv(0xA2, oid(0x06, "1.3.9999.1.2")),
        tlv(0xA3, integer(0x02, 2)),
        tlv(0xA6, oid(0x06, "1.3.9999.1.1")),
        tlv(0xA7, integer(0x02, 1)),
    )
    if password is not None:
        v += tlv(0x8A, b"\x06\x80") + oid(0x8B, "2.2.3.1") + tlv(0xAC, tlv(0x80, password))
    return tlv(0x60, v + user_information(mms))


def aare(mms, result, diagnostic=0):
    v = seq(
        tlv(0xA1, oid(0x06, "1.0.9506.2.3")),
        tlv(0xA2, integer(0x02, result)),
        tlv(0xA3, tlv(0xA1, integer(0x02, diagnostic))),
        tlv(0xA4, oid(0x06, "1.3.9999.1.2")),
        tlv(0xA5, integer(0x02, 2)),
    )
    if mms:
        v += user_information(mms)
    return tlv(0x61, v)


def rlrq():
    return tlv(0x62, integer(0x80, 0))


def rlre():
    return tlv(0x63, integer(0x80, 0))


def abrt():
    return tlv(0x64, integer(0x80, 1))


# MMS.

def vmd_name(item):
    return tlv(0x80, item.encode())


def dom_name(domain, item):
    return tlv(0xA1, tlv(0x1A, domain.encode()) + tlv(0x1A, item.encode()))


def list_of_variable(*names):
    return tlv(0xA0, b"".join(tlv(0x30, tlv(0xA0, n)) for n in names))


def confirmed_request(invoke_id, service):
    return tlv(0xA0, integer(0x02, invoke_id) + service)


def confirmed_response(invoke_id, service):
    return tlv(0xA1, integer(0x02, invoke_id) + service)


def initiate(tag):
    detail = seq(
        integer(0x80, 1),
        tlv(0x81, b"\x03\xee\x1c\x00\x00\x04\x08\x00\x00\x79\xef\x18"),
        tlv(0x82, b"\x03\xee\x1c\x00\x00\x04\x08\x00\x00\x79\xef\x18\x00\x00\x00\x00\x00\x00\x00\x00\x00"[:12]),
    )
    return tlv(tag, seq(
        integer(0x80, 32000),
        integer(0x81, 5),
        integer(0x82, 5),
        integer(0x83, 4),
        tlv(0xA4, detail),
    ))


def read(invoke_id, *names):
    return confirmed_request(invoke_id, tlv(0xA4, tlv(0xA1, list_of_variable(*names))))


def read_response(invoke_id, *results):
    return confirmed_response(invoke_id, tlv(0xA4, tlv(0xA1, b"".join(results))))


def visible(s):
    return tlv(0x8A, s.encode())


def structure(*v):
    return tlv(0xA2, b"".join(v))


def tase2_association(clock):
    s = TcpSession(clock, "10.0.0.1", 49152)
    s.handshake()
    s.send(True, cotp_connect(0xE0, 0, 0x0101))
    s.send(False, cotp_connect(0xD0, 0x0101, 0x0202))
    s.send(True, dt(connect_spdu(cp(aarq(initiate(0xA8), password=b"tase2-secret")))))
    s.send(False, dt(accept_spdu(cpa(aare(initiate(0xA9), 0)))))
    # TASE2_Version and Supported_Features, VMD-specific.
    s.send(True, dt(data_spdu(read(1, vmd_name("TASE2_Version"), vmd_name("Supported_Features")))))
    s.send(False, dt(data_spdu(read_response(
        1,
        structure(integer(0x85, 2000), integer(0x85, 8)),
        tlv(0x84, b"\x04\xf8\x00"),
    ))))
    # The variables of the bilateral table domain.
    gnl = tlv(0xA1, seq(
        tlv(0xA0, integer(0x80, 0)),
        tlv(0xA1, tlv(0x81, b"BT_CC_A")),
    ))
    s.send(True, dt(data_spdu(confirmed_request(2, gnl))))
    ids = b"".join(tlv(0x1A, n) for n in (
        b"Bilateral_Table_ID", b"LINE_101_P", b"LINE_101_Q", b"Transfer_Set_Name"))
    s.send(False, dt(data_spdu(confirmed_response(2, tlv(0xA1, tlv(0xA0, ids) + tlv(0x81, b"\x00"))))))
    # Bilateral_Table_ID, and a variable that does not exist.
    s.send(True, dt(data_spdu(read(3, dom_name("BT_CC_A", "Bilateral_Table_ID"),
                                   dom_name("BT_CC_A", "LINE_999_P")))))
    s.send(False, dt(data_spdu(read_response(3, visible("BLT_CC_A_2026"), integer(0x80, 10)))))
    # A data set, then the data set transfer set that reports it.
    define = tlv(0xAB, seq(
        dom_name("BT_CC_A", "DS_LINES"),
        list_of_variable(dom_name("BT_CC_A", "LINE_101_P"), dom_name("BT_CC_A", "LINE_101_Q")),
    ))
    s.send(True, dt(data_spdu(confirmed_request(4, define))))
    s.send(False, dt(data_spdu(confirmed_response(4, tlv(0x8B, b"")))))
    s.send(True, dt(data_spdu(read(5, dom_name("BT_CC_A", "Next_DSTransfer_Set")))))
    s.send(False, dt(data_spdu(read_response(5, structure(
        integer(0x85, 1), visible("BT_CC_A"), visible("DSTrans1"))))))
    write = tlv(0xA5, seq(
        list_of_variable(dom_name("BT_CC_A", "DSTrans1")),
        tlv(0xA0, structure(
            structure(integer(0x85, 1), visible("BT_CC_A"), visible("DS_LINES")),
            integer(0x85, 0), integer(0x85, 10), integer(0x85, 0),
            tlv(0x84, b"\x03\x48"),
            tlv(0x83, b"\xff"),
        )),
    ))
    s.send(True, dt(data_spdu(confirmed_request(6, write))))
    s.send(False, dt(data_spdu(confirmed_response(6, tlv(0xA5, tlv(0x81, b""))))))
    # Two reports of the transfer set.
    for n, (p, q) in enumerate(((412.5, 35.0), (415.0, 36.25))):
        report = tlv(0xA3, tlv(0xA0, seq(
            list_of_variable(
                vmd_name("Transfer_Set_Name"),
                vmd_name("DSConditions_Detected"),
                vmd_name("Transfer_Set_Time_Stamp"),
                dom_name("BT_CC_A", "LINE_101_P"),
                dom_name("BT_CC_A", "LINE_101_Q"),
            ),
            tlv(0xA0, seq(
                structure(integer(0x85, 1), visible("BT_CC_A"), visible("DSTrans1")),
                tlv(0x84, b"\x03\x08"),
                integer(0x85, T0 + 60 * (n + 1)),
                tlv(0x87, b"\x08" + struct.pack("!f", p)),
                tlv(0x87, b"\x08" + struct.pack("!f", q)),
            )),
        )))
        s.send(False, dt(data_spdu(report)))
    # Conclude, then release.
    s.send(True, dt(data_spdu(tlv(0x8B, b""))))
    s.send(False, dt(data_spdu(tlv(0x8C, b""))))
    s.send(True, dt(finish_spdu(user_data(1, rlrq()))))
    s.send(False, dt(disconnect_spdu(user_data(1, rlre()))))
    s.close()
    return s.frames


def tase2_refused(clock):
    s = TcpSession(clock, "10.0.0.3", 49153)
    s.handshake()
    s.send(True, cotp_connect(0xE0, 0, 0x0303))
    s.send(False, cotp_connect(0xD0, 0x0303, 0x0404))
    s.send(True, dt(connect_spdu(cp(aarq(initiate(0xA8))))))
    # Rejected permanently: called AP title not recognised.
    s.send(False, dt(refuse_spdu(2, cpr(aare(b"", 1, 7)))))
    aru = tlv(0xA0, seq(
        tlv(0xA0, tlv(0x30, integer(0x02, 1) + oid(0x06, "2.1.1"))),
        user_data(1, abrt()),
    ))
    s.send(True, dt(abort_spdu(aru)))
    s.close()
    return s.frames


def events(clock):
    frames = []
    # One connection, each TSDU wrong in another way.
    s = TcpSession(clock, "10.0.0.4", 49154)
    s.handshake()
    s.send(True, cotp_connect(0xE0, 0, 0x0505))
    s.send(False, cotp_connect(0xD0, 0x0505, 0x0606))
    # A valid read, to have the flow detected as MMS.
    s.send(True, dt(data_spdu(read(1, vmd_name("TASE2_Version")))))
    # Not a session SPDU.
    s.send(True, dt(b"\x63\x00"))
    # A connect SPDU whose user data is not a presentation PPDU.
    s.send(True, dt(connect_spdu(b"\x04\x02\xde\xad")))
    # A presentation data value that is neither MMS nor ACSE.
    s.send(True, dt(data_spdu(tlv(0x30, b"\x02\x01\x00"))))
    # A write without values.
    s.send(True, dt(data_spdu(confirmed_request(2, tlv(0xA5, list_of_variable(vmd_name("X")))))))
    # A data TPDU whose header is longer than the TPKT.
    s.send(True, tpkt(b"\x09\xf0\x80"))
    # A TSDU longer than the test's max-tsdu-size (1024 octets).
    s.send(True, dt(data_spdu(read(3, *[vmd_name("POINT_%03d" % n) for n in range(150)])), seg=512))
    # And a valid read after it.
    s.send(True, dt(data_spdu(read(4, vmd_name("TASE2_Version")))))
    # Data that is not a TPKT.
    s.send(True, b"GET / HTTP/1.1\r\n\r\n")
    s.close()
    frames += s.frames

    # S7comm on port 102: a job after the COTP connection.
    s = TcpSession(clock, "10.0.0.4", 49155)
    s.handshake()
    s.send(True, cotp_connect(0xE0, 0, 0x0007))
    s.send(False, cotp_connect(0xD0, 0x0007, 0x0008))
    s7 = bytes.fromhex("32010000000000080000f0000001000101e0")
    s.send(True, dt(s7))
    s.send(False, dt(bytes.fromhex("320300000000000800000000f0000001000101e0")))
    s.close()
    frames += s.frames
    return frames


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else "."
    clock = [0.0]
    frames = tase2_association(clock)
    clock[0] += 1
    frames += tase2_refused(clock)
    write_pcap(os.path.join(out, "mms-tase2.pcap"), frames)
    clock = [0.0]
    write_pcap(os.path.join(out, "mms-events.pcap"), events(clock))


if __name__ == "__main__":
    main()
