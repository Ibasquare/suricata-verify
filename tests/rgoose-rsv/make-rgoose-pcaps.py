#!/usr/bin/env python3
"""Write synthetic R-GOOSE and R-SV messages (IEC 61850-90-5) to pcap files.

The messages follow the layout that libiec61850 1.6.1 sends and reads
(src/r_session/r_session.c), with made-up addresses, references and
keys. They cover what the libiec61850 captures do not: version 1
headers, two APDUs in one message, padding, a simulated GOOSE APDU
without goID, two ASDUs in one savPdu, and the app-layer events.

Usage: make-rgoose-pcaps.py <output directory>
"""

import struct
import sys

T0 = 1797588000  # 2026-12-18T10:00:00Z
PUBLISHER = bytes([10, 0, 61, 1])
GROUP = bytes([239, 192, 0, 1])

SPDU_TUNNELLED = 0xA0
SPDU_GOOSE = 0xA1
SPDU_SV = 0xA2
APDU_GOOSE = 0x81
APDU_SV = 0x82


def tlv(tag, value):
    assert len(value) < 128
    return bytes([tag, len(value)]) + value


def goose_apdu(gocbref, datset, goid, stnum, sqnum, trip, simulation=False):
    pdu = tlv(0x80, gocbref) + tlv(0x81, struct.pack(">H", 2000)) + tlv(0x82, datset)
    if goid is not None:
        pdu += tlv(0x83, goid)
    pdu += tlv(0x84, struct.pack(">II", T0, 0x0000000A))
    pdu += tlv(0x85, bytes([stnum])) + tlv(0x86, bytes([sqnum]))
    pdu += tlv(0x87, bytes([0xFF if simulation else 0x00]))
    pdu += tlv(0x88, bytes([2])) + tlv(0x89, b"\x00") + tlv(0x8A, b"\x02")
    pdu += tlv(0xAB, tlv(0x83, bytes([1 if trip else 0])) + tlv(0x84, b"\x03\x00"))
    return tlv(0x61, pdu)


def sv_asdu(svid, smpcnt):
    samples = b"".join(struct.pack(">iI", v, 0) for v in (1200, -600))
    asdu = tlv(0x80, svid) + tlv(0x82, struct.pack(">H", smpcnt))
    asdu += tlv(0x83, struct.pack(">I", 1)) + tlv(0x85, b"\x02") + tlv(0x87, samples)
    return tlv(0x30, asdu)


def sv_apdu(asdus):
    seq = b"".join(asdus)
    return tlv(0x60, tlv(0x80, bytes([len(asdus)])) + tlv(0xA2, seq))


def element(apdu_type, appid, apdu, simulation=False):
    # libiec61850 sends the APDU length plus 2.
    return struct.pack(">BBHH", apdu_type, 1 if simulation else 0, appid, len(apdu) + 2) + apdu


def message(spdu_id, number, payload, version=2, key_id=7, enc=0, sig=2, iv=b"",
            padding=None, signature=b"\x85\x10" + bytes(range(16)), payload_length=None):
    """A CLTP unit data TPDU and a session SPDU of the given version."""
    if version == 1:
        sec = struct.pack(">IhBBI", T0, 60, enc, sig, key_id)
    else:
        sec = struct.pack(">IhIB", T0, 60, key_id, len(iv)) + iv
    n = len(payload) if payload_length is None else payload_length
    body = struct.pack(">IH", number, version) + sec + struct.pack(">I", n) + payload
    if padding is not None:
        body += bytes([0xAF, padding]) + b"\x00" * padding
    body += signature
    common = struct.pack(">BB", 0x80, 18) + struct.pack(">I", len(body)) + body
    return bytes([0x01, 0x40, spdu_id, 24]) + common


def udp(payload, sport=61000, src=PUBLISHER, dst=GROUP):
    u = struct.pack(">HHHH", sport, 102, 8 + len(payload), 0) + payload
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(u), 1, 0, 16, 17, 0, src, dst)
    s = sum(struct.unpack(">10H", ip))
    s = (s & 0xFFFF) + (s >> 16)
    s = (s & 0xFFFF) + (s >> 16)
    ip = ip[:10] + struct.pack(">H", ~s & 0xFFFF) + ip[12:]
    mac = bytes([0x01, 0x00, 0x5E, dst[1] & 0x7F, dst[2], dst[3]])
    return mac + bytes.fromhex("020a003d0001") + b"\x08\x00" + ip + u


def write(path, frames):
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for i, frame in enumerate(frames):
            f.write(struct.pack("<IIII", T0, i * 1000, len(frame), len(frame)))
            f.write(frame)


TRIP = (b"SUB2PROT/LLN0$GO$gcbTrip", b"SUB2PROT/LLN0$dsTrip", b"SUB2_TRIP")
BLOCK = (b"SUB2PROT/LLN0$GO$gcbBlock", b"SUB2PROT/LLN0$dsBlock", None)
SVID = b"SUB2MU01/LLN0$MS$smv1"


def valid():
    trip = element(APDU_GOOSE, 0x3001, goose_apdu(*TRIP, stnum=5, sqnum=0, trip=True))
    block = element(APDU_GOOSE, 0x3002,
                    goose_apdu(*BLOCK, stnum=1, sqnum=3, trip=False, simulation=True),
                    simulation=True)
    two_asdus = sv_apdu([sv_asdu(SVID, 3999), sv_asdu(SVID, 0)])
    return [
        # Version 1, HMAC-SHA256-128, two GOOSE APDUs and padding.
        udp(message(SPDU_GOOSE, 1, trip + block, version=1, sig=2, padding=4)),
        # Version 2, a simulated GOOSE APDU without goID.
        udp(message(SPDU_GOOSE, 2, block)),
        # Version 1, an savPdu with two ASDUs, no signature.
        udp(message(SPDU_SV, 4000000001, element(APDU_SV, 0x4002, two_asdus), version=1,
                    key_id=9, sig=0, signature=b""), sport=61001),
        # Version 2, AES-128-GCM: the payload is encrypted.
        udp(message(SPDU_SV, 4000000002, bytes(range(0x20, 0x60)), key_id=9,
                    iv=bytes(range(12))), sport=61001),
    ]


def invalid():
    good = element(APDU_GOOSE, 0x3001, goose_apdu(*TRIP, stnum=5, sqnum=1, trip=True))
    ok = message(SPDU_GOOSE, 10, good)
    no_common = bytearray(ok)
    no_common[4] = 0x81
    v3 = bytearray(ok)
    v3[15] = 3
    return [
        udp(ok),
        # A CLTP TPDU that is not unit data.
        udp(bytes([0x01, 0x80]) + ok[2:]),
        # The common header tag is missing.
        udp(bytes(no_common)),
        # The message ends inside the session header.
        udp(ok[:20]),
        # A tunnelled SPDU on the R-GOOSE flow.
        udp(message(SPDU_TUNNELLED, 11, b"")),
        # Version 3.
        udp(bytes(v3)),
        # A payload length larger than the message.
        udp(message(SPDU_GOOSE, 12, good, payload_length=1000)),
        # A payload that the header says is clear, but is not GOOSE.
        udp(message(SPDU_GOOSE, 13, b"\x81\x00\x30\x01\x00\x06\x30\x04\x02\x01\x01\x00")),
        # An R-GOOSE message on an R-SV flow.
        udp(message(SPDU_SV, 20, element(APDU_SV, 0x4001, sv_apdu([sv_asdu(SVID, 1)]))),
            sport=61001),
        udp(ok, sport=61001),
    ]


def main():
    out = sys.argv[1]
    write(out + "/rgoose-valid.pcap", valid())
    write(out + "/rgoose-invalid.pcap", invalid())


if __name__ == "__main__":
    main()
