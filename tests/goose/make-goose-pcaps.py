#!/usr/bin/env python3
"""Write synthetic IEC 61850-8-1 GOOSE frames to pcap files.

The frames are built by hand from the standard, with made-up names and
addresses, so the captures carry no data from a real installation.
"""

import struct
import sys

ETH_P_8021Q = 0x8100
ETH_P_GOOSE = 0x88B8
DST = bytes.fromhex("010ccd010001")
SRC = bytes.fromhex("0230a7000001")
SRC2 = bytes.fromhex("0230a70000ee")


def ber_len(n):
    if n < 0x80:
        return bytes([n])
    if n < 0x100:
        return bytes([0x81, n])
    return bytes([0x82]) + struct.pack(">H", n)


def tlv(tag, value):
    return bytes([tag]) + ber_len(len(value)) + value


def ber_int(n):
    """Two's complement content of a BER INTEGER."""
    length = 1
    while True:
        try:
            return n.to_bytes(length, "big", signed=True)
        except OverflowError:
            length += 1


def utc_time(secs, usecs, quality=0x0A):
    fraction = (usecs << 24) // 1_000_000
    return struct.pack(">I", secs) + fraction.to_bytes(3, "big") + bytes([quality])


def bit_string(bits):
    """Content of a BIT STRING from a string of 0 and 1."""
    unused = (8 - len(bits) % 8) % 8
    padded = bits + "0" * unused
    data = bytes(int(padded[i:i + 8], 2) for i in range(0, len(padded), 8))
    return bytes([unused]) + data


# MMS Data CHOICE (ISO 9506-2)
def d_array(*items):
    return tlv(0xA1, b"".join(items))


def d_struct(*items):
    return tlv(0xA2, b"".join(items))


def d_bool(b):
    return tlv(0x83, b"\xff" if b else b"\x00")


def d_bits(bits):
    return tlv(0x84, bit_string(bits))


def d_int(n):
    return tlv(0x85, ber_int(n))


def d_uint(n):
    return tlv(0x86, ber_int(n))


def d_float(f):
    return tlv(0x87, b"\x08" + struct.pack(">f", f))


def d_vstring(s):
    return tlv(0x8A, s.encode())


def d_utc(secs, usecs):
    return tlv(0x91, utc_time(secs, usecs))


T0 = 1797501600  # 2026-12-17T10:00:00Z


def goose_pdu(gocbref="IED1CTRL/LLN0$GO$gcb01", tal=2000,
              datset="IED1CTRL/LLN0$DS_Trip", goid="IED1_Trip",
              t=(T0, 500000), stnum=1, sqnum=0, simulation=None, confrev=1,
              ndscom=False, entries=None, data=()):
    if entries is None:
        entries = len(data)
    body = tlv(0x80, gocbref.encode())
    body += tlv(0x81, ber_int(tal))
    body += tlv(0x82, datset.encode())
    if goid is not None:
        body += tlv(0x83, goid.encode())
    body += tlv(0x84, utc_time(*t))
    body += tlv(0x85, ber_int(stnum))
    body += tlv(0x86, ber_int(sqnum))
    if simulation is not None:
        body += tlv(0x87, b"\xff" if simulation else b"\x00")
    body += tlv(0x88, ber_int(confrev))
    body += tlv(0x89, b"\xff" if ndscom else b"\x00")
    body += tlv(0x8A, ber_int(entries))
    body += tlv(0xAB, b"".join(data))
    return tlv(0x61, body)


def goose_frame(pdu, appid=0x1001, reserved1=0, reserved2=0, length=None,
                vlan=True, src=SRC):
    if length is None:
        length = 8 + len(pdu)
    payload = struct.pack(">HHHH", appid, length, reserved1, reserved2) + pdu
    if vlan:
        # priority 4, VLAN 10
        l2 = DST + src + struct.pack(">HHH", ETH_P_8021Q, (4 << 13) | 10, ETH_P_GOOSE)
    else:
        l2 = DST + src + struct.pack(">H", ETH_P_GOOSE)
    frame = l2 + payload
    if len(frame) < 60:
        frame += b"\x00" * (60 - len(frame))
    return frame


def trip_data(trip):
    # A protection trip: general, its quality and its time stamp.
    return (d_bool(trip), d_bits("0000000000000"), d_utc(T0, 500000))


def write_pcap(path, frames):
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        ts = float(T0)
        for frame in frames:
            secs = int(ts)
            usecs = int(round((ts - secs) * 1_000_000))
            f.write(struct.pack("<IIII", secs, usecs, len(frame), len(frame)))
            f.write(frame)
            ts += 0.001


def valid_frames():
    frames = []
    # Retransmissions of a steady state, then a trip.
    for sq in range(3):
        frames.append(goose_frame(goose_pdu(stnum=1, sqnum=sq, data=trip_data(False))))
    frames.append(goose_frame(goose_pdu(stnum=2, sqnum=0, t=(T0, 750000),
                                        data=trip_data(True))))
    # Untagged frame with every common type, a structure and an array.
    frames.append(goose_frame(goose_pdu(
        gocbref="IED2MEAS/LLN0$GO$gcb02", datset="IED2MEAS/LLN0$DS_Meas",
        goid=None, stnum=7, sqnum=12, simulation=True, confrev=3, ndscom=True,
        data=(d_struct(d_float(50.0), d_bits("0000000000000"), d_utc(T0, 1)),
              d_int(-42), d_uint(4000000000), d_vstring("open"),
              d_array(d_bool(True), d_bool(False)))),
        appid=0x0002, reserved1=0x8000, vlan=False))
    return frames


def invalid_frames():
    good = goose_pdu(data=trip_data(False))
    frames = []
    # Too small for the GOOSE header: a capture cut after 3 bytes.
    frames.append(DST + SRC + struct.pack(">H", ETH_P_GOOSE) + b"\x10\x01\x00")
    # Length larger than the frame.
    frames.append(goose_frame(good, length=1400))
    # Length smaller than the header.
    frames.append(goose_frame(good, length=4))
    # A PDU with a wrong tag in place of stNum.
    bad = bytearray(good)
    bad[bad.index(bytes([0x85, 0x01, 0x01]))] = 0x95
    frames.append(goose_frame(bytes(bad)))
    # numDatSetEntries larger than the values sent.
    frames.append(goose_frame(goose_pdu(entries=5, data=trip_data(False))))
    # A GSE management PDU.
    frames.append(goose_frame(tlv(0x60, tlv(0x80, b"\x00"))))
    # A spoofed trip from another source address, otherwise valid.
    frames.append(goose_frame(goose_pdu(stnum=9, data=trip_data(True)), src=SRC2))
    return frames


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else "."
    write_pcap(f"{out}/goose-valid.pcap", valid_frames())
    write_pcap(f"{out}/goose-invalid.pcap", invalid_frames())
    if "--hex" in sys.argv:
        print(goose_frame(goose_pdu(data=trip_data(False)), vlan=False)[14:].hex())


if __name__ == "__main__":
    main()
