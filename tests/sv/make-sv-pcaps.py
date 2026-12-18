#!/usr/bin/env python3
"""Write synthetic IEC 61850-9-2 Sampled Values frames to pcap files.

The frames are built by hand from the standard and the 9-2LE profile,
with made-up names and addresses, so the captures carry no data from a
real installation.

Usage: make-sv-pcaps.py <output directory>
"""

import struct
import sys

ETH_P_8021Q = 0x8100
ETH_P_SV = 0x88BA
DST = bytes.fromhex("010ccd040001")
SRC = bytes.fromhex("0230a7000002")
SRC2 = bytes.fromhex("0230a70000ee")
T0 = 1797501600  # 2026-12-17T10:00:00Z

# Quality bits of a value (9-2LE): validity in bits 0-1, flags above.
Q_INVALID = 0x0002
Q_QUESTIONABLE = 0x0003
Q_OLD_DATA = 1 << 7
Q_SUBSTITUTED = 1 << 10
Q_TEST = 1 << 11


def ber_len(n):
    if n < 0x80:
        return bytes([n])
    if n < 0x100:
        return bytes([0x81, n])
    return bytes([0x82]) + struct.pack(">H", n)


def tlv(tag, value):
    return bytes([tag]) + ber_len(len(value)) + value


def utc_time(secs, usecs, quality=0x0A):
    fraction = (usecs << 24) // 1_000_000
    return struct.pack(">I", secs) + fraction.to_bytes(3, "big") + bytes([quality])


def samples(values, qualities=None):
    """seqData of the 9-2LE profile: a 32 bit value and a 32 bit quality
    for each of the 4 currents and 4 voltages."""
    qualities = qualities or [0] * len(values)
    return b"".join(struct.pack(">iI", v, q) for v, q in zip(values, qualities))


def asdu(svid="MU01", smpcnt=0, confrev=1, smpsynch=2, data=None, datset=None,
         refrtm=None, smprate=None, smpmod=None, gmidentity=None):
    if data is None:
        data = samples(phase_values(smpcnt))
    body = tlv(0x80, svid.encode())
    if datset is not None:
        body += tlv(0x81, datset.encode())
    body += tlv(0x82, struct.pack(">H", smpcnt))
    body += tlv(0x83, struct.pack(">I", confrev))
    if refrtm is not None:
        body += tlv(0x84, refrtm)
    if smpsynch is not None:
        body += tlv(0x85, bytes([smpsynch]))
    if smprate is not None:
        body += tlv(0x86, struct.pack(">H", smprate))
    body += tlv(0x87, data)
    if smpmod is not None:
        body += tlv(0x88, struct.pack(">H", smpmod))
    if gmidentity is not None:
        body += tlv(0x89, gmidentity)
    return tlv(0x30, body)


def phase_values(n):
    """Currents in mA and voltages in units of 10 mV that change with the
    sample counter, with zero neutral values."""
    base = [1000, -500, -500, 0, 23000, -11500, -11500, 0]
    return [v + n for v in base[:3]] + [0] + [v + n for v in base[4:7]] + [0]


def sv_pdu(asdus, no_asdu=None):
    if no_asdu is None:
        no_asdu = len(asdus)
    return tlv(0x60, tlv(0x80, bytes([no_asdu])) + tlv(0xA2, b"".join(asdus)))


def sv_frame(pdu, appid=0x4000, reserved1=0, reserved2=0, length=None,
             vlan=True, src=SRC):
    if length is None:
        length = 8 + len(pdu)
    payload = struct.pack(">HHHH", appid, length, reserved1, reserved2) + pdu
    if vlan:
        # priority 4, VLAN 20
        l2 = DST + src + struct.pack(">HHH", ETH_P_8021Q, (4 << 13) | 20, ETH_P_SV)
    else:
        l2 = DST + src + struct.pack(">H", ETH_P_SV)
    frame = l2 + payload
    if len(frame) < 60:
        frame += b"\x00" * (60 - len(frame))
    return frame


def write_pcap(path, frames):
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        ts = float(T0)
        for frame in frames:
            secs = int(ts)
            usecs = int(round((ts - secs) * 1_000_000))
            f.write(struct.pack("<IIII", secs, usecs, len(frame), len(frame)))
            f.write(frame)
            ts += 0.00025


def valid_frames():
    frames = []
    # A 9-2LE stream at 4000 samples per second: one ASDU per frame.
    for n in range(3):
        frames.append(sv_frame(sv_pdu([asdu(smpcnt=n)])))
    # Two ASDUs in one frame.
    frames.append(sv_frame(sv_pdu([asdu(smpcnt=3), asdu(smpcnt=4)])))
    # Every optional field, the simulation bit, values of poor quality.
    q = [0, Q_INVALID | Q_TEST, Q_QUESTIONABLE | Q_OLD_DATA | Q_SUBSTITUTED, 0, 0, 0, 0, 0]
    frames.append(sv_frame(sv_pdu([asdu(
        svid="MU02", datset="MU02LD/LLN0$PhsMeas1", smpcnt=3999, confrev=7,
        refrtm=utc_time(T0, 250000), smpsynch=1, smprate=80, smpmod=0,
        gmidentity=bytes.fromhex("001b19fffe000001"),
        data=samples([1, -2, 3, 0, 5, -6, 7, 0], q))]),
        appid=0x4001, reserved1=0x8000, vlan=False))
    # A data set that is not pairs of values and qualities.
    frames.append(sv_frame(sv_pdu([asdu(svid="MU03", smpcnt=7, smpsynch=None,
                                        data=b"\x01\x02\x03")]), appid=0x4002))
    return frames


def invalid_frames():
    good = sv_pdu([asdu(smpcnt=10)])
    frames = []
    # Too small for the header: a capture cut after 3 bytes.
    frames.append(DST + SRC + struct.pack(">H", ETH_P_SV) + b"\x40\x00\x00")
    # Length larger than the frame.
    frames.append(sv_frame(good, length=1400))
    # Length smaller than the header.
    frames.append(sv_frame(good, length=4))
    # A savPdu with a wrong tag in place of smpCnt.
    bad = bytearray(good)
    bad[bad.index(bytes([0x82, 0x02]))] = 0x92
    frames.append(sv_frame(bytes(bad)))
    # noASDU of 2 with one ASDU.
    frames.append(sv_frame(sv_pdu([asdu(smpcnt=11)], no_asdu=2)))
    # A stream from another source address with a known svID: valid, as
    # an injected stream would be.
    frames.append(sv_frame(sv_pdu([asdu(smpcnt=12, confrev=2)]), src=SRC2))
    return frames


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else "."
    write_pcap(f"{out}/sv-valid.pcap", valid_frames())
    write_pcap(f"{out}/sv-invalid.pcap", invalid_frames())


if __name__ == "__main__":
    main()
