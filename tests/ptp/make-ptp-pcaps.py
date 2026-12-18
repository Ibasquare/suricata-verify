#!/usr/bin/env python3
"""Write synthetic PTP (IEEE 1588) messages on Ethernet to pcap files.

The messages are built by hand from IEEE 1588-2019, with made-up clock
identities and addresses. They cover what the linuxptp capture does not:
the end-to-end delay messages, Signaling, an organization extension TLV,
a version 2.1 message, a VLAN tag, and the decoder events.

Usage: make-ptp-pcaps.py <output directory>
"""

import struct
import sys

ETH_P_8021Q = 0x8100
ETH_P_PTP = 0x88F7
DST = bytes.fromhex("011b19000000")
SRC = bytes.fromhex("021b190000aa")
CLOCK = bytes.fromhex("021b19fffe0000aa")
PEER = bytes.fromhex("021b19fffe0000bb")
T0 = 1797588000  # 2026-12-18T09:20:00Z
TWO_STEP = 0x0200
PTP_TIMESCALE = 0x0008
TIME_TRACEABLE = 0x0010
UTC_OFFSET_VALID = 0x0004


def timestamp(seconds, nanoseconds):
    return struct.pack(">HII", seconds >> 32, seconds & 0xFFFFFFFF, nanoseconds)


def port_identity(clock, port):
    return clock + struct.pack(">H", port)


def message(mtype, seq, body, flags=TWO_STEP, version=0x02, length=None,
            correction=0, domain=0, log_interval=0):
    """A common header and its body; length overrides messageLength."""
    n = 34 + len(body) if length is None else length
    hdr = struct.pack(">BBHBBHq4s", mtype, version, n, domain, 0, flags, correction, b"\0" * 4)
    hdr += port_identity(CLOCK, 1) + struct.pack(">HBb", seq, 0x05, log_interval)
    return hdr + body


def announce_body(priority1=128, clock_class=6, gm=CLOCK, time_source=0x20):
    return (timestamp(T0 + 37, 0) + struct.pack(">hB", 37, 0)
            + struct.pack(">BBBHB", priority1, clock_class, 0x21, 0x4E5D, 128)
            + gm + struct.pack(">HB", 0, time_source))


def tlv(tlv_type, value):
    return struct.pack(">HH", tlv_type, len(value)) + value


def ether(payload, vlan=None, pad=True):
    if vlan is None:
        frame = DST + SRC + struct.pack(">H", ETH_P_PTP) + payload
    else:
        frame = DST + SRC + struct.pack(">HHH", ETH_P_8021Q, vlan, ETH_P_PTP) + payload
    # Ethernet pads short frames to 60 octets. A capture on the host that
    # sends them can have them unpadded.
    if pad:
        frame += b"\0" * max(0, 60 - len(frame))
    return frame


def write_pcap(path, frames):
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for i, frame in enumerate(frames):
            f.write(struct.pack("<IIII", T0, i * 125000, len(frame), len(frame)))
            f.write(frame)


def valid_frames():
    flags = TWO_STEP | PTP_TIMESCALE | TIME_TRACEABLE | UTC_OFFSET_VALID
    return [
        # 1. Announce with an organization extension TLV.
        ether(message(0xB, 1, announce_body()
                      + tlv(0x0003, bytes.fromhex("1c129d000002") + bytes(12)), flags=flags)),
        # 2. Sync and 3. Follow_Up with a correction of 1.5 ns.
        ether(message(0x0, 2, timestamp(0, 0))),
        ether(message(0x8, 2, timestamp(T0 + 37, 123456789), flags=0, correction=0x18000)),
        # 4. Delay_Req from a peer, 5. its Delay_Resp.
        ether(message(0x1, 7, timestamp(0, 0), flags=0)),
        ether(message(0x9, 7, timestamp(T0 + 37, 250000) + port_identity(PEER, 1), flags=0)),
        # 6. Signaling asking for unicast Announce messages.
        ether(message(0xC, 3, port_identity(b"\xff" * 8, 0xFFFF)
                      + tlv(0x0004, bytes([0xB0, 0x01]) + struct.pack(">I", 300)), flags=0)),
        # 7. a version 2.1 Sync with a VLAN tag, priority 4, VLAN 0.
        ether(message(0x0, 4, timestamp(0, 0), version=0x12), vlan=0x8000),
    ]


def invalid_frames():
    sync = message(0x0, 10, timestamp(0, 0))
    return [
        # 1. shorter than the header, captured without padding.
        ether(sync[:20], pad=False),
        # 2. a messageLength past the end of the frame.
        ether(message(0x0, 11, timestamp(0, 0), length=200)),
        # 3. a messageLength smaller than the header.
        ether(message(0x0, 12, timestamp(0, 0), length=20)),
        # 4. version 1.
        ether(message(0x0, 13, timestamp(0, 0), version=0x01)),
        # 5. a reserved message type.
        ether(message(0x5, 14, bytes(10))),
        # 6. an Announce cut short.
        ether(message(0xB, 15, announce_body()[:10])),
        # 7. a TLV longer than the message.
        ether(message(0x0, 16, timestamp(0, 0) + struct.pack(">HH", 0x0008, 32) + bytes(8))),
        # 8. a valid Sync.
        ether(message(0x0, 17, timestamp(0, 0))),
    ]


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else "."
    write_pcap(f"{out}/ptp-valid.pcap", valid_frames())
    write_pcap(f"{out}/ptp-invalid.pcap", invalid_frames())


if __name__ == "__main__":
    main()
