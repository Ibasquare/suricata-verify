#!/usr/bin/env python3
"""Send the UDP payloads of a pcap that went to one destination address
to 127.0.0.1 port 102, in order."""
import socket
import struct
import sys
import time

path, dst = sys.argv[1], socket.inet_aton(sys.argv[2])
data = open(path, "rb").read()
link = struct.unpack("<I", data[20:24])[0]
off = 24
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sent = 0
while off < len(data):
    _, _, incl, _ = struct.unpack("<IIII", data[off:off + 16])
    pkt = data[off + 16:off + 16 + incl]
    off += 16 + incl
    ip = pkt[14:] if link == 1 else pkt[4:]  # Ethernet or loopback (DLT_NULL)
    if link == 1 and pkt[12:14] != b"\x08\x00":
        continue
    if ip[9] != 17 or ip[16:20] != dst:
        continue
    ihl = (ip[0] & 0x0F) * 4
    s.sendto(ip[ihl + 8:], ("127.0.0.1", 102))
    sent += 1
    time.sleep(0.02)
print("sent", sent)
