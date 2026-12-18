# Sampled Values tests

Tests for the decoder, logger and keywords of IEC 61850-9-2 Sampled
Values.

The pcaps are synthetic: `make-sv-pcaps.py` builds the frames by hand
from the standard and the 9-2LE profile, with made-up names and
addresses.

- `sv-eve-01/input.pcap`: three frames of a 9-2LE stream, a frame of two
  ASDUs, an untagged frame with every optional field, the simulation
  bit and values of poor quality, and a frame whose data set is not
  pairs of values and qualities.
- `sv-decoder-events-01/input.pcap`: a truncated frame, two invalid
  lengths, an ASDU with a wrong tag, a wrong noASDU, and a valid frame
  of a known stream sent from another source address.

To write them again:

    python3 make-sv-pcaps.py /tmp
    mv /tmp/sv-valid.pcap sv-eve-01/input.pcap
    mv /tmp/sv-invalid.pcap sv-decoder-events-01/input.pcap
