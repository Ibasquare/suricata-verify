# PTP tests

Tests for the decoder, logger and keywords of PTP (IEEE 1588) on
Ethernet.

## Captures

- `ptp-linuxptp-01/input.pcap` and `ptp-keywords-01/input.pcap`: real
  PTP traffic between linuxptp 4.2 clocks (`ptp4l` and `pmc`, Debian
  trixie packages) on a veth pair inside one network namespace, captured
  with tcpdump: layer 2 transport, peer delay mechanism, domain 0,
  software time stamps. `linuxptp/capture.sh` makes it, in three phases:
  1. a grandmaster (`02:1b:19:00:00:01`, GNSS, clock class 6) and a
     slave (`02:1b:19:00:00:02`); a management client on the slave's
     side reads the grandmaster's data sets, then sends a SET, which the
     grandmaster answers with a MANAGEMENT_ERROR_STATUS TLV;
  2. the grandmaster loses its reference: clock class 7, internal
     oscillator, time no longer traceable;
  3. the slave leaves and a clock with priority1 1 (`02:1b:19:00:00:66`)
     joins the link; it becomes the grandmaster, and the first one goes
     passive.
- `ptp-eve-01/input.pcap` and `ptp-decoder-events-01/input.pcap`:
  synthetic, from `make-ptp-pcaps.py`, built by hand from IEEE
  1588-2019 with made-up clock identities. The first has an Announce
  with an IEEE C37.238-2017 organization extension TLV, Sync and
  Follow_Up with a correction, Delay_Req and Delay_Resp, Signaling with
  a REQUEST_UNICAST_TRANSMISSION TLV and a version 2.1 Sync with a VLAN
  tag. The second has a truncated message captured without Ethernet
  padding, two invalid lengths, a version 1 message, a reserved message
  type, an Announce cut short, a TLV past the end of the message and a
  valid Sync.

Wireshark's dissector agrees with the EVE records of both captures.

To make them again:

    docker run --rm --cap-add NET_ADMIN --cap-add NET_RAW \
        -e HOST_UID=$(id -u) -e HOST_GID=$(id -g) \
        -v $PWD/linuxptp:/out debian:trixie sh /out/capture.sh
    python3 make-ptp-pcaps.py /tmp
    mv /tmp/ptp-valid.pcap ptp-eve-01/input.pcap
    mv /tmp/ptp-invalid.pcap ptp-decoder-events-01/input.pcap

A new linuxptp capture differs in its time stamps and in the number of
messages of each phase.
