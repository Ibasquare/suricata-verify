# IEC 60870-5-104 tests

Tests for the parser, logger, keywords, frames and events of
IEC 60870-5-104.

- `iec104-eve-01/input.pcap` is synthetic: `make-iec104-pcaps.py` builds
  it by hand from the standard. A controlling station (10.0.0.1) and a
  controlled station (10.0.0.2, port 2404) go through STARTDT, a station
  interrogation answered with single points, double points with time,
  floats and counters, a select-before-operate single command, a double
  command with time that is refused, a float set-point split over two
  TCP segments, a clock synchronisation, a spontaneous float with the
  test bit, TESTFR and STOPDT.
- `iec104-events-01/input.pcap` is synthetic too: an unknown type
  identification, an ASDU that announces more objects than it holds, a
  U-format APDU with no valid function, a length octet of 254, then
  HTTP on the same connection.
- `iec104-lib60870-01/input.pcap` was captured on the loopback interface
  between the `cs104_server` and `simple_client` examples of lib60870
  2.3.6 (https://github.com/mz-automation/lib60870), with no changes to
  them. It checks the parser against another implementation.

To write the synthetic captures again:

    python3 make-iec104-pcaps.py /tmp
    mv /tmp/iec104-session.pcap iec104-eve-01/input.pcap
    mv /tmp/iec104-invalid.pcap iec104-events-01/input.pcap
