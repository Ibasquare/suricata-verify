# MMS tests

Tests for the parser, logger, keywords, frames and events of MMS
(ISO 9506) over TPKT and COTP, with the session, presentation and ACSE
layers between them.

- `mms-libiec61850-01/input.pcap` was captured on the loopback interface
  between examples of libiec61850 1.6.1
  (https://github.com/mz-automation/libiec61850), with no changes to
  them, and merged into one file: `server_example_control` with
  `client_example_control` (direct and select-before-operate controls,
  with a negative command termination), `server_example_basic_io` with
  `client_example_reporting` (a buffered report control block and its
  reports), and `server_example_files` with `mms_utility -i -d -f` and
  the `file-tool` example (`dir`, `get` of a file, `del` of a file that
  does not exist). It checks the parser against another implementation.
- `mms-tase2-01/input.pcap` is synthetic: `make-mms-pcaps.py` builds it
  by hand from the standards. Two TASE.2 (ICCP) control centres
  (10.0.0.1 and 10.0.0.2, port 102) set up an association with a
  password, read `TASE2_Version` and `Supported_Features`, list the
  variables of a bilateral table, read one that does not exist, define a
  data set, start a data set transfer set, exchange two reports, then
  conclude and release. A second client (10.0.0.3) is refused and
  aborts.
- `mms-events-01/input.pcap` is synthetic too: TSDUs that are wrong in
  the ways the parser reports, a TSDU longer than the test's
  `max-tsdu-size`, then HTTP on the same connection; and a connection
  that carries S7comm, not MMS, on port 102.

To write the synthetic captures again:

    python3 make-mms-pcaps.py /tmp
    mv /tmp/mms-tase2.pcap mms-tase2-01/input.pcap
    mv /tmp/mms-events.pcap mms-events-01/input.pcap
