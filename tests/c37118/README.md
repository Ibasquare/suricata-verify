# C37.118 tests

Tests for the parser, logger, keywords and events of IEEE C37.118.2
synchrophasor frames over TCP and UDP.

- `c37118-pypmu-01/input.pcap` was captured on the loopback interface
  between a PDC and two PMUs of pypmu
  (https://github.com/iicsys/pypmu, commit 66e6c49), with the scripts
  of `pypmu/`, and merged into one file. The first PMU sends the sample
  header, configuration and data frames of C37.118.2 Annex D; its PDC
  also asks for a CFG-1, which pypmu answers with the Annex D sample
  CFG-2. The second sends a floating-point polar configuration at
  50 Hz with a header, then data frames in which the frequency rises;
  after the seventh, the PMU loses its time source. The capture checks
  the parser against another implementation.
- `c37118-udp-01/input.pcap` is synthetic: `make-c37118-pcaps.py` builds
  it by hand from the standard. Three PMUs (10.0.1.11 to 10.0.1.13) send
  their CFG-2 then data frames to a PDC (10.0.0.2) on UDP port 4712: two
  in floating-point polar format, one in 16-bit integer polar format.
  The PDC sends a CFG-3 for its output stream, then data frames of the
  first two PMUs to a control centre (10.0.0.1) on port 4713. In the
  last two, the second PMU is missing: its block has the data error
  code 2 and NaN values, logged as null.
- `c37118-events-01/input.pcap` is synthetic too: frames that are wrong
  in the ways the parser reports, on a TCP connection and a UDP flow.
- `c37118-keywords-01` and `c37118-keywords-02` run rules with the
  keywords on the first two captures.

To write the synthetic captures again:

    python3 make-c37118-pcaps.py /tmp
    mv /tmp/c37118-udp.pcap c37118-udp-01/input.pcap
    mv /tmp/c37118-events.pcap c37118-events-01/input.pcap

To capture pypmu again, as root, with pypmu on the Python path (the
number of data frames can differ by one with timing):

    PYTHONPATH=/path/to/pypmu sh pypmu/capture.sh /tmp/annexd.pcap pmu-annexd.py 10 --cfg1
    PYTHONPATH=/path/to/pypmu sh pypmu/capture.sh /tmp/polar.pcap pmu-polar.py 11
    mergecap -F pcap -w c37118-pypmu-01/input.pcap /tmp/annexd.pcap /tmp/polar.pcap

`pypmu/pypmu_compat.py` fixes three faults of pypmu at run time, without
changing its files: it imports names that Python 3.10 moved to
`collections.abc`, it reads a floating-point FREQ as the frequency in Hz
rather than as the deviation from nominal, and it shifts the STAT fields
it reads.
