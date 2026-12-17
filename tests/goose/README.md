# GOOSE tests

Tests for the decoder, logger and keywords of IEC 61850-8-1 GOOSE.

The pcaps are synthetic: `make-goose-pcaps.py` builds the frames by
hand from the standard, with made-up names and addresses.

- `goose-eve-01/input.pcap`: three repetitions of a state, a state
  change, then an untagged frame with nested values of every common
  type.
- `goose-decoder-events-01/input.pcap`: a truncated frame, two invalid
  lengths, a PDU with a wrong tag, a wrong numDatSetEntries, a GSE
  management PDU, and a valid trip sent from another source address.

To write them again:

    python3 make-goose-pcaps.py /tmp
    mv /tmp/goose-valid.pcap goose-eve-01/input.pcap
    mv /tmp/goose-invalid.pcap goose-decoder-events-01/input.pcap
