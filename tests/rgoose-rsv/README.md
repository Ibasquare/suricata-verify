# R-GOOSE and R-SV tests

Tests for the parsers, loggers and keywords of R-GOOSE and R-SV, the
GOOSE and Sampled Values messages over UDP of IEC 61850-90-5.

## Captures

- `rgoose-libiec61850-01/input.pcap` and `rsv-libiec61850-01/input.pcap`:
  real messages of libiec61850 1.6.1, built with mbedtls 3.6.0, on
  loopback multicast, captured with tcpdump. `libiec61850/` makes them.
  Each has two flows:
  1. the R-GOOSE and R-SV publisher examples of the library, unchanged:
     version 2 of the session header, key 1, AES-128-GCM, so the payload
     is encrypted. The subscriber examples, also unchanged, read every
     message of the capture back;
  2. `libiec61850/r_signed_publisher.c`, which publishes through the
     same library with key 7, an HMAC-SHA256-128 signature and no
     encryption: a GOOSE trip (APPID 0x3001, stNum 1 then 2) and Sampled
     Values with a current and a voltage and their qualities (APPID
     0x4001).

  libiec61850 sends the source address 0.0.0.0 on loopback, and writes
  in each payload element an APDU length two octets longer than the
  APDU.
- `rgoose-rsv-eve-01/input.pcap`, `rgoose-rsv-keywords-01/input.pcap`
  and `rgoose-rsv-events-01/input.pcap`: synthetic, from
  `make-rgoose-pcaps.py`, with the layout that libiec61850 reads, made-up
  addresses, references and keys. The first two have a version 1 R-GOOSE
  message with two GOOSE APDUs and padding, a version 2 message with a
  simulated GOOSE APDU without goID, a version 1 R-SV message whose
  savPdu has two ASDUs, and an R-SV message with an encrypted payload.
  The third has an R-GOOSE flow with a valid message, then a TPDU that
  is not unit data, a session header without its common header, a
  message cut in its session header, a tunnelled SPDU, version 3, a
  payload length larger than the message and a clear payload that is
  not GOOSE; and an R-SV flow that also carries an R-GOOSE message.

Wireshark's R-GOOSE dissector agrees with the EVE records of the R-GOOSE
messages of `rgoose-libiec61850-01` and of the version 2 message of
`rgoose-rsv-eve-01`. It reads every message as version 2, and has no
R-SV dissector: the values of the signed R-SV messages are those that
`r_signed_publisher.c` sends.

To make them again, with the source of libiec61850 1.6.1 in
`$LIBIEC61850` and mbedtls 3.6.0 in its
`third_party/mbedtls/mbedtls-3.6.0`:

    docker build -t rgoose-capture libiec61850
    mkdir -p /tmp/rgoose-out
    docker run --rm --network none --cap-add NET_ADMIN --cap-add NET_RAW \
        -e HOST_UID=$(id -u) -e HOST_GID=$(id -g) \
        -v $LIBIEC61850:/src:ro -v $PWD/libiec61850:/rcap:ro \
        -v /tmp/rgoose-out:/out rgoose-capture \
        sh -c 'sh /rcap/build.sh && sh /rcap/capture.sh'
    cp /tmp/rgoose-out/rgoose-libiec61850.pcap rgoose-libiec61850-01/input.pcap
    cp /tmp/rgoose-out/rsv-libiec61850.pcap rsv-libiec61850-01/input.pcap
    python3 make-rgoose-pcaps.py /tmp
    cp /tmp/rgoose-valid.pcap rgoose-rsv-eve-01/input.pcap
    cp /tmp/rgoose-valid.pcap rgoose-rsv-keywords-01/input.pcap
    cp /tmp/rgoose-invalid.pcap rgoose-rsv-events-01/input.pcap

The subscriber examples write what they read back to
`/tmp/rgoose-out/r_goose_subscriber.log` and `r_sv_subscriber.log`. A
new libiec61850 capture differs in its time stamps, initialization
vectors, encrypted payloads and signatures, and in the number of
messages of the examples.
