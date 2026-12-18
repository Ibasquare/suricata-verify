#!/bin/sh
# Capture R-GOOSE and R-SV from libiec61850 on loopback multicast, in a
# container with no network: the library's examples (AES-128-GCM) and
# r_signed_publisher (HMAC-SHA256-128, no encryption). The unchanged
# subscriber examples then read the encrypted captures back.
set -u
B=/build
S=/src
E=$B/examples
ip link set lo multicast on
ip route add 224.0.0.0/4 dev lo
cc -Wall -DCONFIG_MMS_SUPPORT_TLS=1 -I$B/config -I$S/src/common/inc -I$S/src/goose \
  -I$S/src/sampled_values -I$S/src/r_session -I$S/src/hal/inc -I$S/src/iec61850/inc \
  -I$S/src/mms/inc -I$S/src/logging -I$S/hal/inc -o /tmp/r_signed_publisher \
  /rcap/r_signed_publisher.c $B/src/libiec61850.a $B/hal/libhal.a -lpthread -lm -lrt || exit 1

run_for() { # seconds, command...
  t=$1; shift
  "$@" > /tmp/run.log 2>&1 &
  p=$!; sleep "$t"; kill -INT $p 2>/dev/null; sleep 0.5; kill $p 2>/dev/null; wait $p 2>/dev/null
  head -3 /tmp/run.log
}

capture() { # pcap, commands
  out=$1; shift
  tcpdump -U -q -i lo -s 0 -w "$out" udp port 102 2>/dev/null &
  td=$!; sleep 1
  "$@"
  sleep 1; kill $td; wait $td 2>/dev/null
}

goose() {
  (cd $E/r_goose_publisher_example && run_for 2.5 ./r_goose_publisher_example)
  /tmp/r_signed_publisher goose 230.0.10.12 6
}
sv() {
  (cd $E/rsv_publisher_example && run_for 1 ./r_sv_publisher_example)
  /tmp/r_signed_publisher sv 230.0.10.13 8
}
capture /out/rgoose-libiec61850.pcap goose
capture /out/rsv-libiec61850.pcap sv

# Read the encrypted messages back with the subscriber examples.
(cd $E/r_goose_receiver_example && ./r_goose_subscriber_example > /out/r_goose_subscriber.log 2>&1 &)
sleep 1
python3 /rcap/replay.py /out/rgoose-libiec61850.pcap 230.0.10.11
sleep 1; pkill -INT r_goose_subscri; sleep 1
(cd $E/rsv_subscriber_example && ./r_sv_subscriber_example > /out/r_sv_subscriber.log 2>&1 &)
sleep 1
python3 /rcap/replay.py /out/rsv-libiec61850.pcap 230.0.10.10
sleep 1; pkill -INT r_sv_subscribe; sleep 1
chown "$HOST_UID:$HOST_GID" /out/*
ls -l /out
