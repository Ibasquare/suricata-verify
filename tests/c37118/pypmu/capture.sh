#!/bin/sh
# Capture a PDC and a PMU of pypmu talking on the loopback interface.
#
# Usage: capture.sh <output pcap> <PMU script> <data frames> [--cfg1]
#
# Needs root for tcpdump, and pypmu on the Python path.
out=$1; pmu=$2; n=$3; opt=$4
dir=$(cd "$(dirname "$0")" && pwd)
tcpdump -U -q -i lo -s 0 -w "$out" port 4712 2>/dev/null &
td=$!
sleep 1
python3 "$dir/$pmu" &
pm=$!
sleep 1
python3 "$dir/pdc.py" "$n" $opt
sleep 1
# pypmu's PMU serves each client from a child process.
pkill -f "$dir/$pmu"
kill $td
wait $td 2>/dev/null
true
