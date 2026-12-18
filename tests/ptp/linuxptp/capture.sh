#!/bin/sh
# Capture PTP between linuxptp clocks on a veth pair inside one network
# namespace: layer 2 transport, peer delay mechanism, domain 0.
# 1. a grandmaster on veth0 (GNSS, class 6) and a slave on veth1; a
#    management client on veth1 reads the grandmaster's data sets, and
#    tries a SET, which the grandmaster refuses;
# 2. the grandmaster loses its GNSS reference: class 7, internal
#    oscillator, time no longer traceable;
# 3. the slave leaves and a rogue clock with priority1 1 joins veth1: it
#    becomes the grandmaster and the first one goes passive.
set -e
apt-get update -qq >/dev/null
apt-get install -y -qq --no-install-recommends linuxptp tcpdump iproute2 >/dev/null 2>&1
echo "linuxptp $(ptp4l -v)"
ip link add veth0 type veth peer name veth1
ip link set veth0 address 02:1b:19:00:00:01
ip link set veth1 address 02:1b:19:00:00:02
ip link set veth0 up
ip link set veth1 up
common='domainNumber 0
network_transport L2
delay_mechanism P2P
time_stamping software
free_running 1
logAnnounceInterval 0
logSyncInterval 0
logMinPdelayReqInterval 0'
printf '[global]\n%s\npriority1 128\npriority2 128\nclockClass 6\nclockAccuracy 0x21\noffsetScaledLogVariance 0x4e5d\ntimeSource 0x20\nuds_address /run/gm\nuds_ro_address /run/gm.ro\n' "$common" > /tmp/gm.cfg
printf '[global]\n%s\nclientOnly 1\nuds_address /run/sl\nuds_ro_address /run/sl.ro\n' "$common" > /tmp/sl.cfg
printf '[global]\n%s\npriority1 1\npriority2 1\nclockClass 6\nclockAccuracy 0x20\noffsetScaledLogVariance 0x4e5d\ntimeSource 0x20\nuds_address /run/rg\nuds_ro_address /run/rg.ro\n' "$common" > /tmp/rg.cfg
gm_settings() {
    pmc -u -b 0 -s /run/gm "SET GRANDMASTER_SETTINGS_NP clockClass $1 clockAccuracy $2 offsetScaledLogVariance 0x4e5d currentUtcOffset 37 leap61 0 leap59 0 currentUtcOffsetValid 1 ptpTimescale 1 timeTraceable $3 frequencyTraceable $3 timeSource $4" >> /out/pmc.log 2>&1
}
tcpdump -i veth0 -w /out/ptp-linuxptp.pcap -U ether proto 0x88f7 2>/dev/null &
TCPDUMP=$!
sleep 1
ptp4l -f /tmp/gm.cfg -i veth0 -m -q > /out/gm.log 2>&1 &
GM=$!
sleep 0.5
gm_settings 6 0x21 1 0x20
ptp4l -f /tmp/sl.cfg -i veth1 -m -q > /out/sl.log 2>&1 &
SL=$!
sleep 8
pmc -2 -i veth1 -d 0 -b 0 'GET CURRENT_DATA_SET' 'GET PARENT_DATA_SET' >> /out/pmc.log 2>&1 || true
pmc -2 -i veth1 -d 0 -b 0 'SET PRIORITY1 1' >> /out/pmc.log 2>&1 || true
sleep 2
echo "== GNSS lost" >> /out/pmc.log
gm_settings 7 0xfe 0 0xa0
sleep 6
kill $SL
sleep 1
ip link set veth1 down
ip link set veth1 address 02:1b:19:00:00:66
ip link set veth1 up
ptp4l -f /tmp/rg.cfg -i veth1 -m -q > /out/rg.log 2>&1 &
RG=$!
sleep 8
kill $GM $RG
sleep 1
kill $TCPDUMP
sleep 1
chown "$HOST_UID:$HOST_GID" /out/*
tcpdump -r /out/ptp-linuxptp.pcap -nn 2>/dev/null | wc -l
