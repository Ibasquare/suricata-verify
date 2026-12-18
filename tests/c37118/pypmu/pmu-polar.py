"""A PMU with a floating-point polar configuration at 50 Hz,
sending fixed values on TCP port 4712."""
import os, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pypmu_compat  # noqa: F401
from synchrophasor.frame import ConfigFrame2
from synchrophasor.pmu import Pmu

pmu = Pmu(pmu_id=1410, ip="127.0.0.1", port=4712, data_rate=10)
pmu.logger.setLevel("WARNING")
cfg = ConfigFrame2(1410, 1000000, 1, "SUBST NORD 400", 1410, (True, True, True, True),
                   3, 1, 1,
                   ["VA", "VB", "VC", "P_LINE1"] + ["BRK%X" % n for n in range(16)],
                   [(0, "v"), (0, "v"), (0, "v")], [(1, "pow")], [(0x0000, 0xffff)],
                   50, 3, 10)
pmu.set_configuration(cfg)
pmu.set_header("PMU of the north substation, 400 kV bus")
pmu.run()
end = time.time() + 8
k = 0
while time.time() < end:
    if pmu.clients:
        # The last frames are sent after the PMU lost its time source:
        # STAT bit 13 is set and the time quality degrades.
        synced = k < 7
        stat = ("ok", synced, "timestamp", False, False, False, 1 if synced else 4, "<10", 0)
        pmu.send_data(phasors=[(231000.0, 0.1), (231000.0, -2.0944), (231000.0, 2.0944)],
                      analog=[412.5], digital=[0x0003], freq=50.0 + 0.002 * k, dfreq=0.02,
                      stat=stat)
        k += 1
    time.sleep(0.1)
