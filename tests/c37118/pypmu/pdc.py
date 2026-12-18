"""A PDC that asks the PMU for its header and configurations, starts the
data, reads some data frames, then stops the data and closes."""
import os
import sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pypmu_compat  # noqa: F401
from synchrophasor.pdc import Pdc

pdc = Pdc(pdc_id=7, pmu_ip="127.0.0.1", pmu_port=4712)
pdc.logger.setLevel("WARNING")
pdc.run()
print("header:", pdc.get_header().get_header())
if "--cfg1" in sys.argv:
    pdc.get_config("cfg1")
cfg = pdc.get_config()
print("cfg2 stations:", cfg.get_station_name())
pdc.start()
n = 0
while n < int(sys.argv[1]):
    d = pdc.get()
    if not d:
        break
    n += 1
print("data frames:", n)
pdc.stop()
pdc.quit()
