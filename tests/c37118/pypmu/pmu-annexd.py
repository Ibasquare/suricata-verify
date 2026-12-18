"""A PMU with the sample configuration of IEEE C37.118.2 Annex D (pypmu's
default), sending the Annex D sample data frame on TCP port 4712."""
import os, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pypmu_compat  # noqa: F401
from synchrophasor.pmu import Pmu

pmu = Pmu(ip="127.0.0.1", port=4712, data_rate=10)
pmu.logger.setLevel("WARNING")
pmu.set_configuration()
pmu.set_header()
pmu.run()
end = time.time() + 8
while time.time() < end:
    if pmu.clients:
        pmu.send(pmu.ieee_data_sample)
    time.sleep(0.1)
