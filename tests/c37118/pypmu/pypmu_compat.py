"""Three fixes applied to pypmu at run time, without changing its files.

- pypmu predates Python 3.10, which moved Sequence, Iterable and Mapping
  to collections.abc.
- A floating-point FREQ is the actual frequency in Hz (IEEE C37.118.2-2011
  Table 5). pypmu checks it against the range of the 16-bit deviation from
  nominal, which refuses any real frequency.
- The PDC reads the STAT fields with masks it does not shift, so a data
  frame with a time quality other than 0 cannot be read.
"""
import collections
import collections.abc
from struct import pack, unpack

for _name in ("Sequence", "Iterable", "Mapping"):
    setattr(collections, _name, getattr(collections.abc, _name))

from synchrophasor.frame import DataFrame  # noqa: E402

_freq2int = DataFrame._freq2int


def freq2int(freq, data_format):
    if isinstance(data_format, int):
        data_format = DataFrame._int2format(data_format)
    if data_format[3]:
        return unpack("!I", pack("!f", float(freq)))[0]
    return _freq2int(freq, data_format)


DataFrame._freq2int = freq2int


def int2stat(stat):
    sync = not stat & 0x2000
    sorting = "arrival" if stat & 0x1000 else "timestamp"
    return (
        DataFrame.MEASUREMENT_STATUS_WORDS[stat >> 14],
        sync,
        sorting,
        bool(stat & 0x800),
        bool(stat & 0x400),
        bool(stat & 0x200),
        DataFrame.TIME_QUALITY_WORDS[(stat >> 6) & 0x7],
        DataFrame.UNLOCKED_TIME_WORDS[(stat >> 4) & 0x3],
        DataFrame.TRIGGER_REASON_WORDS.get(stat & 0xF, stat & 0xF),
    )


DataFrame._int2stat = staticmethod(int2stat)
