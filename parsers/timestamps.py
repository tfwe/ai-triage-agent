"""Timestamp normalization at the parser boundary.

Vendor formats that carry a full date (ISO-8601 Windows ``SystemTime``
stamps, combined web log stamps) are funneled through ``normalize_timestamp``
so what lands in the processed JSON is UTC ISO-8601 with a ``Z`` suffix.

Assumption: a timestamp with no timezone information in the source format is
UTC (naive timestamps are treated as already being in UTC).

Deliberately untouched: year-less stamps (syslog, ASA, snort fast log) that
cannot be normalized without guessing a year, and the combined web log CLF
stamps, which are embedded verbatim in committed synthetic-replay tool
results whose hashes would otherwise break (see eval/recordings/).
"""
from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone

# ISO-8601 stamp with optional fractional seconds and optional offset.
# The fraction is preserved as written ('.310Z' stays '.310Z') so already
# canonical sources round-trip byte-identically.
_ISO_RE = re.compile(
    r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,6}))?(Z|[+-]\d{2}:?\d{2})?$"
)

_OUTPUT_FORMAT = "%Y-%m-%dT%H:%M:%S"


def _parse_iso(match: re.Match) -> tuple[datetime, int]:
    base, frac, offset = match.groups()
    parsed = datetime.strptime(base, _OUTPUT_FORMAT)
    frac_width = 0
    if frac:
        parsed = parsed.replace(microsecond=int(frac.ljust(6, "0")))
        frac_width = len(frac)
    if offset in (None, "Z"):
        parsed = parsed.replace(tzinfo=timezone.utc)
    else:
        sign = -1 if offset[0] == "-" else 1
        digits = offset[1:].replace(":", "")
        parsed = parsed.replace(tzinfo=timezone(sign * timedelta(
            hours=int(digits[:2]), minutes=int(digits[2:])
        )))
    return parsed, frac_width


def _render(utc: datetime, frac_width: int) -> str:
    stamp = utc.strftime(_OUTPUT_FORMAT)
    if frac_width:
        stamp += "." + f"{utc.microsecond:06d}"[:frac_width]
    return stamp + "Z"


def normalize_timestamp(value: str) -> str:
    """Convert one parsed timestamp to UTC ISO-8601 (``...Z``).

    Offsets are converted to UTC; naive timestamps are assumed UTC (see the
    module docstring). Idempotent: a value that is already in the canonical
    form round-trips unchanged, including its fractional-second width.
    Values that cannot be normalized (year-less stamps, epoch seconds) are
    returned unchanged.
    """
    if not isinstance(value, str):
        return value
    text = value.strip()
    if not text:
        return value
    match = _ISO_RE.match(text)
    if match is not None:
        parsed, frac_width = _parse_iso(match)
        return _render(parsed.astimezone(timezone.utc), frac_width)
    return value
