"""The device clock, as pure functions: what the chain check should make of a given
clock, and the encodings the rig uses to set and read it. No hardware, no I/O.

The device clock is read and set through the UCI DOS commands GET_TIME ($26) and
SET_TIME ($27). It holds LOCAL time (the SNTP client converts UTC to the configured
time zone before it writes the chip), so a host-side "correct" value is the host's UTC
plus the device's offset, and that offset is learned, never assumed: `derive_offset`.

`expected_verdict` restates the date rules of src/ring/ring.s (`dates:`) so the rig can
say what each clock value must produce, and a mismatch is reported as a finding:

  * day granularity; one day of slack either way;
  * the clock is USABLE iff it was read, parses, and its date is not earlier than the
    image's build date; otherwise `clockf` = 1, "today" for the expiry test is the
    build date, and notBefore is not tested;
  * p384_clockf and the " CLOCK NOT SET" suffix are reported on CHAIN OK only (a CHAIN FAIL
    carries the reason alone; the driver copies the ring's flag on CONTINUE);
  * expired    iff today     >  notAfter + 1 day            -> reason $09 (RR_EXPIRED)
  * not yet    iff today + 1 <  notBefore (clock usable)    -> reason $0A (RR_NOTYET)
"""
from __future__ import annotations

import datetime as dt
import re
from dataclasses import dataclass

RR_EXPIRED = 0x09
RR_NOTYET = 0x0A
MAX_CLOCK_ERROR_S = 60          # the restore's read-back must be this close to the host
DEFAULT_MAX_OFFSET_RESIDUAL_S = 180

_TIME_RE = re.compile(rb"(?:[A-Za-z]{3} )?(\d{4})/(\d{2})/(\d{2}) (\d{2}):(\d{2}):(\d{2})")
_CLOCK_ARG_RE = re.compile(r"^(\d{4})-(\d{2})-(\d{2})(?:[ T](\d{2}):(\d{2})(?::(\d{2}))?)?$")
_OPENSSL_RE = re.compile(r"(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+(\d{1,2})\s+"
                         r"(\d{2}):(\d{2}):(\d{2})\s+(\d{4})\s+GMT")
_MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")


class ClockError(ValueError):
    """A clock value or reply that cannot be used; never silently defaulted."""


def parse_device_time(reply: bytes) -> dt.datetime:
    """GET_TIME's reply ("YYYY/MM/DD HH:MM:SS", 19 B) or SET_TIME's ("Www YYYY/MM/DD ...", 23 B)."""
    m = _TIME_RE.fullmatch(bytes(reply))
    if not m:
        raise ClockError(f"not a device time reply: {bytes(reply)!r}")
    y, mo, d, h, mi, s = (int(g) for g in m.groups())
    try:
        return dt.datetime(y, mo, d, h, mi, s)
    except ValueError as exc:
        raise ClockError(f"impossible device time {bytes(reply)!r}: {exc}") from None


def set_time_bytes(when: dt.datetime) -> bytes:
    """The six SET_TIME payload bytes after the target and command: year-1900, month, day, h, m, s."""
    if not 1980 <= when.year <= 2079:
        raise ClockError(f"the device clock holds 1980..2079, not {when.year}")
    return bytes([when.year - 1900, when.month, when.day, when.hour, when.minute, when.second])


def derive_offset(device_local: dt.datetime, host_utc: dt.datetime,
                  max_residual_s: int = DEFAULT_MAX_OFFSET_RESIDUAL_S) -> dt.timedelta:
    """The device's local-time offset from UTC: (device - host) rounded to 15 minutes.

    Raises if the residual is larger than `max_residual_s`: a device whose clock is already
    wrong cannot tell us its time zone, and a guess would put the wrong time in every run."""
    raw = (device_local - host_utc).total_seconds()
    step = 15 * 60
    rounded = round(raw / step) * step
    if abs(raw - rounded) > max_residual_s:
        raise ClockError(f"device clock is {raw:.0f} s from host UTC, not within {max_residual_s} s "
                         f"of a whole 15-minute offset: its clock is not usable to learn the time zone "
                         f"(pass an explicit offset)")
    if abs(rounded) > 14 * 3600:
        raise ClockError(f"derived offset {rounded / 3600:.2f} h is not a time zone")
    return dt.timedelta(seconds=rounded)


def clock_error_s(device_local: dt.datetime, host_utc: dt.datetime, offset: dt.timedelta) -> float:
    """Device minus host, in seconds, after applying the device's offset."""
    return (device_local - (host_utc + offset)).total_seconds()


def restore_ok(device_local: dt.datetime, host_utc: dt.datetime, offset: dt.timedelta,
               limit_s: float = MAX_CLOCK_ERROR_S) -> bool:
    return abs(clock_error_s(device_local, host_utc, offset)) <= limit_s


HOLD_TOLERANCE_S = 120.0


def clock_held(set_to: dt.datetime, read_at_end: dt.datetime, elapsed_s: float,
               tolerance_s: float = HOLD_TOLERANCE_S) -> bool:
    """Did a clock this run SET keep running from that value? The Ultimate's SNTP client can
    resync the RTC mid-run; a date case whose clock moved then proves nothing, so the rig
    reports it INCONCLUSIVE. `elapsed_s` is the host's time between the set and the read."""
    return abs((read_at_end - (set_to + dt.timedelta(seconds=elapsed_s))).total_seconds()) <= tolerance_s


def decide_exit(base_rc: int, failed: int, inconclusive: int, inconclusive_rc: int = 78) -> int:
    """The rig's exit code. A failure always exits non-zero (the base code, else 1); 78 only when
    the run would otherwise have exited 0."""
    if base_rc != 0:
        return base_rc
    if failed:
        return 1
    return inconclusive_rc if inconclusive else 0


def parse_clock_arg(text: str):
    """--clock: 'as-is', 'correct', or an explicit device-local 'YYYY-MM-DD[ HH:MM[:SS]]' (default 12:00)."""
    t = text.strip()
    if t in ("as-is", "correct"):
        return t
    m = _CLOCK_ARG_RE.match(t)
    if not m:
        raise ClockError(f"--clock {text!r}: want as-is, correct, or YYYY-MM-DD[ HH:MM[:SS]]")
    y, mo, d, h, mi, s = (int(g) if g is not None else dflt
                          for g, dflt in zip(m.groups(), (0, 0, 0, 12, 0, 0)))
    try:
        return dt.datetime(y, mo, d, h, mi, s)
    except ValueError as exc:
        raise ClockError(f"--clock {text!r}: {exc}") from None


def parse_openssl_dates(text: str) -> tuple[dt.datetime, dt.datetime]:
    """(notBefore, notAfter) from `openssl x509 -noout -dates` output (UTC)."""
    out = {}
    for key in ("notBefore", "notAfter"):
        m = re.search(key + r"=\s*" + _OPENSSL_RE.pattern, text)
        if not m:
            raise ClockError(f"no {key} in {text!r}")
        mon, day, h, mi, s, yr = m.groups()
        out[key] = dt.datetime(int(yr), _MONTHS.index(mon) + 1, int(day), int(h), int(mi), int(s))
    return out["notBefore"], out["notAfter"]


@dataclass(frozen=True)
class Expected:
    clockf: int                 # 0 = the clock was used, 1 = build date stands in
    kind: str                   # "ok" | "fail"
    reason: int | None          # CHAIN FAIL reason byte, None when ok
    suffix: str                 # " CLOCK NOT SET" or ""


def expected_verdict(today: dt.date | None, not_before: dt.date, not_after: dt.date,
                     build: dt.date) -> Expected:
    """What the ring's date test makes of `today` (None = no usable reply) for a leaf valid
    not_before..not_after, in an image built on `build`. Assumes every other check passes."""
    usable = today is not None and today >= build
    one = dt.timedelta(days=1)
    eff = today if usable else build
    # p384_clockf and the " CLOCK NOT SET" suffix exist on CHAIN OK only: the driver copies
    # the ring's flag on CONTINUE, and a CHAIN FAIL line carries the reason alone
    if eff > not_after + one:
        return Expected(0, "fail", RR_EXPIRED, "")
    if usable and today + one < not_before:
        return Expected(0, "fail", RR_NOTYET, "")
    return Expected(0 if usable else 1, "ok", None, "" if usable else " CLOCK NOT SET")


def format_expected(e: Expected) -> str:
    if e.kind == "ok":
        return f"CHAIN OK ...{e.suffix} (clockf {e.clockf})"
    return f"CHAIN FAIL {e.reason:02X}{e.suffix} (clockf {e.clockf})"
