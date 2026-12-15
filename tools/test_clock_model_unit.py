#!/usr/bin/env python3
"""Hardware-free tests of tools/uci/_clock_model.py: the device-clock encodings and what
each clock value must make of a certificate's validity (a red case per branch).

Runs under pytest and standalone:  python3 tools/test_clock_model_unit.py
"""
from __future__ import annotations

import datetime as dt
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "tools" / "uci"))

import _clock_model as cm  # noqa: E402

D = dt.date
BUILD = D(2026, 1, 1)
NB, NA = D(2026, 10, 28), D(2027, 1, 26)


def raises(fn, *a):
    try:
        fn(*a)
    except cm.ClockError:
        return True
    return False


def test_verdict_branches():
    ev = lambda today: cm.expected_verdict(today, NB, NA, BUILD)  # noqa: E731
    # clock used, inside the validity
    assert ev(D(2026, 12, 10)) == cm.Expected(0, "ok", None, "")
    # unreadable clock: build date stands in, notBefore untested
    assert ev(None) == cm.Expected(1, "ok", None, " CLOCK NOT SET")
    # earlier than the build date: same as unreadable
    assert ev(D(2025, 6, 15)) == cm.Expected(1, "ok", None, " CLOCK NOT SET")
    # after the build date but before notBefore (beyond the one day of slack)
    assert ev(D(2026, 6, 15)) == cm.Expected(0, "fail", cm.RR_NOTYET, "")
    # after notAfter by more than a day
    assert ev(D(2027, 3, 1)) == cm.Expected(0, "fail", cm.RR_EXPIRED, "")


def test_boundaries_and_slack():
    ev = lambda today: cm.expected_verdict(today, NB, NA, BUILD)  # noqa: E731
    assert ev(BUILD).clockf == 0                       # equal to the build date is usable
    assert ev(BUILD - dt.timedelta(days=1)).clockf == 1
    assert ev(NB - dt.timedelta(days=1)).kind == "ok"  # one day early: slack
    assert ev(NB - dt.timedelta(days=2)).reason == cm.RR_NOTYET
    assert ev(NA + dt.timedelta(days=1)).kind == "ok"  # one day late: slack
    assert ev(NA + dt.timedelta(days=2)).reason == cm.RR_EXPIRED


def test_unusable_clock_cannot_rescue_an_expired_leaf():
    # the leaf expired before the image was built: refused whatever the clock says
    e = cm.expected_verdict(None, D(2024, 1, 1), D(2025, 6, 1), BUILD)
    assert (e.kind, e.reason) == ("fail", cm.RR_EXPIRED)
    e = cm.expected_verdict(D(2025, 1, 1), D(2024, 1, 1), D(2025, 6, 1), BUILD)
    assert (e.kind, e.reason) == ("fail", cm.RR_EXPIRED)


def test_parse_device_time():
    assert cm.parse_device_time(b"2026/12/10 08:05:09") == dt.datetime(2026, 12, 10, 8, 5, 9)
    assert cm.parse_device_time(b"Thu 2026/12/10 08:05:09") == dt.datetime(2026, 12, 10, 8, 5, 9)
    for bad in (b"", b"2026-12-10 08:05:09", b"2026/13/10 08:05:09", b"2026/12/10 08:05:0", b"x" * 19):
        assert raises(cm.parse_device_time, bad), bad


def test_set_time_bytes():
    assert cm.set_time_bytes(dt.datetime(2026, 12, 10, 8, 5, 9)) == bytes([126, 12, 10, 8, 5, 9])
    assert raises(cm.set_time_bytes, dt.datetime(2080, 1, 1))
    assert raises(cm.set_time_bytes, dt.datetime(1979, 12, 31))


def test_offset_derivation():
    host = dt.datetime(2026, 12, 10, 8, 0, 0)
    assert cm.derive_offset(host + dt.timedelta(seconds=7), host) == dt.timedelta(0)
    assert cm.derive_offset(host + dt.timedelta(hours=1, seconds=-20), host) == dt.timedelta(hours=1)
    assert cm.derive_offset(host - dt.timedelta(hours=5, minutes=30), host) == -dt.timedelta(hours=5, minutes=30)
    # a clock that is simply wrong cannot name its zone
    assert raises(cm.derive_offset, host + dt.timedelta(days=30), host)
    assert raises(cm.derive_offset, host + dt.timedelta(minutes=7), host)


def test_restore_gate():
    host = dt.datetime(2026, 12, 10, 8, 0, 0)
    off = dt.timedelta(hours=1)
    assert cm.restore_ok(host + off + dt.timedelta(seconds=59), host, off)
    assert not cm.restore_ok(host + off + dt.timedelta(seconds=61), host, off)
    assert not cm.restore_ok(host + off - dt.timedelta(seconds=61), host, off)
    assert not cm.restore_ok(host, host, off)           # forgot the offset: an hour out


def test_clock_arg():
    assert cm.parse_clock_arg("as-is") == "as-is"
    assert cm.parse_clock_arg("correct") == "correct"
    assert cm.parse_clock_arg("2026-06-15") == dt.datetime(2026, 6, 15, 12, 0, 0)
    assert cm.parse_clock_arg("2026-06-15 03:04") == dt.datetime(2026, 6, 15, 3, 4, 0)
    for bad in ("", "now", "2026-13-01", "15/06/2026", "2026-06-15 25:00"):
        assert raises(cm.parse_clock_arg, bad), bad


def test_openssl_dates():
    nb, na = cm.parse_openssl_dates("notBefore=Oct 28 12:00:00 2026 GMT\nnotAfter=Jan  26 11:59:59 2027 GMT\n")
    assert nb == dt.datetime(2026, 10, 28, 12, 0, 0) and na == dt.datetime(2027, 1, 26, 11, 59, 59)
    assert raises(cm.parse_openssl_dates, "notBefore=Oct 28 12:00:00 2026 GMT")


def test_stub_fits_the_low_ram_window_and_calls_what_it_should():
    import json
    import tempfile
    import _device_clock as dc
    import _memory_policy as mp
    labels = json.loads((REPO / "tools" / "rig_scratch_profiles.json").read_text())["uci-comb-trust"]["labels"]
    L = {n: 0x2000 + 3 * i for i, n in enumerate(dc.NEED)}
    with tempfile.TemporaryDirectory() as td:
        lp, pp = Path(td) / "labels.txt", Path(td) / "c64-https.prg"
        lp.write_text(labels)
        pp.write_bytes(b"\x01\x08" + bytes(64))
        _, arb = mp.build_policy_and_low_ram_arbiter(lp, pp)
        clk = dc.DeviceClock(None, L, arb.alloc)
    lo = min(w[0] for w in (mp.LOW_RAM_SCRATCH, mp.LOW_RAM_SCRATCH_PAGE2))
    hi = max(w[1] for w in (mp.LOW_RAM_SCRATCH, mp.LOW_RAM_SCRATCH_PAGE2))
    for addr in (clk.at, clk.op, clk.tm, clk.resp, clk.res, clk.cnt, clk.sent):
        assert lo <= addr <= hi, hex(addr)
    assert clk.at + len(clk.code) <= clk.op or clk.op + 40 <= clk.at       # no overlap with the cells
    # the SET frame: target $01, command $27, then the six cells, in that order
    code = clk.code
    for needed in (L["uci_begin_cmd"], L["uci_put_byte"], L["dos_finish"], L["dos_gettime"]):
        assert bytes([0x20, needed & 0xFF, needed >> 8]) in code, hex(needed)
    assert bytes([0xA9, 0x27]) in code and bytes([0xA9, 0x01]) in code
    assert code.endswith(bytes([0xA9, 0xA5, 0x8D, clk.sent & 0xFF, clk.sent >> 8, 0x60]))


def test_clock_held():
    t0 = dt.datetime(2040, 1, 1, 12, 0, 0)
    # kept running: 8 minutes later it reads 8 minutes later (a few seconds of boot/poll slack)
    assert cm.clock_held(t0, t0 + dt.timedelta(seconds=480 + 9), 480)
    # resynced to the real time (the observed case): not held
    assert not cm.clock_held(t0, dt.datetime(2026, 12, 14, 21, 40, 59), 480)
    # moved by a few minutes either way: not held
    assert not cm.clock_held(t0, t0 + dt.timedelta(seconds=480 + 600), 480)
    assert not cm.clock_held(t0, t0 + dt.timedelta(seconds=480 - 600), 480)


def test_clock_held_boundary():
    t0 = dt.datetime(2040, 1, 1, 12, 0, 0)
    tol = 120                                      # literal on purpose: the boundary is the contract
    for sign in (1, -1):
        assert cm.clock_held(t0, t0 + dt.timedelta(seconds=300 + sign * (tol - 1)), 300)
        assert cm.clock_held(t0, t0 + dt.timedelta(seconds=300 + sign * tol), 300)
        assert not cm.clock_held(t0, t0 + dt.timedelta(seconds=300 + sign * (tol + 1)), 300)


def test_decide_exit():
    d = cm.decide_exit
    assert d(0, 0, 0) == 0
    assert d(0, 0, 1) == 78                       # inconclusive, nothing failed
    assert d(1, 1, 1) == 1                        # failure beats inconclusive
    assert d(1, 0, 1) == 1                        # a non-zero base code (cleanup, exception) beats it too
    assert d(6, 0, 1) == 6
    assert d(0, 1, 1) == 1 and d(0, 1, 0) == 1    # a counted failure never exits 0
    assert d(1, 1, 0) == 1


class _FakeClk:
    def __init__(self, reads):
        self.reads, self.sets = reads, []

    def install(self):
        pass

    def get(self):
        return self.reads

    def set_reads_as(self, when):
        self.sets.append(when)
        return when


def _restore(set_value, at_end, elapsed):
    import time
    import rig_chain_check as rig
    rig.boot_to_basic = lambda *a, **k: None
    clock = {"set_value": set_value, "set_at": time.monotonic() - elapsed, "offset_s": 0}
    inc = []
    rig.clock_restore(None, _FakeClk(at_end), b"", clock, inc)
    return clock, inc


def test_clock_restore_reports_a_moved_clock():
    t0 = dt.datetime(2040, 1, 1, 12, 0, 0)
    clock, inc = _restore(t0, dt.datetime(2026, 12, 14, 21, 40, 59), 480)
    assert clock["held"] is False and len(inc) == 1 and "moved" in inc[0]
    clock, inc = _restore(t0, t0 + dt.timedelta(seconds=485), 480)
    assert clock["held"] is True and inc == []


def _wind(*, restore=None, disable=None, clock_restore=None, changed=False, uci_on=True, before=True,
          failed=(), inconclusive=(), latch=None, out=None, clock_ok=True):
    """rig_chain_check.wind_down with the device, the clock and the store faked."""
    import tempfile
    import rig_chain_check as rig
    saved = {n: getattr(rig, n) for n in ("clean_up", "restore_device_state", "clock_restore")}
    seen = {"calls": []}
    rig.clean_up = lambda store: (0, "cleanup: nothing")
    disable = disable or (lambda c: None)
    restore = restore or (lambda c, b: (True, {}))
    rig.restore_device_state = lambda c, b: (seen["calls"].append("device"), restore(c, b))[1]

    def cr(client, clk, prg, clock, inc):
        seen["inc"] = inc
        seen["calls"].append("clock")
        clock["restore"] = {"ok": clock_ok}
        (clock_restore or (lambda inc: None))(inc)
    rig.clock_restore = cr
    run = rig.Run(None, {}, "sha")
    run.r8 = latch or (lambda name: 0xA5)
    run.failed.extend(failed)
    run.inconclusive.extend(inconclusive)
    clock = {"changed": changed}
    out = out or Path(tempfile.mkdtemp())
    seen["out"] = out
    try:
        cleanup = rig.wind_down(object(), uci_on, {"b": 1} if before else None, run, out,
                                object() if changed else None, b"", clock, None, lambda: disable(None))
    finally:
        for n, f in saved.items():
            setattr(rig, n, f)
    seen["lock"] = "released"           # main's own finally; wind_down must simply return
    return run, None, seen, cleanup


def _boom(*a):
    raise RuntimeError("device did not answer")


def test_wind_down_clean_run():
    run, _, _, cleanup = _wind()
    assert run.failed == [] and cleanup == (0, "cleanup: nothing")


def test_wind_down_a_raising_restore_is_a_failure():
    run, _, _, _ = _wind(restore=_boom)
    assert any("restore raised" in f for f in run.failed)


def test_wind_down_a_raising_teardown_is_a_failure_and_the_restore_still_runs():
    calls = []
    run, _, _, _ = _wind(disable=_boom, restore=lambda c, b: (calls.append(1), (True, {}))[1])
    assert any("teardown raised" in f for f in run.failed) and calls == [1]


def test_main_releases_the_lock_in_a_finally_around_wind_down():
    import ast
    import inspect
    import rig_chain_check as rig
    main = ast.parse(inspect.getsource(rig.main)).body[0]
    ok = False
    for tr in ast.walk(main):
        if isinstance(tr, ast.Try) and any(isinstance(n, ast.Call) and getattr(n.func, "attr", "") == "release"
                                           for f in tr.finalbody for n in ast.walk(f)):
            body = "\n".join(ast.unparse(x) for x in tr.body)
            ok = ok or "wind_down(" in body
    assert ok, "wind_down must sit in a try whose finally releases the lock"


def _result(seen):
    import json
    return json.loads((seen["out"] / "result.json").read_text())


def test_result_json_agrees_with_a_raising_restore():
    run, _, seen, _ = _wind(restore=_boom)
    assert any("restore raised" in f for f in _result(seen)["failed"])


def test_result_json_agrees_with_a_refused_restore_and_has_the_device_restore_entry():
    run, _, seen, _ = _wind(restore=lambda c, b: (False, {"why": "x"}))
    r = _result(seen)
    assert any("not restored" in f for f in r["failed"]) and r["notes"]["device_restore"] == {"why": "x"}


def test_a_latch_read_that_raises_is_a_failure_and_the_restores_still_run():
    run, _, seen, _ = _wind(latch=_boom, changed=True)
    assert any("latch" in f for f in run.failed) and seen["calls"] == ["clock", "device"]


def test_a_result_write_that_raises_is_a_failure_and_the_restores_still_run():
    run, _, seen, _ = _wind(out=Path("/nonexistent-dir/x"), changed=True)
    assert any("result.json" in f for f in run.failed) and seen["calls"] == ["clock", "device"]


def test_a_clock_restore_that_reports_not_ok_is_a_failure():
    run, _, _, _ = _wind(changed=True, clock_ok=False)
    assert any("clock not restored" in f for f in run.failed)


def test_wind_down_a_refused_restore_is_a_failure():
    run, _, _, _ = _wind(restore=lambda c, b: (False, {}))
    assert any("not restored" in f for f in run.failed)


def test_wind_down_hands_clock_restore_the_runs_own_inconclusive_list():
    run, _, seen, _ = _wind(changed=True, clock_restore=lambda inc: inc.append("moved"))
    assert seen["inc"] is run.inconclusive and run.inconclusive == ["moved"]


def test_exit_code_wiring():
    import rig_chain_check as rig
    ok, bad = (0, "ok"), (1, "cleanup failed")
    mk = lambda failed, inc: type("R", (), {"passed": 3, "failed": ["x"] * failed, "inconclusive": ["i"] * inc})()  # noqa: E731
    assert rig.exit_code(mk(0, 0), ok) == 0
    assert rig.exit_code(mk(0, 1), ok) == 78          # nothing failed: INCONCLUSIVE
    assert rig.exit_code(mk(1, 1), ok) == 1           # a failure outranks it
    assert rig.exit_code(mk(0, 0), bad) == 1          # a failed cleanup is a failure
    assert rig.exit_code(mk(0, 1), bad) == 1          # ... and outranks INCONCLUSIVE
    assert rig.exit_code(mk(2, 0), ok) == 1


def test_main_ends_with_exit_code_of_the_run():
    import ast
    import inspect
    import rig_chain_check as rig
    last = ast.parse(inspect.getsource(rig.main)).body[0].body[-1]
    assert isinstance(last, ast.Return) and ast.unparse(last.value) == "exit_code(run, cleanup)"


if __name__ == "__main__":
    ran = 0
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            fn()
            ran += 1
            print(f"ok    {name}")
    print(f"{ran} passed")
