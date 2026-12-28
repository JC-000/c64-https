#!/usr/bin/env python3
"""Hardware-free tests of tools/uci/_chain_screen.py: what the chain check's screen
means, and that the walker answers each prompt once.

Runs under pytest and standalone:  python3 tools/test_chain_screen_unit.py
"""
from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "tools" / "uci"))
sys.path.insert(0, str(REPO / "tools"))

import _chain_screen as cs  # noqa: E402


def scr(*rows: str) -> list[str]:
    return [r.lower() for r in rows] + [""] * (25 - len(rows))


def test_open_prompt_ids():
    cases = {
        "NEW KEY IS CA-SIGNED. ACCEPT? Y/N": "signed",
        "ACCEPT? Y/N": "nv_accept",
        "TRUST THIS KEY? Y/N": "nv_trust",
        "CONTINUE UNPINNED? Y/N": "unpinned",
        "ACCEPT ON RETRY? A=YES": "accept_retry",
    }
    for text, pid in cases.items():
        assert cs.open_prompt(scr("CHAIN OK X", text + " ")) == pid, text
        assert cs.open_prompt(scr("CA NOT VERIFIED 41", text + " ")) == pid, text


def test_answered_prompt_is_not_open():
    assert cs.open_prompt(scr("CA NOT VERIFIED 41", "TRUST THIS KEY? Y/N Y", "KEY RECORDED A1B2C3D4")) is None
    assert cs.open_prompt(scr("CA NOT VERIFIED 41", "TRUST THIS KEY? Y/N N")) is None
    assert cs.open_prompt(scr("")) is None


def test_prompt_wrapped_over_two_rows():
    assert cs.open_prompt(scr("CA NOT VERIFIED 41", "TRUST THIS", "KEY? Y/N ")) == "nv_trust"


def test_no_negative_check_time():
    tl = cs.Timeline()
    for name, when in (("g", 0.0), ("typed", 1.0), ("verdict", 60.0), ("closed", 180.0)):
        tl.mark(name, when)
    assert tl.durations()["check"] is None
    assert tl.durations()["handshake_get"] == 179.0


def test_anchor_ok():
    ye2 = cs.verdict_of(scr("CHAIN OK LETSENCRYPT YE2"))
    assert cs.anchor_ok(ye2, ("LETSENCRYPT YE2",))
    assert cs.anchor_ok(ye2, cs.ANCHORS)
    assert not cs.anchor_ok(ye2, ("LETSENCRYPT YE1",))
    for bad in ("CHAIN OK SOMEONE ELSE", "CHAIN FAIL 70", "CA NOT VERIFIED 42"):
        assert not cs.anchor_ok(cs.verdict_of(scr(bad)), cs.ANCHORS), bad
    assert not cs.anchor_ok(None, cs.ANCHORS)


def test_refused_key_faults():
    ok = cs.verdict_of(scr("CHAIN OK LETSENCRYPT YE2"))
    good = scr("NEW KEY IS CA-SIGNED. ACCEPT? Y/N N", "** UNPINNED: KEY NOT CHECKED **")
    assert cs.refused_key_faults(good, ok, True, cs.ANCHORS) == []
    fail = cs.verdict_of(scr("CHAIN FAIL 70"))
    assert len(cs.refused_key_faults(good, fail, True, cs.ANCHORS)) == 1
    assert len(cs.refused_key_faults(good, None, True, cs.ANCHORS)) == 1
    assert len(cs.refused_key_faults(scr("CONTINUE UNPINNED? Y/N N"), ok, True, cs.ANCHORS)) == 1
    assert len(cs.refused_key_faults(good, ok, False, cs.ANCHORS)) == 1


def test_verdicts():
    v = cs.verdict_of(scr("CHAIN OK LETSENCRYPT YE2"))
    assert v["kind"] == "ok" and v["anchor"] == "LETSENCRYPT YE2" and not v["clock_not_set"]
    for nm in ("LETSENCRYPT YE1", "LETSENCRYPT YE3"):
        v = cs.verdict_of(scr("CHAIN OK " + nm))
        assert v["kind"] == "ok" and v["anchor"] == nm and not v["clock_not_set"]
    assert cs.verdict_of(scr("CA NOT VERIFIED 68", "TRUST THIS KEY? Y/N "))["reason"] == "68"
    v = cs.verdict_of(scr("CHAIN OK SECTIGO E36 CLOCK NOT SET"))
    assert v["anchor"] == "SECTIGO E36" and v["clock_not_set"]
    assert cs.verdict_of(scr("CHAIN FAIL 70"))["reason"] == "70"
    assert cs.verdict_of(scr("CERTIFICATE NOT FOR THIS HOST"))["kind"] == "name"
    v = cs.verdict_of(scr("CA NOT VERIFIED 62", "TRUST THIS KEY? Y/N "))
    assert v["kind"] == "not_checked" and v["reason"] == "62"
    assert cs.verdict_of(scr("TRUST THIS KEY? Y/N ")) is None
    # first use CHAIN FAIL: reason, then the not-recorded line, no question
    assert cs.verdict_of(scr("CHAIN FAIL 05", "KEY NOT RECORDED"))["reason"] == "05"
    assert cs.verdict_of(scr("CHECKING CERTIFICATE (UP TO 2 MIN)")) is None


def test_recorded_hash():
    assert cs.recorded_hash(scr("KEY RECORDED 0A1B2C3D")) == "0A1B2C3D"
    assert cs.recorded_hash(scr("KEY NOT RECORDED")) is None


class Fake:
    """A scripted sequence of screens; a sent key answers the open prompt."""

    def __init__(self, frames):
        self.frames, self.i, self.sent, self.t = frames, 0, [], 0.0

    def read(self):
        f = self.frames[min(self.i, len(self.frames) - 1)]
        self.i += 1
        return f

    def clock(self):
        return self.t

    def sleep(self, s):
        self.t += s


def test_walker_answers_each_prompt_once_and_times_it():
    p = "TRUST THIS KEY? Y/N "
    nv = "CA NOT VERIFIED 41"
    frames = [
        scr("CONNECTION CLOSED"),
        scr("CONNECTION CLOSED", "CHECKING CERTIFICATE (UP TO 2 MIN)"),
        scr("CONNECTION CLOSED", "CHECKING CERTIFICATE (UP TO 2 MIN)", nv, p),
        scr("CONNECTION CLOSED", "CHECKING CERTIFICATE (UP TO 2 MIN)", nv, p),      # key not yet echoed
        scr("CONNECTION CLOSED", "CHECKING CERTIFICATE (UP TO 2 MIN)", nv, p.rstrip() + " N", "KEY NOT RECORDED"),
    ]
    f = Fake(frames)
    w = cs.ChainWalker(f.read, f.sent.append, {"nv_trust": "n"}, clock=f.clock, sleep=f.sleep, poll=0.5)
    assert w.run(lambda tl: "recorded" in tl.t, 30)
    assert f.sent == ["n"], f.sent                    # one key for one prompt
    tl = w.tl
    assert tl.t["closed"] == 0.0 and tl.t["checking"] == 0.5 and tl.t["prompt"] == 1.0
    assert tl.max_gap() == 0.5
    assert tl.durations()["check"] == 1.0


def test_walker_two_distinct_prompts():
    a = "NEW KEY IS CA-SIGNED. ACCEPT? Y/N "
    b = "CONTINUE UNPINNED? Y/N "
    frames = [scr("X", a), scr("X", a.rstrip() + " N", b), scr("X", a.rstrip() + " N", b.rstrip() + " N")]
    f = Fake(frames)
    w = cs.ChainWalker(f.read, f.sent.append, {"signed": "n", "unpinned": "n"}, clock=f.clock, sleep=f.sleep)
    w.run(lambda tl: len(tl.answers) == 2, 5)
    assert [x[0] for x in w.tl.answers] == ["signed", "unpinned"]


def test_default_answer_is_no():
    f = Fake([scr("CONTINUE UNPINNED? Y/N ")])
    w = cs.ChainWalker(f.read, f.sent.append, {}, clock=f.clock, sleep=f.sleep)
    w.step()
    assert f.sent == ["n"]


if __name__ == "__main__":
    n = 0
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            fn()
            n += 1
            print(f"  ok  {name}")
    print(f"{n} passed")


def test_retry_reads_recovers_and_gives_up():
    class C:
        def __init__(self, fails):
            self.fails, self.calls = fails, 0

        def read_mem(self, a, n):
            self.calls += 1
            if self.calls <= self.fails:
                raise TimeoutError("20 s")
            return b"ok"

    logs, naps = [], []
    c = C(4)
    cs.ReadRetries.count = 0
    cs.retry_reads(c, sleep=naps.append, log=logs.append)
    assert c.read_mem(0, 1) == b"ok" and cs.ReadRetries.count == 4 and len(logs) == 4 and naps == [2.0] * 4
    c2 = C(5)
    cs.retry_reads(c2, sleep=lambda s: None, log=lambda m: None)
    try:
        c2.read_mem(0, 1)
        raise AssertionError("should have raised")
    except TimeoutError:
        pass
    assert c2.calls == 5
