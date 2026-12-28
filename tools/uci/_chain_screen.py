"""What the P-384 post-session chain check puts on the screen, and a walker that answers it.

Shared by rig_chain_check.py, rig_https_banner.py and rig_trust_policy.py.
Everything here that decides anything is a pure function of the screen text,
so tools/test_chain_screen_unit.py runs it with no device.

The screen (src/p384_driver.s, src/net/uci/trust_policy.s), in the order a
fetch prints it after the response body (the policy withholds the body until
it has decided):

    CONNECTION CLOSED
    CHECKING CERTIFICATE (UP TO 2 MIN)        only when the check runs
    CHAIN OK <ANCHOR>[ CLOCK NOT SET]        verdict lines; each is a line
    CHAIN FAIL <reason hex>                  of its own
    CERTIFICATE NOT FOR THIS HOST            (NOT CHECKED, name mismatch)
    CA NOT VERIFIED <nn>                     NOT CHECKED, nn = why (RN_/PR_ hex),
    TRUST THIS KEY? Y/N                      then, on the next row: first use
    ACCEPT? Y/N                              key changed (not CA-signed)
    NEW KEY IS CA-SIGNED. ACCEPT? Y/N        key changed, CHAIN OK
    PREVIOUS KEY WAS CA-VERIFIED             key changed, downgrade: no question
    CONTINUE UNPINNED? Y/N                   key changed, accept refused (CHAIN FAIL
                                             on first use asks nothing)
    KEY RECORDED <hash4>  /  KEY NOT RECORDED  /  ACCEPT ARMED: G, SAME HOST

A prompt is OPEN when the last non-blank row ends in "Y/N" (or "A=YES"): the
cursor sits after it. Once answered, the echoed key follows on that row, so
the row no longer ends that way. That is the whole detection, and it is why
the walker never sends a key twice for one prompt: a duplicate would be read
by the NEXT question.

Timing is quantised by the poll: every timestamp is the time a poll first SAW
the text, so it is at most one poll gap late. The timeline reports the largest
gap it observed.
"""
from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from typing import Callable

# --- the strings (src/p384_driver.s, src/net/uci/trust_policy.s) ---------------
CLOSED = "CONNECTION CLOSED"
CHECKING = "CHECKING CERTIFICATE"
NOT_FOR_HOST = "CERTIFICATE NOT FOR THIS HOST"
RECORDED = "KEY RECORDED"
NOT_RECORDED = "KEY NOT RECORDED"
ARMED = "ACCEPT ARMED: G, SAME HOST"
PREV_CA = "PREVIOUS KEY WAS CA-VERIFIED"
VERIFIER_NEEDED = "VERIFIER FILE NEEDED"

#: prompt id -> the text the row carries while it is open, most specific first.
PROMPTS: tuple[tuple[str, str], ...] = (
    ("signed", "NEW KEY IS CA-SIGNED. ACCEPT? Y/N"),
    ("nv_accept", "ACCEPT? Y/N"),                    # row after "CA NOT VERIFIED nn"
    ("nv_trust", "TRUST THIS KEY? Y/N"),             # row after "CA NOT VERIFIED nn"
    ("unpinned", "CONTINUE UNPINNED? Y/N"),
    ("accept_retry", "ACCEPT ON RETRY? A=YES"),      # the pre-chain image
    ("record_q", "RECORD KEY? A=YES"),               # TRUST_BUNDLE only
)

_OK_RE = re.compile(r"^CHAIN OK (.*?)\s*$")
_FAIL_RE = re.compile(r"^CHAIN FAIL ([0-9A-F]{2})\s*$")
_NV_RE = re.compile(r"^CA NOT VERIFIED ([0-9A-F]{2})\s*$")
_REC_RE = re.compile(r"KEY RECORDED ([0-9A-F]{8})")


def rows(lines: list[str]) -> list[str]:
    """Uppercased, right-stripped rows (decode_screen returns lowercase)."""
    return [ln.upper().rstrip() for ln in lines]


def open_prompt(lines: list[str]) -> str | None:
    """The id of the prompt waiting for a key, or None.

    The last non-blank row decides; a prompt is also accepted when it was
    wrapped across the last two rows.
    """
    r = [x for x in rows(lines) if x.strip()]
    if not r:
        return None
    tails = [r[-1]]
    if len(r) > 1:
        tails.append(r[-2].rstrip() + " " + r[-1].lstrip())
    for tail in tails:
        t = tail.rstrip()
        if not (t.endswith("Y/N") or t.endswith("A=YES")):
            continue
        for pid, text in PROMPTS:
            if t.endswith(text):
                return pid
    return None


def verdict_of(lines: list[str]) -> dict | None:
    """The check's outcome as the screen states it, or None if not (yet) shown.

    {"kind": "ok"|"fail"|"name"|"not_checked", "text": <the line>, "anchor"/"reason"/"clock_not_set"}
    "not_checked" is the policy's "CA NOT VERIFIED nn" row (reason = nn, hex);
    a name mismatch prints its own line first.
    """
    for ln in rows(lines):
        s = ln.strip()
        m = _OK_RE.match(s)
        if m:
            body = m.group(1)
            clock = body.endswith("CLOCK NOT SET")
            anchor = body[: -len("CLOCK NOT SET")].strip() if clock else body
            return {"kind": "ok", "text": s, "anchor": anchor, "clock_not_set": clock}
        m = _FAIL_RE.match(s)
        if m:
            return {"kind": "fail", "text": s, "reason": m.group(1)}
        if s == NOT_FOR_HOST:
            return {"kind": "name", "text": s}
        m = _NV_RE.match(s)
        if m:
            return {"kind": "not_checked", "text": s, "reason": m.group(1)}
    return None


#: every anchor built into the ring (src/p384_driver.s P_ANCHORS), by the CN of its certificate
ANCHOR_BY_ISSUER_CN = {
    "YE1": "LETSENCRYPT YE1",
    "YE2": "LETSENCRYPT YE2",
    "YE3": "LETSENCRYPT YE3",
    "Sectigo Public Server Authentication CA DV E36": "SECTIGO E36",
}
ANCHORS = tuple(ANCHOR_BY_ISSUER_CN.values())


def anchor_ok(verdict: dict | None, allowed: tuple[str, ...]) -> bool:
    """The screen says CHAIN OK and names one of `allowed`."""
    return verdict is not None and verdict["kind"] == "ok" and verdict["anchor"] in allowed


def refused_key_faults(screen_rows: list[str], verdict: dict | None, handshake_done: bool,
                       allowed: tuple[str, ...]) -> list[str]:
    """For a follow-up fetch of a host that serves more than one leaf key and met another one
    than the store's: what is wrong with it. The key must have been refused and then fetched
    unpinned, and a verdict on the new key must be a CHAIN OK."""
    text = " ".join(x.strip() for x in rows(screen_rows))
    faults = []
    if not anchor_ok(verdict, allowed):
        faults.append(f"the new key's verdict is not CHAIN OK under {allowed}: {verdict}")
    if "** UNPINNED" not in text:
        faults.append("no UNPINNED redial")
    if not handshake_done:
        faults.append("the unpinned redial did not complete a handshake")
    return faults


def recorded_hash(lines: list[str]) -> str | None:
    m = _REC_RE.search(" ".join(rows(lines)))
    return m.group(1) if m else None


def contains(lines: list[str], needle: str) -> bool:
    return needle in " ".join(x.strip() for x in rows(lines))


# --- the timeline --------------------------------------------------------------
EVENTS = ("g", "typed", "closed", "checking", "verdict", "prompt", "answered",
          "recorded", "body", "done")


@dataclass
class Timeline:
    """First-seen times (monotonic seconds) of each event, plus the poll gaps."""
    t: dict[str, float] = field(default_factory=dict)
    texts: dict[str, str] = field(default_factory=dict)
    polls: list[float] = field(default_factory=list)
    answers: list[tuple[str, str, float]] = field(default_factory=list)   # (prompt id, key, t)
    prompts: list[tuple[str, float]] = field(default_factory=list)

    def mark(self, name: str, when: float, text: str = "") -> bool:
        if name in self.t:
            return False
        self.t[name] = when
        if text:
            self.texts[name] = text
        return True

    def poll(self, when: float) -> None:
        self.polls.append(when)

    def max_gap(self) -> float:
        p = self.polls
        return max((b - a for a, b in zip(p, p[1:])), default=0.0)

    def span(self, a: str, b: str) -> float | None:
        return self.t[b] - self.t[a] if a in self.t and b in self.t else None

    def durations(self) -> dict[str, float | None]:
        """handshake+GET, the check itself, total. The check runs from the close
        to the verdict (or, with no verdict line, to the first prompt/record)."""
        end_check = next((k for k in ("verdict", "prompt", "recorded") if k in self.t), None)
        start = "typed" if "typed" in self.t else "g"
        last = next((k for k in ("body", "answered", "recorded", "verdict", "done") if k in self.t), None)
        check = self.span("closed", end_check) if end_check else None
        if check is not None and check < 0:      # an unpinned redial closed after the refused key's verdict
            check = None
        out = {
            "handshake_get": self.span(start, "closed"),
            "check": check,
            "total": self.span("g", last) if last else None,
        }
        return out


class ChainWalker:
    """Polls the screen, timestamps what appears, answers prompts exactly once.

    read_lines()  -> the 25 decoded rows
    send(key)     -> types one unshifted key ("y"/"n"/"\\r")
    answers       -> {prompt id: key}; an id with no entry gets `default`
    settled()     -> True once do_https_get's policy is finished (optional)
    body_needle   -> text whose appearance means the body was shown (optional)
    """

    def __init__(self, read_lines: Callable[[], list[str]], send: Callable[[str], None],
                 answers: dict[str, str], *, default: str = "n",
                 clock: Callable[[], float] = time.monotonic,
                 sleep: Callable[[float], None] = time.sleep, poll: float = 0.25,
                 settled: Callable[[], bool] | None = None,
                 body_needle: str | None = None, timeline: Timeline | None = None):
        self.read_lines, self.send = read_lines, send
        self.answers, self.default = dict(answers), default
        self.clock, self.sleep, self.poll = clock, sleep, poll
        self.settled, self.body_needle = settled, body_needle
        self.tl = timeline or Timeline()
        self.last_lines: list[str] = []
        self.seen_rows: list[str] = []        # every distinct row seen, in order of first sight
        self._answered_open: str | None = None
        self.stuck: str | None = None

    def _remember(self, lines: list[str]) -> None:
        for r in rows(lines):
            if r.strip() and r not in self.seen_rows:
                self.seen_rows.append(r)

    def step(self) -> None:
        now = self.clock()
        lines = self.read_lines()
        self.tl.poll(now)
        self.last_lines = lines
        self._remember(lines)
        tl = self.tl
        if contains(lines, CLOSED):
            tl.mark("closed", now)
        if contains(lines, CHECKING):
            tl.mark("checking", now)
        v = verdict_of(lines)
        if v:
            tl.mark("verdict", now, v["text"])
        if contains(lines, RECORDED) or contains(lines, NOT_RECORDED) or contains(lines, ARMED):
            tl.mark("recorded", now)
        pid = open_prompt(lines)
        if pid is None:
            self._answered_open = None
        elif pid != self._answered_open:
            tl.mark("prompt", now, dict(PROMPTS)[pid])
            tl.prompts.append((pid, now))
            key = self.answers.get(pid, self.default)
            self.send(key)
            tl.mark("answered", now)
            tl.answers.append((pid, key, now))
            self._answered_open = pid
        if self.body_needle and contains(lines, self.body_needle) and "closed" in tl.t:
            tl.mark("body", now)

    def run(self, done: Callable[[Timeline], bool], timeout: float) -> bool:
        end = self.clock() + timeout
        while self.clock() < end:
            self.step()
            if done(self.tl):
                return True
            self.sleep(self.poll)
        return False


# --- transient REST read failures --------------------------------------------------

class ReadRetries:
    """How many reads had to be retried (a long wait polls for hours at 1 MHz)."""
    count = 0


def retry_reads(client, *, tries: int = 5, pause: float = 2.0, sleep=None, log=print):
    """Make client.read_mem retry a failed read: `pause` seconds apart, each retry
    logged, and the last error raised only after `tries` consecutive failures.
    Any success resets the run of failures. Returns the ReadRetries counter."""
    import time as _time
    sleep = sleep or _time.sleep
    inner = client.read_mem

    def read_mem(*a, **kw):
        for n in range(1, tries + 1):
            try:
                return inner(*a, **kw)
            except Exception as exc:                      # noqa: BLE001 - any REST failure
                if n == tries:
                    log(f"read_mem failed {tries} times in a row: {exc!r}")
                    raise
                ReadRetries.count += 1
                log(f"  retry: read_mem {n}/{tries} failed ({exc!r}); pause {pause:g}s")
                sleep(pause)

    client.read_mem = read_mem
    return ReadRetries
