#!/usr/bin/env python3
"""tools/uci/_device_prep.py — reset-then-configure device prep for the UCI rigs.

Three defects, one shape (issues #197, #187, and the second half of #212).

Why this exists
---------------
Device configuration on an Ultimate is **runtime-only**: every re-flash
returns factory defaults, we never write flash, and a power cycle reverts
whatever the last lane left behind. So ``RAM Expansion Unit: Disabled`` and
``CPU Speed: 1`` are the *default*, not an anomaly, and the working pattern
is that a run **restores baseline and then sets what it needs** rather than
hoping the previous lane reverted its changes.

The rigs were doing neither half of that consistently:

* **#197 — read and refuse, never set.** ``preflight_reu`` is the #97
  backstop for a rig that forgot to prepare the device. Four of its five
  callers had nothing for it to back up: on a device at its factory default
  they exited 4 instead of enabling the REU and running. Observed on a U64E
  at fw 3.15 while validating PR #181.
* **#187 — the turbo probe degraded toward the risky action.** All four
  HTTPS rigs read ``CPU Speed`` / ``Turbo Control`` in order to *skip* a
  redundant write, because the write itself glitches the UCI bridge and
  loses the next pushed command (the documented second cause of
  ``UCI_ERR_NO_SOCKET`` / ``$88``). When the read failed they printed
  ``writing anyway`` — performing the exact action the probe exists to
  avoid, with an intermittent ``$88`` as the symptom and a project history
  of blaming that on firmware.
* **#212 (second half) — no run recorded the device state it ran against.**
  A peer lane left the device at 1 MHz with the REU disabled; the next comb
  run's boot precompute (~34 s at 48 MHz at libs/nistcurves v0.18.0; ~34 min
  at 1 MHz, measured at an older pin) could not finish
  inside the rig's boot budget and failed in a way that reads exactly like a
  code defect. It was diagnosed only because a prep had printed its
  before-state.

The failure policy, and why it differs per item
-----------------------------------------------
Both directions of "degrade on an unreadable probe" are wrong somewhere, so
this module does not have one policy — it has one *question*: which way does
an unreadable read fall, and what does the fall cost?

* **REU: an unreadable probe writes anyway.** The write *is* the safe action
  (it is the configuration the run needs) and a wasted one costs a REST PUT.
  This is ``rig_https_wiki.py``'s ``ensure_reu_16mb`` shape, kept
  deliberately — #197 calls it out as the correct asymmetry.
* **Turbo: an unreadable probe ABORTS the run**, after one retry. Neither
  degrade is safe here. Writing anyway risks the ``$88`` the probe was added
  to avoid; skipping the write risks running the whole rig at whatever clock
  the last lane left, which invalidates every wall-clock number the run
  produces and is exactly #212's misdiagnosed comb-boot failure. A rig that
  cannot establish the device's clock cannot produce a trustworthy
  measurement either, so it stops where that costs seconds — with a named
  override, on the ``C64_SKIP_REU_PREFLIGHT`` model::

      C64_FORCE_TURBO_WRITE=1 <your command>

  reinstates the old write-anyway degrade for someone who has decided the
  ``$88`` risk is the one they want. ``C64_SKIP_DEVICE_PREP=1`` is the
  *blunter* hatch and the more dangerous one: it skips the turbo write
  altogether, so the run proceeds at whatever clock the previous lane left —
  the exact outcome the paragraph above argues is worth aborting over. It
  says so when used.

Nothing here resets a store. Baseline restoration is the harness's
``apply_factory_baseline()`` (opt-in with ``U64_BASELINE_ON_ENTRY=1``, run by
``create_manager(backend="u64")`` inside the DeviceLock); it refuses five
stores by design — the three network stores, ``SID Sockets Configuration``
(its reset cuts SID socket power while reporting clean) and ``Clock
Settings`` (its reset arms an RTC rollback). Neither REU store is in that
set.

This module reads exactly the four items in :data:`STATE_ITEMS` and asks the
harness to write three of them. **The harness may add one more to the REU
write** — ``Cartridge: "REU"``, making it a THREE-item PUT batch and the
FIFTH distinct config item this module is responsible for; the docs say
"third" because they are counting the batch, and this paragraph says "fifth"
because it is counting the module's whole surface. ``set_reu`` adds it when
its preset probe says the value is supported *or is inconclusive*, which is
what a U64E on firmware 3.14 needs and what a C64 Ultimate rejects with
HTTP 400. That is the harness's device-generation
logic and calling it is the point of not hand-rolling the write here — but
it means the write can fail, and it fails for the same reasons the read
does, so it is wrapped (see :func:`_reu_write_failure_message`).

What it does NOT do
-------------------
It does not replace ``preflight_reu``. Prep is setup; the preflight stays
where it is, **after** prep, as the guard for the case where prep was
skipped, overridden, or did not take. Both are cheap.

An on-chip build is never given an REU: no ``set_reu``, no size write,
nothing. It does still *read* the two REU items, because the before/after
record is the point of #212 and reads are not the hazard — so this is a
weaker statement than the identically-worded one in ``_reu_preflight``,
where "no REU call at all" means literally zero REST calls. Same words, two
meanings, one module apart; the shared half is that a preparation step must
not start blocking the configuration we recommend to REU-less users.

Every device read goes through ``_reu_preflight._read_config_value``, so the
harness-shape tolerance argued in issue #179 (``get_config_value`` preferred,
both legacy envelope shapes still read) is shared rather than re-implemented
here: there is one place to audit against the sibling harness tree, not two.
"""

from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path
from typing import Any, Callable

from _reu_preflight import (
    CAT_CART,
    ITEM_REU_ENABLED,
    ITEM_REU_SIZE,
    _read_config_value,
    detect_crypto_profile,
    env_flag_enabled,
)

CAT_U64_SPECIFIC = "U64 Specific Settings"
ITEM_CPU_SPEED = "CPU Speed"
ITEM_TURBO_CONTROL = "Turbo Control"

#: The REU size every crypto-path rig is prepared with. 16 MB because the
#: wikipedia sink writes REU bank ``$10`` (beyond the flash-saved 512 KB) and
#: nothing on this path needs *less*; one size across the rigs also keeps the
#: device state they report comparable.
REQUIRED_REU_SIZE = "16 MB"

#: Deliberate override for the turbo fail-closed described above.
FORCE_TURBO_WRITE_ENV = "C64_FORCE_TURBO_WRITE"
#: Skips the whole prep. The REU preflight still runs, and still fails closed.
SKIP_ENV = "C64_SKIP_DEVICE_PREP"

#: Where the machine-readable record goes when set — the variable the HTTPS
#: rigs already use for their artifacts.
DEBUG_DIR_ENV = "UCI_DEBUG_DIR"

#: The four config items this module reads. It asks the harness to write
#: three of them; ``set_reu`` may add a fifth (``Cartridge``) of its own —
#: see the module docstring.
STATE_ITEMS: tuple[tuple[str, str], ...] = (
    (CAT_U64_SPECIFIC, ITEM_TURBO_CONTROL),
    (CAT_U64_SPECIFIC, ITEM_CPU_SPEED),
    (CAT_CART, ITEM_REU_ENABLED),
    (CAT_CART, ITEM_REU_SIZE),
)

#: Suffix under which a failed read's exception text is recorded alongside
#: the ``None`` value it produced.
ERROR_SUFFIX = "!error"


class DevicePrepError(RuntimeError):
    """Raised when the device cannot be brought to a state we can trust.

    ``before`` is the lock-time state prepare_device had read when it raised
    (None if it raised before reading), so a rig that restores at exit can put
    back anything an earlier step (the REU write) already changed.
    """

    def __init__(self, *args, before=None):
        super().__init__(*args)
        self.before = before


# One env parser for both modules, defined next to the preflight's own skip
# flag so the two cannot drift apart again (they had).
_env_true = env_flag_enabled


def read_device_state(client: Any) -> dict[str, str | None]:
    """Read the four items this module owns. Never raises.

    :returns: ``{"<Category>/<Item>": value}`` with ``None`` where the read
        failed or produced nothing usable, plus a ``"<key>!error"`` entry
        carrying the exception text for a read that raised. Errors are
        recorded rather than raised because the before-state is a *report*;
        every decision that depends on a value tests it for ``None`` itself,
        and the two decisions fall in opposite directions (see the module
        docstring).
    """
    state: dict[str, str | None] = {}
    for category, item in STATE_ITEMS:
        key = f"{category}/{item}"
        try:
            state[key] = _read_config_value(client, category, item)
        except Exception as exc:                     # noqa: BLE001 — reported
            state[key] = None
            state[key + ERROR_SUFFIX] = f"{exc.__class__.__name__}: {exc}"
    return state


def format_state(state: dict[str, str | None]) -> str:
    """One line naming every item, its value, and any read error."""
    parts = []
    for category, item in STATE_ITEMS:
        key = f"{category}/{item}"
        err = state.get(key + ERROR_SUFFIX)
        if err:
            parts.append(f"{item}=<unreadable: {err}>")
        else:
            parts.append(f"{item}={state.get(key)!r}")
    return ", ".join(parts)


def _turbo_matches(state: dict[str, str | None], want_speed: str) -> bool | None:
    """``True``/``False`` when both turbo items read; ``None`` when either did not.

    ``None`` is the whole point of this helper: an item that came back
    unreadable must not be compared as if it had answered, which is how the
    old ``inner.get(...)`` descent turned "absent" and "None" into the same
    thing (#187).
    """
    speed = state.get(f"{CAT_U64_SPECIFIC}/{ITEM_CPU_SPEED}")
    control = state.get(f"{CAT_U64_SPECIFIC}/{ITEM_TURBO_CONTROL}")
    if speed is None or control is None:
        return None
    return str(speed).strip() == want_speed.strip() and str(control) == "Manual"


def _reu_matches(state: dict[str, str | None], want_size: str) -> bool | None:
    """``True``/``False`` when both REU items read; ``None`` when either did not."""
    enabled = state.get(f"{CAT_CART}/{ITEM_REU_ENABLED}")
    size = state.get(f"{CAT_CART}/{ITEM_REU_SIZE}")
    if enabled is None or size is None:
        return None
    return str(enabled) == "Enabled" and str(size).strip() == want_size.strip()


def _turbo_failure_message(state: dict[str, str | None], mhz: int) -> str:
    """The abort text. Says what could not be read, why neither degrade is safe."""
    return (
        "\n"
        "DEVICE PREP FAILED — could not read the device's CPU Speed / Turbo "
        "Control,\n"
        "so this run cannot establish the clock it would be measuring at.\n"
        "\n"
        f"  wanted: {CAT_U64_SPECIFIC} / {ITEM_CPU_SPEED} = {mhz} MHz, "
        f"{ITEM_TURBO_CONTROL} = 'Manual'\n"
        f"  got   : {format_state(state)}\n"
        "\n"
        "This is not a warning, and it deliberately does NOT fall back to "
        "writing\n"
        "the setting anyway (issue #187). The turbo config WRITE is itself "
        "the\n"
        "hazard: even a redundant one glitches the UCI bridge and loses the "
        "next\n"
        "pushed command, surfacing as UCI_ERR_NO_SOCKET ($88) on the first\n"
        "TCP_CONNECT — the exact failure this probe was added to avoid. "
        "Skipping\n"
        "the write is no safer: the rig would then run at whatever clock the "
        "last\n"
        "lane left behind, which invalidates every wall-clock number it "
        "produces\n"
        "and is how a 1 MHz comb boot got misdiagnosed as a code defect "
        "(#212).\n"
        "\n"
        "Likely causes, most common first:\n"
        "\n"
        "  1. The device is unreachable, or REST is refusing. Check it with\n"
        "     tools/uci/boot_check.py before concluding anything. REST "
        "refusing\n"
        "     instantly while ping still answers is the writemem exhaustion "
        "wedge\n"
        "     (GideonZ/1541ultimate#686); the harness sweeps /Temp. Do NOT jump "
        "to\n"
        "     'firmware corruption'; that verdict has been reached wrongly "
        "and\n"
        "     repeatedly on this project.\n"
        "\n"
        "  2. c64-test-harness changed the shape of its config accessors. It "
        "is\n"
        "     installed editable from a sibling working tree, so a merge "
        "there\n"
        "     lands here with no commit on our side (issue #179). Check\n"
        "     Ultimate64Client.get_config_value against "
        "tools/uci/_reu_preflight.py.\n"
        "\n"
        "  3. The firmware does not expose these items under these names.\n"
        "\n"
        "To proceed by writing the setting blind, accepting the $88 risk:\n"
        "\n"
        f"       {FORCE_TURBO_WRITE_ENV}=1 <your command>\n"
        "\n"
        f"  Or skip prep entirely with {SKIP_ENV}=1 (the REU preflight still "
        "runs).\n"
    )


def _reu_write_failure_message(exc: Exception, reu_size: str,
                               state: dict[str, str | None]) -> str:
    """The REU-write abort text, carrying the same ladder the preflight has.

    Deliberately *not* the preflight's "your device has no REU" message:
    nothing here says the REU is missing. The device refused a write, and
    the most common reason is that it is refusing everything.
    """
    return (
        "\n"
        "DEVICE PREP FAILED — the device refused the REU configuration write.\n"
        "\n"
        f"  wanted: {CAT_CART} / {ITEM_REU_ENABLED} = 'Enabled', "
        f"{ITEM_REU_SIZE} = {reu_size!r}\n"
        f"  got   : {exc.__class__.__name__}: {exc}\n"
        f"  state before the attempted write: {format_state(state)}\n"
        "  (that snapshot predates the write. `set_config_items` is one PUT "
        "per\n"
        "   item and explicitly non-atomic — earlier writes are left in "
        "place — so\n"
        "   on a firmware where the `Cartridge` item is written first, the "
        "device\n"
        "   may be half-configured now. Re-read it before acting on the "
        "snapshot.)\n"
        "\n"
        "Reported as a failure with this ladder rather than as a traceback: "
        "the\n"
        "condition that makes the state unreadable is often the same one "
        "that makes\n"
        "the write fail, so this is the ordinary shape of 'REST is refusing', "
        "not\n"
        "an exotic one.\n"
        "\n"
        "Likely causes, most common first:\n"
        "\n"
        "  1. The device is unreachable, or REST is refusing. Check it with\n"
        "     tools/uci/boot_check.py before concluding anything. REST "
        "refusing\n"
        "     instantly while ping still answers is the writemem exhaustion "
        "wedge\n"
        "     (GideonZ/1541ultimate#686); the harness sweeps /Temp. Do NOT jump "
        "to\n"
        "     'firmware corruption'; that verdict has been reached wrongly "
        "and\n"
        "     repeatedly on this project.\n"
        "\n"
        "  2. The firmware rejected one item of the write. `set_reu` may PUT "
        "a\n"
        "     THIRD item, `Cartridge: \"REU\"`, when its preset probe is\n"
        "     inconclusive — and a C64 Ultimate rejects that with HTTP 400. "
        "An\n"
        "     inconclusive probe is itself a symptom of cause 1.\n"
        "\n"
        "  3. Another lane holds the device and is changing config under us. "
        "Check\n"
        "     the DeviceLock holder; never kill it.\n"
        "\n"
        "To run without configuring the REU (the preflight then decides "
        "whether\n"
        "the device can carry this build, and still fails closed):\n"
        "\n"
        f"       {SKIP_ENV}=1 <your command>\n"
        "\n"
    )


def prepare_device(*args: Any, **kwargs: Any) -> dict[str, Any]:
    """Bring the device to the state this build needs; see ``_prepare_device``.

    One guard for every exit: any exception raised after the lock-time state
    was read (a refused REU write, an unreadable turbo state, a failing turbo
    write) leaves here with ``.before`` set to that state, so a rig that
    restores at exit can undo what an earlier step already wrote. The
    exception itself is re-raised unchanged, so each rig keeps the exit code
    it has for it.
    """
    sink: list[dict[str, Any]] = []
    try:
        return _prepare_device(*args, _report_sink=sink, **kwargs)
    except BaseException as exc:
        before = sink[0].get("before") if sink else None
        if before is not None and getattr(exc, "before", None) is None:
            try:
                exc.before = before
            except Exception:           # noqa: BLE001 - a slotted exception: leave it be
                pass
        raise


def _prepare_device(
    client: Any,
    labels_path: Path | str,
    *,
    turbo_mhz: int | None = None,
    reu_size: str = REQUIRED_REU_SIZE,
    stream: Any = None,
    set_turbo: Callable[[Any, int], None] | None = None,
    set_reu: Callable[..., None] | None = None,
    speed_enum: Callable[[int], str] | None = None,
    artifact_dir: str | Path | None = None,
    _report_sink: list | None = None,
) -> dict[str, Any]:
    """Bring the device to the state this build needs, and report both states.

    Call under the DeviceLock, after ``enable_uci``, and **before**
    ``preflight_reu`` — the preflight stays as the guard behind this.

    :param client: connected ``Ultimate64Client``.
    :param labels_path: ``build/labels.txt`` from the current link; decides
        whether the REU is needed at all (:func:`detect_crypto_profile`).
    :param turbo_mhz: CPU speed to boot at, or ``None`` to leave the clock
        alone entirely (no decision, so nothing to fail on).
    :param reu_size: ``REU Size`` enum to set when the REU is configured.
    :param stream: where progress goes (default ``sys.stdout``).
    :param set_turbo: injected for tests; defaults to the harness's
        ``set_turbo_mhz``.
    :param set_reu: injected for tests; defaults to the harness's ``set_reu``.
    :param speed_enum: injected for tests; defaults to the harness's
        ``cpu_speed_enum``.
    :param artifact_dir: where ``device_state.json`` is written; defaults to
        ``$UCI_DEBUG_DIR`` when set, else nothing is written.
    :returns: the report dict (the same content as ``device_state.json``).
    :raises DevicePrepError: two cases. (a) The turbo state could not be
        read and ``C64_FORCE_TURBO_WRITE`` is not set. (b) The REU
        configuration write was refused by the device — the *unreadable* REU
        state still degrades toward writing, but the write itself can fail,
        and it fails for the same reasons the read does, so it is reported
        with a ladder instead of escaping as a traceback (every call site
        catches this type and exits 4). Read failures alone never raise.
    """
    out = stream if stream is not None else sys.stdout
    profile, reason = detect_crypto_profile(labels_path)
    report: dict[str, Any] = {
        "host": getattr(client, "host", None),
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "profile": profile,
        "profile_reason": reason,
        "wanted": {
            "turbo_mhz": turbo_mhz,
            "reu": {"onchip": None, "none": "Disabled"}.get(profile, reu_size),
        },
        "wrote": [],
        "skipped_write": [],
        "skipped": False,
    }
    if _report_sink is not None:
        _report_sink.append(report)

    if _env_true(SKIP_ENV):
        print(f"device prep: skipped ({SKIP_ENV} set). WARNING: the clock "
              f"is NOT managed — this run uses whatever CPU Speed the "
              f"previous lane left, so any wall-clock number it produces is "
              f"not attributable to a known clock, and a comb boot may not "
              f"finish inside the rig's budget (#212). The REU preflight "
              f"still runs and still fails closed, but it says nothing "
              f"about the clock.", file=out, flush=True)
        report["skipped"] = True
        _write_artifact(report, artifact_dir, out)
        return report

    before = read_device_state(client)
    report["before"] = before
    print(f"device state before: {format_state(before)}", file=out, flush=True)

    # ---------------------------------------------------------------- REU
    # On-chip builds need no REU, so nothing is read, written or reported
    # about one. Anything else gets the configuration it needs, and an
    # unreadable probe degrades toward WRITING it (#197's asymmetry).
    # A build with no 6510 crypto (uci-m3) is run with the REU switched
    # OFF, so a "needs no REU" claim is measured, not inherited from the
    # previous lane. Disabling is safe, so an unreadable state writes too.
    if profile == "onchip":
        print(f"device prep: on-chip profile ({reason}) — no REU "
              "configuration needed", file=out, flush=True)
    elif profile == "none":
        if before.get(f"{CAT_CART}/{ITEM_REU_ENABLED}") == "Disabled":
            print(f"device prep: {reason} — REU already Disabled",
                  file=out, flush=True)
            report["skipped_write"].append("reu")
        else:
            print(f"device prep: {reason} — setting REU Disabled — "
                  "runtime-only, REVERTS ON POWER CYCLE", file=out, flush=True)
            writer = set_reu if set_reu is not None else _harness_set_reu()
            try:
                writer(client, False)
            except Exception as exc:         # noqa: BLE001 — becomes exit 4
                raise DevicePrepError(
                    f"\nDEVICE PREP FAILED — the device refused 'RAM "
                    f"Expansion Unit: Disabled' ({exc.__class__.__name__}: "
                    f"{exc}). This build is run with the REU off; not "
                    f"starting it with the REU in an unknown state.\n"
                ) from exc
            report["wrote"].append("reu")
            time.sleep(float(os.environ.get("REU_SETTLE", "3.0")))
    else:
        match = _reu_matches(before, reu_size)
        if match is True:
            print(f"device prep: REU already (Enabled, {reu_size}) — "
                  "skipping config write", file=out, flush=True)
            report["skipped_write"].append("reu")
        else:
            if match is None:
                print("device prep: REU state unreadable — writing the "
                      "configuration this build needs anyway (here the write "
                      "is the safe direction)", file=out, flush=True)
            print(f"device prep: setting REU (Enabled, {reu_size}) — "
                  "runtime-only, REVERTS ON POWER CYCLE", file=out, flush=True)
            writer = set_reu if set_reu is not None else _harness_set_reu()
            try:
                writer(client, True, size=reu_size)
            except Exception as exc:         # noqa: BLE001 — becomes exit 4
                # The write can fail for the SAME reason the probe was
                # unreadable, which is why this is not theoretical: with
                # REST refusing, the harness's own `_cartridge_preset_
                # supported` probe also fails, returns None, and `set_reu`
                # then INCLUDES the `Cartridge: "REU"` PUT — HTTP 400 on a
                # C64U — while `set_config_items` catches nothing per item.
                # Unwrapped, that escaped every call site (all five catch
                # only DevicePrepError) and turned what master reported as
                # exit 4 plus the diagnostic ladder into exit 1 and a raw
                # traceback, on the one path this project has a documented
                # habit of misdiagnosing as firmware corruption.
                raise DevicePrepError(
                    _reu_write_failure_message(exc, reu_size, before)
                ) from exc
            report["wrote"].append("reu")
            time.sleep(float(os.environ.get("REU_SETTLE", "3.0")))

    # -------------------------------------------------------------- turbo
    if turbo_mhz is not None:
        enum = speed_enum if speed_enum is not None else _harness_speed_enum()
        want_speed = str(enum(turbo_mhz))
        match = _turbo_matches(before, want_speed)
        if match is None:
            # One retry: a single REST hiccup is not a reason to burn a
            # device slot, and a second failure is not a hiccup. The 1.0 s
            # delay is a guess, not a measurement — nothing here characterises
            # how long a transient REST refusal lasts. TURBO_PROBE_RETRY_DELAY
            # overrides it; if a real distribution is ever measured, set it
            # from that.
            time.sleep(float(os.environ.get("TURBO_PROBE_RETRY_DELAY", "1.0")))
            retry = read_device_state(client)
            report["turbo_retry"] = retry
            print(f"device prep: turbo probe retry: {format_state(retry)}",
                  file=out, flush=True)
            match = _turbo_matches(retry, want_speed)
            if match is not None:
                report["before"] = before = retry
        if match is None and not _env_true(FORCE_TURBO_WRITE_ENV):
            raise DevicePrepError(_turbo_failure_message(before, turbo_mhz))
        if match is True:
            print(f"device prep: turbo already {turbo_mhz} MHz (Manual) — "
                  "skipping config write (avoids the $88 bridge glitch)",
                  file=out, flush=True)
            report["skipped_write"].append("turbo")
        else:
            if match is None:
                print(f"device prep: turbo state unreadable and "
                      f"{FORCE_TURBO_WRITE_ENV} is set — writing blind, "
                      "accepting the $88 risk", file=out, flush=True)
            print(f"device prep: setting turbo to {turbo_mhz} MHz (Manual)",
                  file=out, flush=True)
            writer = set_turbo if set_turbo is not None else _harness_set_turbo()
            writer(client, turbo_mhz)
            report["wrote"].append("turbo")
            time.sleep(float(os.environ.get("TURBO_SETTLE", "3.0")))

    after = read_device_state(client)
    report["after"] = after
    print(f"device state after : {format_state(after)}", file=out, flush=True)
    if report["wrote"]:
        print(f"device prep: wrote {', '.join(report['wrote'])} — "
              "runtime-only, reverts on power cycle", file=out, flush=True)
    _write_artifact(report, artifact_dir, out)
    return report


def _write_artifact(report: dict[str, Any], artifact_dir, out) -> None:
    """Persist the record so a run's artifacts say which device state produced it.

    Best-effort by design (#212 asks for the record, not for a new way to
    fail): an unwritable directory costs a line of output, not the run.
    """
    target = artifact_dir if artifact_dir is not None else os.environ.get(DEBUG_DIR_ENV)
    if not target:
        return
    try:
        path = Path(target)
        path.mkdir(parents=True, exist_ok=True)
        dest = path / "device_state.json"
        dest.write_text(json.dumps(report, indent=2, default=str))
        print(f"device prep: state recorded in {dest}", file=out, flush=True)
    except Exception as exc:                          # noqa: BLE001
        print(f"device prep: (could not record device state: {exc})",
              file=out, flush=True)


# The three harness entry points, imported lazily so this module can be
# loaded (and unit-tested) without c64_test_harness installed, and so the
# tests can inject fakes without patching module globals.
def _harness_set_turbo():
    from c64_test_harness.backends.ultimate64_helpers import set_turbo_mhz
    return set_turbo_mhz


def _harness_set_reu():
    from c64_test_harness.backends.ultimate64_helpers import set_reu
    return set_reu


def _harness_speed_enum():
    from c64_test_harness.backends.ultimate64_helpers import cpu_speed_enum
    return cpu_speed_enum
