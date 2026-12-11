#!/usr/bin/env python3
"""rig_clock_probe.py -- read, set and watch the Ultimate's clock (UCI DOS GET_TIME/SET_TIME).

A clock-only experiment under the DeviceLock, for the chain check's date rules:

  1. read the device time (UCI) and the host's, derive the device's UTC offset;
  2. set a deliberately wrong time and read it back;
  3. watch it for WATCH_S seconds (default 360) with SNTP as it was at lock time: does the
     value stick, or does the SNTP client rewrite it?  (SNTP_OFF=1 disables SNTP for the run);
  4. reset the C64, reload the image, read again (does it survive a reset?);
  5. ALWAYS, in a finally: set the clock to the host's time (+ the derived offset), restore
     the SNTP setting and the lock-time turbo/REU state, each with a read-back; a clock more
     than 60 s from the host after that is a non-zero exit.

    BUILD: a TRUST_STORE=1 PQ_HYBRID=1 UCI image (any of the three), as rig_chain_check.py.
    RUN:   U64_HOST=<device> TURBO_MHZ=64 python3 tools/uci/rig_clock_probe.py [--wrong 2025-06-15]
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(REPO / "tools"))

from c64_test_harness.backends.device_lock import DeviceLock, DeviceLockTimeout   # noqa: E402
from c64_test_harness.backends.ultimate64_client import Ultimate64Client           # noqa: E402
from c64_test_harness.uci_network import disable_uci, enable_uci                   # noqa: E402

import _clock_model as cm                                                          # noqa: E402
from _device_clock import NEED as NEEDED, DeviceClock, boot_to_basic, read_labels   # noqa: E402
from _memory_policy import build_policy_and_low_ram_arbiter                        # noqa: E402
from _device_lock_helper import LockTimeoutConfigError, acquire_device_lock        # noqa: E402
from _device_prep import DevicePrepError, format_state, prepare_device, read_device_state  # noqa: E402
from _device_restore import restore_device_state                                   # noqa: E402

HOST = os.environ.get("U64_HOST", "192.168.1.81")
TURBO_MHZ = int(os.environ.get("TURBO_MHZ", "64"))
PRG_PATH = REPO / "build" / "c64-https.prg"
LABELS_PATH = REPO / "build" / "labels.txt"
SNTP_CAT, SNTP_ITEM = "Network Settings", "SNTP Enable"


def utc_now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc).replace(tzinfo=None, microsecond=0)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--wrong", default="2025-06-15", help="the deliberately wrong device-local date")
    ap.add_argument("--watch", type=float, default=float(os.environ.get("WATCH_S", "360")))
    a = ap.parse_args()
    wrong = cm.parse_clock_arg(a.wrong)
    if not isinstance(wrong, dt.datetime):
        print("--wrong needs a timestamp", file=sys.stderr)
        return 2
    prg = PRG_PATH.read_bytes()
    L = read_labels(LABELS_PATH)
    missing = [n for n in NEEDED if n not in L]
    if missing:
        print(f"not a TRUST_STORE UCI build (missing {missing})", file=sys.stderr)
        return 2
    _, arbiter = build_policy_and_low_ram_arbiter(LABELS_PATH, PRG_PATH)
    clk = DeviceClock(None, L, arbiter.alloc)
    sha = hashlib.sha256(prg).hexdigest()
    print(f"PRG sha256 {sha}; device {HOST}; wrong time {wrong}; watch {a.watch:.0f} s; "
          f"SNTP_OFF={os.environ.get('SNTP_OFF', '')!r}")
    lock = DeviceLock(HOST)
    try:
        acquire_device_lock(lock)
    except LockTimeoutConfigError as exc:
        print(f"[fatal] {exc}", file=sys.stderr)
        return 2
    except DeviceLockTimeout as exc:
        print(f"[fatal] {exc}", file=sys.stderr)
        return 3
    log: dict = {"prg_sha256": sha, "steps": []}
    rc = 1
    client = None
    uci_on = False
    before = None
    sntp_before = None
    offset = None
    try:
        client = Ultimate64Client(host=HOST, timeout=20.0)
        info = client.get_info()
        log["firmware"] = info
        print(f"device /v1/info: {json.dumps(info)}")
        sntp_before = client.get_config_value(SNTP_CAT, SNTP_ITEM)
        log["sntp_at_lock"] = sntp_before
        log["timezone_at_lock"] = client.get_config_value(SNTP_CAT, "TimeZone")
        enable_uci(client)
        uci_on = True
        before = read_device_state(client)
        print(f"lock-time state: {format_state(before)}; SNTP Enable {sntp_before!r}; "
              f"TimeZone {log['timezone_at_lock']!r}")
        try:
            prepare_device(client, LABELS_PATH, turbo_mhz=TURBO_MHZ)
        except DevicePrepError as exc:
            print(str(exc), file=sys.stderr)
            return 4
        clk.client = client
        boot_to_basic(client, prg)
        clk.install()

        t_host = utc_now()
        t_dev = clk.get()
        offset = cm.derive_offset(t_dev, t_host)
        print(f"[1] device {t_dev} vs host UTC {t_host}: offset {offset} "
              f"(error {cm.clock_error_s(t_dev, t_host, offset):+.0f} s)")
        log["lock_time_clock"] = {"device": str(t_dev), "host_utc": str(t_host), "offset": str(offset)}

        if os.environ.get("SNTP_OFF") == "1" and sntp_before != "Disabled":
            client.set_config_item(SNTP_CAT, SNTP_ITEM, "Disabled")
            print(f"    SNTP Enable -> {client.get_config_value(SNTP_CAT, SNTP_ITEM)!r}")

        got = clk.set(wrong)
        t_set = time.monotonic()
        print(f"[2] set {wrong}: the device answers {got}; GET reads {clk.get()}")
        log["set"] = {"wrote": str(wrong), "answer": str(got)}

        print(f"[3] watching {a.watch:.0f} s, SNTP {client.get_config_value(SNTP_CAT, SNTP_ITEM)!r}")
        series = []
        while time.monotonic() - t_set < a.watch:
            time.sleep(30)
            el = time.monotonic() - t_set
            now = clk.get()
            drift = (now - wrong).total_seconds() - el
            series.append((round(el), str(now), round(drift)))
            print(f"    +{el:5.0f} s device {now}  (vs set+elapsed {drift:+.0f} s)")
        log["watch"] = series
        stuck = all(abs(d) < 120 for _, _, d in series)
        print(f"    -> {'STUCK for the whole watch' if stuck else 'CHANGED during the watch'}")
        log["stuck_during_watch"] = stuck

        boot_to_basic(client, prg)
        clk.install()
        after_reset = clk.get()
        print(f"[4] after a C64 reset + image load: device {after_reset}")
        log["after_reset"] = str(after_reset)
        rc = 0
    except Exception as exc:                                  # noqa: BLE001
        import traceback
        traceback.print_exc()
        log["error"] = repr(exc)
    finally:
        ok = True
        if clk is not None and offset is not None:
            try:
                boot_to_basic(client, prg)
                clk.install()
                target = utc_now() + offset
                clk.set(target)
                now = clk.get()
                err = cm.clock_error_s(now, utc_now(), offset)
                ok = cm.restore_ok(now, utc_now(), offset)
                print(f"RESTORE clock: set {target}; read back {now} ({err:+.0f} s from host) "
                      f"{'ok' if ok else 'FAILED'}")
                log["restore_clock"] = {"read_back": str(now), "error_s": err, "ok": ok}
            except Exception as exc:                          # noqa: BLE001
                ok = False
                print(f"RESTORE clock FAILED: {exc!r}")
        elif clk is not None:
            ok = False
            print("RESTORE clock FAILED: the device offset was never learned")
        if client is not None:
            try:
                if sntp_before is not None and client.get_config_value(SNTP_CAT, SNTP_ITEM) != sntp_before:
                    client.set_config_item(SNTP_CAT, SNTP_ITEM, sntp_before)
                rb = client.get_config_value(SNTP_CAT, SNTP_ITEM)
                print(f"RESTORE SNTP Enable: {rb!r} (lock time {sntp_before!r}) {'ok' if rb == sntp_before else 'FAILED'}")
                ok = ok and rb == sntp_before
            except Exception as exc:                          # noqa: BLE001
                ok = False
                print(f"RESTORE SNTP FAILED: {exc!r}")
            try:
                if uci_on:
                    disable_uci(client)
            except Exception as exc:                          # noqa: BLE001
                print(f"WARNING: teardown: {exc}")
            if before is not None:
                try:
                    good, _ = restore_device_state(client, before)
                    ok = ok and good
                except Exception as exc:                      # noqa: BLE001
                    ok = False
                    print(f"RESTORE device state FAILED: {exc!r}")
        lock.release()
        out = REPO / "build" / "rig_clock_probe"
        out.mkdir(parents=True, exist_ok=True)
        (out / f"{time.strftime('%Y%m%d-%H%M%S')}.json").write_text(json.dumps(log, indent=1, default=str))
        if not ok:
            rc = rc or 1
            print("RESTORE FAILED: the device is not back at its lock-time state", file=sys.stderr)
            rc = max(rc, 6)
    return rc


if __name__ == "__main__":
    sys.exit(main())
