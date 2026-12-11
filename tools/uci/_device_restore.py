"""Put the device's config items back to what they were when the rig took the lock.

`_device_prep.prepare_device` sets the clock and the REU a run needs and records the
state it found (``report["before"]``). Device configuration is runtime-only, so the
next run would set its own; but a shared device is left as it was found, with a
read-back, and this is the other half of that.

Call it under the DeviceLock, after the C64's last socket is closed. It writes only
the four items `_device_prep.STATE_ITEMS` names, and only those whose current value
differs from the recorded one. It never touches the `Cartridge` item (`set_reu` may
have written it; a C64U refuses it).
"""
from __future__ import annotations

from typing import Any

from _device_prep import ERROR_SUFFIX, STATE_ITEMS, read_device_state


def restore_device_state(client: Any, before: dict[str, str | None], *, out=print) -> tuple[bool, dict]:
    """Returns (ok, report). ok is True only when every item that could be read before
    reads back as it was; an item that was unreadable before is reported, not forced."""
    report: dict[str, Any] = {"wrote": [], "unreadable_before": [], "mismatch": {}, "after": None}
    now = read_device_state(client)
    by_cat: dict[str, dict[str, str]] = {}
    for cat, item in STATE_ITEMS:
        key = f"{cat}/{item}"
        want = before.get(key)
        if want is None:
            report["unreadable_before"].append(key)
            continue
        if now.get(key) != want:
            by_cat.setdefault(cat, {})[item] = want
    # speed before turbo-control keeps the clock from passing through a stale pair
    for cat, items in by_cat.items():
        ordered = dict(sorted(items.items(), key=lambda kv: 0 if kv[0] == "CPU Speed" else 1))
        client.set_config_items(cat, ordered)
        report["wrote"].extend(f"{cat}/{i}={v!r}" for i, v in ordered.items())
    after = read_device_state(client)
    report["after"] = {k: v for k, v in after.items() if not k.endswith(ERROR_SUFFIX)}
    for cat, item in STATE_ITEMS:
        key = f"{cat}/{item}"
        want = before.get(key)
        if want is not None and after.get(key) != want:
            report["mismatch"][key] = {"wanted": want, "read_back": after.get(key)}
    ok = not report["mismatch"]
    out(f"device restore: wrote {report['wrote'] or 'nothing'}; read-back "
        f"{'matches the lock-time state' if ok else 'DIFFERS: ' + str(report['mismatch'])}"
        + (f"; not restorable (unreadable at lock time): {report['unreadable_before']}"
           if report["unreadable_before"] else ""))
    return ok, report
