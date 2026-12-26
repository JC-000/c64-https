#!/usr/bin/env python3
"""test_rig_build_lines.py -- the trust rigs' documented build lines link.

rig_trust_store.py and rig_trust_policy.py refuse any store folder but
/<vol>/c64https-test, which is longer than the product's default, and on comb
the path string is inside the cold TRUST group: an image can link at the
default and not as the rig says to build it. So every `make` line in the two
docstrings (the store rig's also on comb, which its prose names) is linked
here, in a private copy of the tree. Needs git, make and ca65/ld65.
"""
from __future__ import annotations

import ast
import atexit
import os
import re
import shlex
import shutil
import subprocess
import tempfile
from pathlib import Path

import _private_uci_build as pub

REPO = Path(__file__).resolve().parent.parent
RIGS = ("tools/uci/rig_trust_store.py", "tools/uci/rig_trust_policy.py")


def rig_make_lines():
    """-> [(rig, [make arguments])], read from the rigs' docstrings."""
    out = []
    for rig in RIGS:
        doc = ast.get_docstring(ast.parse((REPO / rig).read_text()), clean=False)
        doc = doc.replace("\\\n", " ")          # a no-op if Python joined them
        found = [shlex.split(m) for m in re.findall(r"make clean && make ([^\n]+)", doc)]
        assert found, f"{rig}: no `make clean && make ...` line in the docstring"
        if rig.endswith("rig_trust_store.py"):
            found += [[a.replace("USE_NISTCURVES_ONCHIP=1", "USE_NISTCURVES_ONCHIP_COMB=1")
                       for a in args] for args in found]
        out += [(rig, args) for args in found]
    return out


def test_every_documented_rig_build_links():
    lines = rig_make_lines()
    assert len(lines) >= 5, lines
    for rig, args in lines:
        assert "TRUST_STORE=1" in args and any(a.startswith("TRUST_STORE_DIR=") for a in args), \
            f"{rig}: docstring line lost its store arguments: {args}"
    root = Path(tempfile.mkdtemp(prefix="c64-https-rig-lines-"))
    atexit.register(shutil.rmtree, root, True)
    pub._sync(root)
    env = {k: v for k, v in os.environ.items()
           if k not in ("BACKEND", "MAKEFLAGS", "MFLAGS", "MAKELEVEL")}
    # The copy is no git checkout, so a PQ_HYBRID line has no commit date for
    # the P-384 ring: give it one. The rigs' users build in a checkout.
    env["P384_BUILD_DATE"] = "20260101"
    failed = []
    for rig, args in lines:
        subprocess.run(["make", "clean"], cwd=root, env=env, capture_output=True)
        p = subprocess.run(["make", *args], cwd=root, env=env, capture_output=True, text=True)
        if p.returncode or not (root / "build" / "c64-https.prg").is_file():
            failed.append(f"{rig}: make {' '.join(args)}\n{p.stderr[-600:]}")
    assert not failed, "documented rig builds that do not link:\n" + "\n".join(failed)


if __name__ == "__main__":
    test_every_documented_rig_build_links()
    print(f"PASS: {len(rig_make_lines())} documented rig build lines link")
