#!/usr/bin/env python3
"""Golden behaviour lock.

`snapshot` records canonical scan output for every fixture. `check` compares
against it. The architecture refactor may change structure but must never
change one byte of this output. Regenerating the golden file during a refactor
is a rejected move, not a fix.
"""
from __future__ import annotations

import os
import shutil
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))

from coldread.core.policy import default_policy  # noqa: E402
from coldread.core.scan import scan_tree  # noqa: E402
from coldread.report.jsonout import canonical  # noqa: E402

GOLDEN = os.path.join(ROOT, "tests", "golden", "expected.json")
FIXTURES = os.path.join(ROOT, "tests", "fixtures")


def _fixture_files() -> list:
    out = []
    for dirpath, dirnames, filenames in os.walk(FIXTURES):
        dirnames.sort()
        for name in sorted(filenames):
            full = os.path.join(dirpath, name)
            rel = os.path.relpath(full, FIXTURES).replace(os.sep, "/")
            out.append((rel, full))
    return sorted(out)


def collect_lock() -> dict:
    policy = default_policy()
    lock = {}
    for rel, full in _fixture_files():
        with tempfile.TemporaryDirectory() as tmp:
            target = os.path.join(tmp, os.path.basename(full))
            shutil.copyfile(full, target)
            # Keep the directory component so scope/classification fixtures keep
            # their meaning, while the temp root stays out of the output.
            sub = os.path.dirname(rel)
            if sub:
                nested = os.path.join(tmp, sub)
                os.makedirs(nested, exist_ok=True)
                shutil.move(target, os.path.join(nested, os.path.basename(full)))
            lock["fixture:" + rel] = canonical(scan_tree(tmp, policy=policy).to_dict())
    lock["tree:all-fixtures"] = canonical(scan_tree(FIXTURES, policy=policy).to_dict())
    return lock


def main(argv) -> int:
    import json
    action = argv[1] if len(argv) > 1 else "check"
    if action not in ("snapshot", "check"):
        print("usage: behavior_lock.py snapshot|check")
        return 3
    current = collect_lock()
    if action == "snapshot":
        os.makedirs(os.path.dirname(GOLDEN), exist_ok=True)
        with open(GOLDEN, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(current, sort_keys=True, ensure_ascii=False, indent=2) + "\n")
        print("snapshot written: %d scenarios -> %s" % (len(current), GOLDEN))
        return 0
    if not os.path.exists(GOLDEN):
        print("no golden file; run snapshot first")
        return 3
    with open(GOLDEN, "r", encoding="utf-8") as handle:
        expected = json.load(handle)
    if set(expected) != set(current):
        print("lock scenario set changed: expected %d, got %d" % (len(expected), len(current)))
        return 1
    differences = [key for key in sorted(expected) if expected[key] != current[key]]
    if differences:
        print("BEHAVIOUR CHANGED in %d scenario(s):" % len(differences))
        for key in differences[:10]:
            print("  " + key)
        return 1
    print("behaviour lock OK: %d scenarios byte-identical" % len(current))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
