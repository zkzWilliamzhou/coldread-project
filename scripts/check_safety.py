#!/usr/bin/env python3
"""Static check: coldread's own source must contain no execution, network,
deserialisation or unsafe-regex primitives. Shared by scripts/verify.sh and
tests/test_safety.py so the two checks can never drift.

The lookbehind excludes `re.compile(` (a library call) while still catching the
bare `compile()` builtin, which could execute scanned content.
"""
from __future__ import annotations

import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SOURCE = os.path.join(ROOT, "src")

FORBIDDEN = re.compile(
    r"\b(eval|exec)\s*\("
    r"|(?<![.\w])compile\s*\("
    r"|\bsubprocess\b"
    r"|\bsocket\."
    r"|urllib\.request"
    r"|\brequests\."
    r"|yaml\.load\s*\("
    r"|pickle\.loads?\s*\("
    r"|os\.system\s*\("
)


def find_offenders(root: str = SOURCE) -> list:
    offenders = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for name in sorted(filenames):
            if not name.endswith(".py"):
                continue
            path = os.path.join(dirpath, name)
            with open(path, encoding="utf-8") as handle:
                for line_no, line in enumerate(handle, 1):
                    code = line.split("#", 1)[0]
                    if FORBIDDEN.search(code):
                        offenders.append("%s:%d: %s" %
                                         (os.path.relpath(path, ROOT), line_no, line.strip()))
    return offenders


def main() -> int:
    offenders = find_offenders()
    if offenders:
        print("FORBIDDEN CONSTRUCTS FOUND:")
        for item in offenders:
            print("  " + item)
        return 1
    print("source safety check OK: no execution/network/unsafe-deserialisation primitives")
    return 0


if __name__ == "__main__":
    sys.exit(main())
