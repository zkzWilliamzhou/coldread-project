#!/usr/bin/env python3
"""Verify every vendored skill file against skills/SHA256SUMS.

Checks three things: every listed file exists with the exact listed hash, no
unlisted file has been dropped into skills/vendor/, and every manifest line is
a well-formed sha256sum entry pointing inside skills/vendor/. Truncated hashes
or files added without a hash are rejected, so the manifest cannot become
decorative.
"""
from __future__ import annotations

import hashlib
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VENDOR = os.path.join(ROOT, "skills", "vendor")
MANIFEST = os.path.join(ROOT, "skills", "SHA256SUMS")
HEX = re.compile(r"^[0-9a-f]{64}$")


def sha256(path: str) -> str:
    with open(path, "rb") as handle:
        return hashlib.sha256(handle.read()).hexdigest()


def main() -> int:
    if not os.path.isfile(MANIFEST):
        print("missing manifest: skills/SHA256SUMS")
        return 1
    expected = {}
    problems = []
    with open(MANIFEST, encoding="utf-8") as handle:
        for line_no, line in enumerate(handle, 1):
            parts = line.strip().split(None, 1)
            if len(parts) != 2 or not HEX.match(parts[0]):
                problems.append("manifest line %d is malformed: %r" % (line_no, line.strip()))
                continue
            digest, path = parts[0], parts[1].strip()
            if (not path.startswith("skills/vendor/") or os.path.isabs(path)
                    or ".." in path.split("/")):
                problems.append("manifest line %d points outside the vendor tree: %s"
                                % (line_no, path))
                continue
            if path in expected:
                problems.append("duplicate manifest entry: %s" % path)
            expected[path] = digest

    actual = {}
    for dirpath, dirnames, filenames in os.walk(VENDOR):
        dirnames.sort()
        for name in sorted(filenames):
            path = os.path.join(dirpath, name)
            rel = os.path.relpath(path, ROOT).replace(os.sep, "/")
            actual[rel] = sha256(path)

    for path in sorted(set(expected) - set(actual)):
        problems.append("listed but missing: %s" % path)
    for path in sorted(set(actual) - set(expected)):
        problems.append("present but unlisted: %s" % path)
    for path in sorted(set(expected) & set(actual)):
        if expected[path] != actual[path]:
            problems.append("hash mismatch: %s" % path)

    if problems:
        print("VENDORED SKILL INTEGRITY FAILED (%d issues):" % len(problems))
        for item in problems:
            print("  " + item)
        return 1
    print("vendored skill integrity OK: %d files, full sha256 verified, no unlisted files"
          % len(expected))
    return 0


if __name__ == "__main__":
    sys.exit(main())
