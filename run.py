#!/usr/bin/env python3
"""Run coldread without installing it: python3 run.py scan .

Adds src/ to the path, then hands off to the real CLI entry point.
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "src"))

from coldread.cli import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
