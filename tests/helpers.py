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

FIXTURES = os.path.join(ROOT, "tests", "fixtures")


def scan_files(files: dict, policy: dict = None):
    """Scan a throwaway tree. `files` maps relative paths to str or bytes."""
    with tempfile.TemporaryDirectory() as tmp:
        for rel, content in files.items():
            path = os.path.join(tmp, *rel.split("/"))
            os.makedirs(os.path.dirname(path), exist_ok=True)
            if isinstance(content, bytes):
                with open(path, "wb") as handle:
                    handle.write(content)
            else:
                with open(path, "w", encoding="utf-8") as handle:
                    handle.write(content)
        return scan_tree(tmp, policy=policy or default_policy())


def scan_fixture(path: str):
    full = os.path.join(FIXTURES, path)
    with tempfile.TemporaryDirectory() as tmp:
        sub = os.path.dirname(path)
        dest = os.path.join(tmp, sub) if sub else tmp
        os.makedirs(dest, exist_ok=True)
        shutil.copyfile(full, os.path.join(dest, os.path.basename(path)))
        return scan_tree(tmp, policy=default_policy())


def scan_fixture_tree(name: str):
    return scan_tree(os.path.join(FIXTURES, name), policy=default_policy())


def rule_ids(result) -> set:
    return {finding.rule_id for finding in result.findings}


def findings_for(result, rule_id: str) -> list:
    return [f for f in result.findings if f.rule_id == rule_id]


def canonical_result(result) -> str:
    return canonical(result.to_dict())
