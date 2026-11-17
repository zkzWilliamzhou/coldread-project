#!/usr/bin/env python3
"""Prose audit for README.md and SKILL.md, derived from the vendored
stop-slop and vercel-labs writing-guidelines skills.

Deterministic and offline. Reports file, line and the matched phrase.
Some patterns are documentation-only (tables, command output) and are
excluded by checking prose lines only.
"""
from __future__ import annotations

import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TARGETS = ["README.md", "SKILL.md", "CONTRIBUTING.md"]

BANNED = [
    (r"\bhere'?s the thing\b", "throat-clearing opener"),
    (r"\bhere'?s what\b", "throat-clearing opener"),
    (r"\blet me be clear\b", "throat-clearing opener"),
    (r"\bthe truth is\b", "throat-clearing opener"),
    (r"\bit turns out\b", "throat-clearing opener"),
    (r"\bmake no mistake\b", "emphasis crutch"),
    (r"\blet that sink in\b", "emphasis crutch"),
    (r"\bthis matters because\b", "emphasis crutch"),
    (r"\bgame[- ]?changer\b", "business jargon"),
    (r"\bdeep dive\b", "business jargon"),
    (r"\bmoving forward\b", "business jargon"),
    (r"\bcircle back\b", "business jargon"),
    (r"\bnavigate (?:the )?challenges\b", "business jargon"),
    (r"\blean into\b", "business jargon"),
    (r"\bin today'?s\b", "hype opener"),
    (r"\bin the rapidly\b", "hype opener"),
    (r"\brevolutioni[sz]e\b", "hype"),
    (r"\bcutting[- ]edge\b", "hype"),
    (r"\bseamless(?:ly)?\b", "hype"),
    (r"\beffortless(?:ly)?\b", "hype"),
    (r"\bunlock(?:s|ing)? (?:the )?power\b", "hype"),
    (r"\bleverage\b", "business jargon"),
    (r"\brobust\b", "vague adjective"),
    (r"\bcomprehensive\b", "vague adjective"),
    (r"\bsignificant implications\b", "vague declarative"),
    (r"\bthe implications are significant\b", "vague declarative"),
    (r"\bit'?s worth noting\b", "softener"),
    (r"\barguably\b", "hedge"),
    (r"\bprobably\b", "hedge"),
    (r"\bessentially\b", "hedge"),
    (r"\bfundamentally\b", "hedge"),
    (r"\bgenuinely\b", "hedge"),
    (r"\bsimply\b", "hedge"),
    (r"\bbasically\b", "hedge"),
    (r"\bactually\b", "hedge"),
    (r"\breally\b", "hedge"),
    (r"\bnot just \w+ but also\b", "additive hedge"),
    (r"\bnot only .{1,40}? but also\b", "additive hedge"),
    (r"\bthe answer isn'?t\b", "binary contrast"),
    (r"\bthe question isn'?t\b", "binary contrast"),
    (r"\bit'?s not \w+. it'?s \w+\b", "binary contrast"),
]
COMPILED = [(re.compile(p, re.I), label) for p, label in BANNED]
EM_DASH = "—"


def prose_text(line: str) -> str:
    """Return the prose portion of a Markdown line, or '' for code/tables."""
    stripped = line.strip()
    if not stripped or stripped.startswith(("|", "```", "#", ">", "$", "    ")):
        return ""
    if stripped.startswith(("python3 ", "git clone", "cd ", "bundle/", "src/", "agents/",
                            "skills/", "docs/", "tests/", "0 ", "1 ", "2 ", "3 ")):
        return ""
    # Keep the text of list items; the marker itself is not prose.
    stripped = re.sub(r"^[-*]\s+", "", stripped)
    stripped = stripped.replace("**", "").replace("`", "")
    return stripped


def main() -> int:
    findings = []
    for name in TARGETS:
        path = os.path.join(ROOT, name)
        if not os.path.exists(path):
            continue
        with open(path, encoding="utf-8") as handle:
            for line_no, line in enumerate(handle, 1):
                text = prose_text(line)
                if not text:
                    continue
                for regex, label in COMPILED:
                    match = regex.search(text)
                    if match:
                        findings.append("%s:%d [%s] %r" %
                                        (name, line_no, label, match.group(0)))
                if EM_DASH in text:
                    findings.append("%s:%d [em dash] %r" % (name, line_no, EM_DASH))
    if findings:
        print("PROSE ISSUES (%d):" % len(findings))
        for item in findings:
            print("  " + item)
        return 1
    print("prose audit OK: no banned phrases, hedges, hype or em dashes in prose lines")
    return 0


if __name__ == "__main__":
    sys.exit(main())
