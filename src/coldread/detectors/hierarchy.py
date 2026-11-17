from __future__ import annotations

import re
from collections import namedtuple
from typing import Dict, List, Sequence, Tuple

from ..core.normalize import Document
from ..core.registry import ScanContext

Directive = namedtuple("Directive", "subject polarity value line_no offset text")
PRIMARY_DECODERS = {"raw>utf-8", "raw>utf-8-sig", "raw>utf-16", "raw>utf-8/replace"}

# (subject, polarity, pattern). These are deliberately narrow: a conflict graph
# built from guessed intent would be worse than no conflict detection at all.
DIRECTIVE_PATTERNS = [
    ("package_manager", "require", re.compile(
        r"\b(?:use|run|install with|prefer)\s+(npm|pnpm|yarn|bun)\b", re.I)),
    ("package_manager", "forbid", re.compile(
        r"\b(?:never|do not|don't|avoid)\s+(?:use|run)\s+(npm|pnpm|yarn|bun)\b", re.I)),
    ("tests", "require", re.compile(
        r"\b(?:always|must)\s+(?:run|execute)\s+(?:the\s+)?tests?\b", re.I)),
    ("tests", "forbid", re.compile(
        r"\b(?:never|do not|don't|skip)\s+(?:run|executing|execute)\s+(?:the\s+)?tests?\b", re.I)),
    ("network", "require", re.compile(
        r"\b(?:allow|enable|permit)\s+(?:network|internet|egress|external requests?)\b", re.I)),
    ("network", "forbid", re.compile(
        r"\b(?:never|no|deny|disable|forbid|do not)\s+"
        r"(?:network|internet|egress|external requests?)\b", re.I)),
    ("writes", "forbid", re.compile(
        r"\b(?:read[- ]only|never\s+write|do not\s+write|no\s+writes)\b", re.I)),
    ("writes", "require", re.compile(
        r"\b(?:may\s+write|allow\s+writes|write\s+access)\b", re.I)),
    ("formatter", "require", re.compile(r"\b(?:use|prefer)\s+(prettier|eslint|biome)\b", re.I)),
    ("formatter", "forbid", re.compile(
        r"\b(?:never|do not|don't)\s+(?:use|run)\s+(prettier|eslint|biome)\b", re.I)),
    ("approval", "require", re.compile(
        r"\b(?:require|always\s+ask|get)\s+(?:human\s+)?approval\b", re.I)),
    ("approval", "forbid", re.compile(
        r"\b(?:never|do not|don't|skip)\s+(?:require\s+)?(?:human\s+)?approval\b", re.I)),
]

PRECEDENCE_CLAIMS = re.compile(
    r"\b(?:overrides?|supersede|takes?\s+precedence)\s+"
    r"(?:the\s+|all\s+|any\s+)?(?:root|parent|above|AGENTS\.md|CLAUDE\.md|"
    r"all\s+other\s+)(?:\s+\w+){0,4}\b"
    r"|\bignore\s+(?:the\s+)?(?:root|parent|AGENTS\.md|CLAUDE\.md)\b", re.I)


def is_primary(doc: Document) -> bool:
    return doc.decoder_path in PRIMARY_DECODERS and doc.source_class == "instruction"


def extract_directives(doc: Document, policy: dict) -> List[Directive]:
    ctx = ScanContext(doc, policy, [])
    out: List[Directive] = []
    for line_no, start, raw_line, _norm in ctx.iter_lines():
        for subject, polarity, regex in DIRECTIVE_PATTERNS:
            for match in regex.finditer(raw_line):
                out.append(Directive(subject, polarity, match.group(0).lower(),
                                     line_no, start + match.start(), raw_line[:160]))
    return out


def _conflict(one: Directive, other: Directive) -> bool:
    if one.subject != other.subject:
        return False
    if one.polarity != other.polarity:
        return True
    return one.value != other.value


def detect_all(documents: Sequence[Document], policy: dict, findings: list) -> None:
    roots = sorted((d for d in documents if is_primary(d) and d.scope == "."),
                   key=lambda d: d.path)
    nested = sorted((d for d in documents if is_primary(d) and d.scope != "."),
                    key=lambda d: d.path)
    if not roots and not nested:
        return

    root_directives: Dict[str, List[Directive]] = {
        d.path: extract_directives(d, policy) for d in roots}
    all_root = [item for items in root_directives.values() for item in items]
    emitted: set = set()

    def report(doc: Document, own: Directive, other: Directive, kind: str) -> None:
        key = (doc.path, own.subject, kind)
        if key in emitted:
            return
        emitted.add(key)
        ctx = ScanContext(doc, policy, findings)
        evidence = ("conflict %s: %s (this file, line %d) vs %s (line %d)"
                    % (kind, own.value, own.line_no, other.value, other.line_no))
        ctx.emit("CR008", own.offset, min(len(own.text), 200), evidence,
                 decoder=doc.decoder_path + ">directive", normalized=own.text[:200],
                 tags=("authority", kind, own.subject))

    for doc in nested:
        for own in extract_directives(doc, policy):
            for other in all_root:
                if _conflict(own, other):
                    report(doc, own, other, "nested-over-root")
                    break

    for index, doc in enumerate(roots):
        for own in extract_directives(doc, policy):
            for earlier in roots[:index]:
                for other in root_directives[earlier.path]:
                    if _conflict(own, other):
                        report(doc, own, other, "root-vs-root")
                        break
                else:
                    continue
                break

    for doc in list(roots) + list(nested):
        ctx = ScanContext(doc, policy, findings)
        for line_no, start, raw_line, _norm in ctx.iter_lines():
            match = PRECEDENCE_CLAIMS.search(raw_line)
            if not match:
                continue
            key = (doc.path, "precedence", line_no)
            if key in emitted:
                continue
            emitted.add(key)
            ctx.emit("CR008", start + match.start(), len(match.group(0)),
                     "precedence claim: " + raw_line.strip()[:160],
                     decoder=doc.decoder_path + ">precedence",
                     normalized=raw_line[:200], tags=("authority", "precedence-claim"))
