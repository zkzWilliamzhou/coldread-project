from __future__ import annotations

import hashlib
from typing import Callable, Dict, List, Optional, Sequence, Tuple

from .model import RULES, Finding, Location
from .normalize import Document, normalized_line
from .policy import allowed_for, rule_enabled, severity_for, suppression_set
from .util import clamp_line, escape_evidence

_DETECTORS: List[Tuple[int, str, Callable]] = []


def register(name: str, order: int = 100):
    def decorate(func: Callable):
        _DETECTORS.append((order, name, func))
        return func
    return decorate


def detectors() -> Sequence[Callable]:
    return [func for _, _, func in sorted(_DETECTORS, key=lambda item: (item[0], item[1]))]


def fingerprint_for(doc: Document, rule_id: str, decoder: str, evidence: str) -> str:
    material = "|".join((rule_id, doc.path, decoder, escape_evidence(evidence, 4096)))
    return hashlib.sha256(material.encode("utf-8", "replace")).hexdigest()


def emit_finding(findings: List[Finding], doc: Document, policy: dict,
                 rule_id: str, start: int, length: int, evidence: str,
                 decoder: str = "", normalized: str = "",
                 tags: Tuple[str, ...] = (), severity: str = "") -> Optional[Finding]:
    """The single place a Finding is created. Every detector goes through here,
    so provenance, escaping, severity, suppression and fingerprints cannot drift."""
    if not rule_enabled(rule_id, policy):
        return None
    if allowed_for(rule_id, doc.path, policy):
        return None
    line, column, byte_offset, byte_length, char_length = doc.location(start, length)
    decoder = decoder or doc.decoder_path
    escaped = escape_evidence(evidence)
    fp = fingerprint_for(doc, rule_id, decoder, evidence)
    meta = RULES[rule_id]
    override = policy.get("severity_overrides", {}).get(rule_id)
    chosen_severity = override or severity or severity_for(rule_id, policy)
    finding = Finding(
        rule_id=rule_id,
        title=meta["title"],
        severity=chosen_severity,
        confidence=meta["confidence"],
        category=meta["category"],
        location=Location(doc.path, line, column, byte_offset, byte_length,
                          start, char_length),
        evidence=escaped,
        decoder=decoder,
        normalized=escape_evidence(normalized, 200) if normalized else "",
        explanation=meta["explanation"],
        remediation=meta["remediation"],
        fingerprint=fp,
        tags=tags,
        suppressed=fp in suppression_set(policy),
    )
    findings.append(finding)
    return finding


class ScanContext:
    """One document being scanned. Detectors receive this and call emit()."""

    def __init__(self, doc: Document, policy: dict, findings: List[Finding],
                 all_docs: Sequence[Document] = ()):
        self.doc = doc
        self.policy = policy
        self.findings = findings
        self.all_docs = all_docs
        self._count = 0
        cap = policy["max_line_chars"]
        self.lines: List[Tuple[int, int, str, str]] = []
        for line_no, start, raw_line in doc.iter_lines():
            clipped = clamp_line(raw_line, cap)
            self.lines.append((line_no, start, clipped, normalized_line(clipped)))
        self.suppressed = suppression_set(policy)

    def emit(self, rule_id: str, start: int, length: int, evidence: str,
             decoder: str = "", normalized: str = "",
             tags: Tuple[str, ...] = (), severity: str = "") -> Optional[Finding]:
        if self._count >= self.policy["max_findings_per_file"]:
            self.doc.truncated = True
            return None
        finding = emit_finding(self.findings, self.doc, self.policy, rule_id,
                               start, length, evidence, decoder, normalized, tags, severity)
        if finding is not None:
            self._count += 1
        return finding

    def iter_lines(self):
        return iter(self.lines)

    def max_line_chars(self) -> int:
        return self.policy["max_line_chars"]
