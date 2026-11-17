from __future__ import annotations

from typing import Dict, List, Sequence

from ..actions.gate import evaluate
from .model import RULES, SEVERITIES, ScanResult
from .policy import rule_enabled

LIMITATIONS = [
    "No PDF, Office, image OCR or audio decoding; ZIP and printable string runs only.",
    "Loader precedence is modelled as data and may differ between agent versions.",
    "A clean run is not a safety guarantee; it reports only configured rules.",
]


def build_summary(result: ScanResult, policy: dict, bytes_read: int,
                  skipped: Sequence[str], truncated: Sequence[str]) -> Dict:
    """All counting and provenance summarisation lives here. A bug about what
    a result *means* is now in one module, not spread across the scan loop."""
    by_severity = {name: 0 for name in SEVERITIES}
    by_rule: Dict[str, int] = {}
    for finding in result.findings:
        by_severity[finding.severity] = by_severity.get(finding.severity, 0) + 1
        by_rule[finding.rule_id] = by_rule.get(finding.rule_id, 0) + 1
    return {
        "root": ".",
        "files_seen": len({unit.path for unit in result.units}),
        "context_units": len(result.units),
        "bytes_read": bytes_read,
        "findings_total": len(result.findings),
        "by_severity": by_severity,
        "by_rule": dict(sorted(by_rule.items())),
        "suppressed": sum(1 for f in result.findings if f.suppressed),
        "skipped": sorted(skipped),
        "truncated_files": sorted(truncated),
        "disabled_rules": [rid for rid in sorted(RULES) if not rule_enabled(rid, policy)],
        "policy_profile": policy["profile"],
        "limitations": list(LIMITATIONS),
    }


def finalise(result: ScanResult, policy: dict, bytes_read: int,
             skipped: Sequence[str], truncated: Sequence[str]) -> ScanResult:
    """Attach summary and policy decision. Detection evidence and the decision
    remain separate objects by design (ADR 0001)."""
    result.summary = build_summary(result, policy, bytes_read, skipped, truncated)
    result.decision = evaluate(result, policy)
    return result
