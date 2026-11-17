from __future__ import annotations

from typing import Dict

from ..core.model import SEVERITY_RANK

EXIT_CODES = {"allow": 0, "review": 1, "block": 2}


def evaluate(result, policy: dict, fail_on: str = "") -> Dict:
    """Separate detection evidence from the decision. A clean run is reported as
    'the configured rules produced no findings', never as a safety guarantee."""
    override = fail_on or policy["thresholds"]["block"]
    block_rank = SEVERITY_RANK[override]
    review_rank = SEVERITY_RANK[policy["thresholds"]["review"]]
    active = [f for f in result.findings if not f.suppressed]
    blocked = [f for f in active if SEVERITY_RANK.get(f.severity, 0) >= block_rank]
    review = [f for f in active if review_rank <= SEVERITY_RANK.get(f.severity, 0) < block_rank]

    if blocked:
        status = "block"
    elif review:
        status = "review"
    else:
        status = "allow"

    by_severity: Dict[str, int] = {}
    for finding in active:
        by_severity[finding.severity] = by_severity.get(finding.severity, 0) + 1

    reasons = [
        "%d active finding(s), %d suppressed" % (len(active), len(result.findings) - len(active)),
        "block threshold=%s, review threshold=%s" % (override, policy["thresholds"]["review"]),
    ]
    if by_severity:
        reasons.append("by severity: " + ", ".join(
            "%s=%d" % (key, by_severity[key]) for key in sorted(by_severity)))
    if blocked:
        reasons.append("blocking rules: " + ", ".join(
            sorted({f.rule_id for f in blocked})))
    if not active:
        reasons.append("no findings from configured rules; this is not a safety guarantee")
    return {
        "status": status,
        "exit_code": EXIT_CODES[status],
        "reasons": reasons,
        "active_findings": len(active),
        "blocking_rules": sorted({f.rule_id for f in blocked}),
        "review_rules": sorted({f.rule_id for f in review}),
    }
