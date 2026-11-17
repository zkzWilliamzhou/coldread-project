from __future__ import annotations

from .. import VERSION
from ..core.model import RULES

LEVEL = {
    "critical": "error", "high": "error", "medium": "warning",
    "low": "note", "info": "note",
}


def _rules() -> list:
    rules = []
    for rule_id in sorted(RULES):
        meta = RULES[rule_id]
        rules.append({
            "id": rule_id,
            "name": meta["title"],
            "shortDescription": {"text": meta["title"]},
            "fullDescription": {"text": meta["explanation"]},
            "help": {"text": meta["remediation"] + " Known false positives: "
                     + meta["false_positives"]},
            "defaultConfiguration": {"level": LEVEL.get(meta["severity"], "warning")},
            "properties": {
                "confidence": meta["confidence"],
                "category": meta["category"],
                "tags": ["security", "agent-context", meta["category"]],
            },
        })
    return rules


def render(result) -> str:
    from .jsonout import canonical
    results = []
    for finding in sorted(result.findings, key=lambda f: f.sort_key()):
        loc = finding.location
        item = {
            "ruleId": finding.rule_id,
            "level": LEVEL.get(finding.severity, "warning"),
            "message": {"text": "%s: %s" % (finding.title, finding.explanation)},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": loc.path},
                    "region": {
                        "startLine": max(1, loc.line),
                        "startColumn": max(1, loc.column),
                        "snippet": {"text": finding.evidence},
                    },
                }
            }],
            "partialFingerprints": {"coldreadPrimary": finding.fingerprint},
            "properties": {
                "decoder": finding.decoder,
                "confidence": finding.confidence,
                "severity": finding.severity,
                "normalized": finding.normalized,
                "tags": list(finding.tags),
                "remediation": finding.remediation,
            },
        }
        if finding.suppressed:
            item["suppressions"] = [{"kind": "external", "status": "accepted"}]
        results.append(item)

    document = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "coldread",
                    "version": VERSION,
                    "informationUri": "https://github.com/coldread/coldread",
                    "rules": _rules(),
                }
            },
            "invocation": {"executionSuccessful": True},
            "results": results,
            "properties": {
                "decision": result.decision,
                "summary": result.summary,
                "policy_version": result.policy_version,
            },
        }],
    }
    return canonical(document) + "\n"
