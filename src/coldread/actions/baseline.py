from __future__ import annotations

import json

from ..core.scan import scan_tree


def write_baseline(root: str, out: str, policy: dict, reason: str = "accepted in review") -> dict:
    result = scan_tree(root, policy=policy)
    entries = []
    seen = set()
    for finding in sorted(result.findings, key=lambda f: f.sort_key()):
        if finding.fingerprint in seen:
            continue
        seen.add(finding.fingerprint)
        entries.append({
            "fingerprint": finding.fingerprint,
            "rule_id": finding.rule_id,
            "path": finding.location.path,
            "reason": reason,
        })
    document = {
        "tool": "coldread",
        "policy_version": result.policy_version,
        "suppressions": entries,
        "note": "A suppression changes the decision only. Findings remain visible in "
                "JSON and SARIF. Review each entry before committing this file.",
    }
    with open(out, "w", encoding="utf-8") as handle:
        handle.write(json.dumps(document, sort_keys=True, ensure_ascii=False, indent=2) + "\n")
    return {"out": out, "suppressions": len(entries), "findings": len(result.findings)}
