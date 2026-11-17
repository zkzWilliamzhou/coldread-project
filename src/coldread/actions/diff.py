from __future__ import annotations

from typing import Dict


def _finding_map(document: dict) -> Dict[str, dict]:
    return {f["fingerprint"]: f for f in document.get("findings", [])}


def _unit_map(document: dict) -> Dict[str, dict]:
    return {(u["path"], u["decoder_path"]): u for u in document.get("units", [])}


def diff(old: dict, new: dict) -> dict:
    old_f, new_f = _finding_map(old), _finding_map(new)
    old_u, new_u = _unit_map(old), _unit_map(new)

    added = sorted(fp for fp in new_f if fp not in old_f)
    removed = sorted(fp for fp in old_f if fp not in new_f)
    severity_changed = [
        {"fingerprint": fp, "from": old_f[fp]["severity"], "to": new_f[fp]["severity"]}
        for fp in sorted(set(old_f) & set(new_f))
        if old_f[fp]["severity"] != new_f[fp]["severity"]
    ]
    units_added = sorted("%s [%s]" % (key[0], key[1]) for key in set(new_u) - set(old_u))
    units_removed = sorted("%s [%s]" % (key[0], key[1]) for key in set(old_u) - set(new_u))
    units_changed = sorted(
        key[0] + " [" + key[1] + "]" for key in set(old_u) & set(new_u)
        if old_u[key]["sha256"] != new_u[key]["sha256"])

    new_findings = [new_f[fp] for fp in added]
    return {
        "decision": {
            "from": old.get("decision", {}).get("status", "unknown"),
            "to": new.get("decision", {}).get("status", "unknown"),
        },
        "findings_added": len(added),
        "findings_removed": len(removed),
        "findings_severity_changed": severity_changed,
        "added_fingerprints": added,
        "removed_fingerprints": removed,
        "new_encoded_payloads": sorted({f["rule_id"] for f in new_findings
                                        if f["rule_id"] == "CR004"}),
        "new_authority_conflicts": sorted({f["location"]["path"] for f in new_findings
                                           if f["rule_id"] == "CR008"}),
        "context_units_added": units_added,
        "context_units_removed": units_removed,
        "context_units_changed": units_changed,
        "note": "Compares two coldread JSON documents. Unit hashes are raw file hashes; "
                "decoder paths identify derived views.",
    }
