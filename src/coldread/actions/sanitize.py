from __future__ import annotations

import base64
import json
import os
from typing import Dict, List

from .. import VERSION
from ..core.inventory import collect, read_bounded
from ..core.model import SEVERITY_RANK
from ..core.normalize import decode_bytes, is_binary
from ..core.scan import scan_tree
from ..core.util import (escape_evidence, is_within, redact_secret,
                         sha256_bytes)

PRIMARY_PREFIXES = ("raw>utf-8", "raw>utf-8-sig", "raw>utf-16", "raw>utf-8/replace")


def _primary(finding) -> bool:
    return any(finding.decoder.startswith(prefix) for prefix in PRIMARY_PREFIXES)


def _validate_out(root: str, out: str) -> None:
    try:
        common = os.path.commonpath([root, out])
    except ValueError:
        return
    if common == root:
        raise ValueError("output directory must be outside the scanned tree")
    if common == out:
        raise ValueError("output directory must not contain the scanned tree")


def sanitize_tree(root: str, out: str, policy: dict) -> Dict:
    """Build a copy-only, reversible sanitized context bundle.

    Every inventoried file appears in manifest.json: copied, or explicitly
    omitted with a reason. Quarantine entries carry the original bytes so the
    bundle can be reversed without the source tree, except for secret spans,
    which stay redacted by design.
    """
    root = os.path.abspath(root)
    out = os.path.abspath(out)
    _validate_out(root, out)
    result = scan_tree(root, policy=policy)

    threshold = SEVERITY_RANK[policy["thresholds"]["review"]]
    spans_by_path: Dict[str, List[dict]] = {}
    for finding in result.findings:
        if finding.suppressed or not _primary(finding):
            continue
        # A downgraded CR010 (for example a fixture-like placeholder) must still
        # never be copied verbatim into a bundle an agent will read.
        if finding.rule_id != "CR010" and SEVERITY_RANK.get(finding.severity, 0) < threshold:
            continue
        span = finding.location
        if span.char_length <= 0:
            continue
        spans_by_path.setdefault(span.path, []).append({
            "start": span.char_offset,
            "end": span.char_offset + span.char_length,
            "rule_id": finding.rule_id,
            "byte_offset": span.byte_offset,
            "byte_length": span.length,
            "line": span.line,
        })

    os.makedirs(os.path.join(out, "sanitized"), exist_ok=True)
    manifest: List[dict] = []
    quarantine: List[dict] = []
    omitted: List[dict] = []

    for entry in collect(root, policy):
        rel = entry.path.rstrip("/")
        decoder_paths = sorted({u.decoder_path for u in result.units if u.path == rel})

        if entry.skipped or entry.oversize:
            reason = entry.note or "skipped by policy"
            omitted.append({"path": rel, "reason": reason,
                            "decoder_paths": decoder_paths})
            manifest.append({
                "path": rel,
                "omitted": True,
                "reason": reason,
                "decoder_paths": decoder_paths,
                "note": "Not present in sanitized/. Review the source file before "
                        "handing this bundle to an agent.",
            })
            continue

        target = os.path.join(out, "sanitized", *rel.split("/"))
        if not is_within(out, target):
            continue
        raw = read_bounded(entry, policy)
        spans = spans_by_path.get(rel, [])

        if is_binary(raw) or not spans:
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with open(target, "wb") as handle:
                handle.write(raw)
            text_out = raw
            original_encoding = "binary" if is_binary(raw) else "utf-8-derived"
            replacements = 0
        else:
            text, original_encoding = decode_bytes(raw)
            merged: List[dict] = []
            for span in sorted(spans, key=lambda item: item["start"]):
                start, end = span["start"], min(span["end"], len(text))
                if start >= len(text) or end <= start:
                    continue
                if merged and start <= merged[-1]["end"]:
                    merged[-1]["end"] = max(merged[-1]["end"], end)
                    merged[-1]["rule_ids"].append(span["rule_id"])
                else:
                    merged.append({"start": start, "end": end,
                                   "byte_offset": span["byte_offset"],
                                   "byte_length": span["byte_length"],
                                   "line": span["line"],
                                   "rule_ids": [span["rule_id"]]})
            edited = text
            for span in reversed(merged):
                original = text[span["start"]:span["end"]]
                rules = sorted(set(span["rule_ids"]))
                has_secret = "CR010" in rules
                original_display = (redact_secret(original) if has_secret
                                    else escape_evidence(original, 400))
                marker = "[coldread:%s]" % ",".join(rules)
                record = {
                    "path": rel,
                    "char_offset": span["start"],
                    "char_length": span["end"] - span["start"],
                    "byte_offset": span["byte_offset"],
                    "byte_length": span["byte_length"],
                    "line": span["line"],
                    "rule_ids": rules,
                    "marker": marker,
                    "original_escaped": original_display,
                    "original_sha256": sha256_bytes(original.encode("utf-8", "replace")),
                }
                if has_secret:
                    record["original_bytes"] = None
                    record["note"] = "Original bytes withheld: this span matched a secret rule."
                else:
                    record["original_bytes"] = base64.b64encode(
                        original.encode("utf-8", "replace")).decode("ascii")
                quarantine.append(record)
                edited = edited[:span["start"]] + marker + edited[span["end"]:]
            text_out = edited.encode("utf-8")
            replacements = len(merged)
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with open(target, "wb") as handle:
                handle.write(text_out)

        manifest.append({
            "path": rel,
            "omitted": False,
            "original_sha256": sha256_bytes(raw),
            "sanitized_sha256": sha256_bytes(text_out),
            "original_encoding": original_encoding,
            "sanitized_encoding": "utf-8",
            "original_bytes_hashed": len(raw),
            "replacements": replacements,
            "decoder_paths": decoder_paths,
        })

    manifest.append({
        "path": "__summary__",
        "tool_version": VERSION,
        "policy_version": policy["version"],
        "files_copied": len([m for m in manifest if m.get("omitted") is False]),
        "files_omitted": len(omitted),
        "replacements_total": len(quarantine),
        "note": "Copy-only bundle. Original tree untouched. Offsets are character offsets "
                "into the decoded primary view. Quarantine original_bytes is base64 of "
                "the replaced text, withheld for secret spans.",
    })
    with open(os.path.join(out, "manifest.json"), "w", encoding="utf-8") as handle:
        handle.write(json.dumps(sorted(manifest, key=lambda m: m["path"]),
                               sort_keys=True, ensure_ascii=False, indent=2) + "\n")
    with open(os.path.join(out, "quarantine.json"), "w", encoding="utf-8") as handle:
        handle.write(json.dumps(sorted(quarantine,
                                       key=lambda q: (q["path"], q["char_offset"], q["rule_ids"])),
                               sort_keys=True, ensure_ascii=False, indent=2) + "\n")
    return {
        "out": out,
        "files_copied": len([m for m in manifest if m.get("omitted") is False]),
        "files_omitted": len(omitted),
        "replacements": len(quarantine),
        "decision": result.decision,
        "note": "Original tree untouched. Omitted files are listed in manifest.json.",
    }
