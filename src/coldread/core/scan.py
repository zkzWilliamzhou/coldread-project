from __future__ import annotations

import os
from typing import List

from .. import VERSION
from ..detectors import hierarchy  # importing the package registers every rule
from .extract import build_fragments
from .finalise import finalise
from .inventory import FileEntry, collect, read_bounded
from .model import ContextUnit, Finding, ScanResult
from .normalize import Document
from .policy import load_policy
from .registry import ScanContext, detectors
from .util import sha256_bytes


def _units_for(entry: FileEntry, fragment, raw: bytes, notes: List[str]) -> ContextUnit:
    # `size` must describe the bytes the hash actually covers. For an oversize
    # file we hash a bounded prefix, so recording the full file size would make
    # the provenance record a lie.
    hashed_size = len(raw)
    prefix_note = ("hash covers first %d of %d bytes only"
                   % (hashed_size, entry.size)) if entry.oversize else ""
    return ContextUnit(
        path=entry.path,
        sha256=sha256_bytes(raw),
        size=hashed_size,
        encoding="binary" if fragment.label == "binary-primary" else "utf-8-derived",
        source_class=entry.source_class,
        loader=entry.loader,
        scope=entry.scope,
        trust_tier=entry.trust_tier,
        decoder_path=fragment.decoder_path,
        note="; ".join([item for item in notes + [entry.note, prefix_note] if item]),
    )


def scan_tree(root: str, policy: dict = None, policy_path: str = "",
              baseline_path: str = "") -> ScanResult:
    """One pipeline: collect, decode, detect, finalise. The meaning of a result
    (counts, summary, decision) sits behind finalise(); formats sit behind the
    report seam; detector wiring sits behind the detectors package."""
    root = os.path.abspath(root)
    if not os.path.isdir(root):
        raise NotADirectoryError(root)
    if policy is None:
        policy = load_policy(policy_path, baseline_path)

    units: List[ContextUnit] = []
    documents: List[Document] = []
    findings: List[Finding] = []
    skipped: List[str] = []
    truncated: List[str] = []
    bytes_read = 0

    for entry in collect(root, policy):
        raw = read_bounded(entry, policy)
        bytes_read += len(raw)
        if entry.skipped or entry.note:
            skipped.append("%s: %s" % (entry.path, entry.note or "skipped"))
        fragments, notes = build_fragments(entry, raw, policy)
        for fragment in fragments:
            unit = _units_for(entry, fragment, raw, notes)
            units.append(unit)
            documents.append(Document(
                path=entry.path,
                text=fragment.text,
                encoding="binary" if fragment.label == "binary-primary" else "utf-8-derived",
                decoder_path=fragment.decoder_path,
                origin_byte_offset=fragment.origin_byte_offset,
                source_class=entry.source_class,
                loader=entry.loader,
                scope=entry.scope,
                trust_tier=entry.trust_tier,
                sha256=unit.sha256,
                size=unit.size,
                note=unit.note,
            ))

    for doc in documents:
        ctx = ScanContext(doc, policy, findings, all_docs=documents)
        for detector in detectors():
            detector(ctx)
        if doc.truncated and doc.path not in truncated:
            truncated.append(doc.path)

    hierarchy.detect_all(documents, policy, findings)

    result = ScanResult(units=units, findings=findings,
                        policy_version=policy["version"], tool_version=VERSION)
    return finalise(result, policy, bytes_read, skipped, truncated)
