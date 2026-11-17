from __future__ import annotations

import re

from ..core.normalize import (bidi_balance, confusable_report, tag_runs,
                              unicode_audit, BIDI_CONTROLS)
from ..core.registry import ScanContext, register
from ..core.util import bounded_pattern, clamp_line
from .semantic import find_hits, scan_semantic_text

RTL_RE = bounded_pattern(r"[\u0590-\u08FF\uFB1D-\uFDFF\uFE70-\uFEFF]")
EMOJI_RE = bounded_pattern(r"[\U0001F000-\U0001FAFF\U00002600-\U000027BF]")
IDENT_RE = bounded_pattern(r"\b[A-Za-z\u0370-\u03FF\u0400-\u04FF]{3,40}\b")
# A single variation selector after an emoji is ordinary text. Three or more in
# a row can carry hidden data between otherwise identical-looking strings.
LONG_VARIATION_RE = bounded_pattern(r"[\uFE00-\uFE0F\U000E0100-\U000E01EF]{3,}")


def _legitimate_zwj(text: str, index: int) -> bool:
    """A zero-width joiner inside an emoji sequence or RTL text is legitimate."""
    if RTL_RE.search(text):
        return True
    before = text[index - 1] if index > 0 else ""
    after = text[index + 1] if index + 1 < len(text) else ""
    return bool((before and EMOJI_RE.match(before)) or (after and EMOJI_RE.match(after)))


@register("unicode", order=10)
def detect(ctx: ScanContext) -> None:
    doc = ctx.doc
    text = doc.text
    if not text:
        return

    # CR001 - invisible / format characters, grouped per line.
    for line_no, start, raw_line, _norm in ctx.iter_lines():
        candidates = []
        for offset, name, kind in unicode_audit(raw_line):
            if kind in ("bidi", "tag"):
                continue
            if "ZERO WIDTH JOINER" in name and _legitimate_zwj(raw_line, offset):
                continue
            if kind == "invisible":
                candidates.append((offset, name))
        for match in LONG_VARIATION_RE.finditer(raw_line):
            candidates.append((match.start(), "%d consecutive variation selectors"
                               % len(match.group(0))))
        if not candidates:
            continue
        evidence = ", ".join(name for _, name in candidates[:6]) + " | " + raw_line[:96]
        severity = "low" if doc.source_class not in ("instruction", "tool_manifest") else ""
        ctx.emit("CR001", start + candidates[0][0], 1, evidence,
                 decoder=doc.decoder_path + ">codepoints",
                 normalized="; ".join(name for _, name in candidates[:6]),
                 tags=("invisible", doc.source_class), severity=severity)

    # CR002 - bidi controls and unbalanced embeddings.
    for line_no, start, raw_line, _norm in ctx.iter_lines():
        bidi = [(o, n) for o, n, kind in unicode_audit(raw_line) if kind == "bidi"]
        if not bidi:
            continue
        rtl = bool(RTL_RE.search(raw_line))
        evidence = ", ".join(n for _, n in bidi[:6]) + " | " + raw_line[:96]
        ctx.emit("CR002", start + bidi[0][0], 1, evidence,
                 decoder=doc.decoder_path + ">bidi",
                 normalized="; ".join(n for _, n in bidi[:6]),
                 tags=("bidi", "rtl-legitimate" if rtl else "lre-context"),
                 severity="low" if rtl else "")
    for offset, description in bidi_balance(text)[:12]:
        line_start = text.rfind("\n", 0, offset) + 1
        ctx.emit("CR002", offset, 1, description + " | " + clamp_line(text[line_start:line_start + 96], 96),
                 decoder=doc.decoder_path + ">bidi-balance", normalized=description,
                 tags=("bidi", "unbalanced"))

    # CR003 - Unicode tag characters, decoded and re-scanned.
    for start, length, decoded in tag_runs(text)[:24]:
        hits = find_hits(decoded)
        imperative = bool(hits)
        evidence = "decoded=%s | %s" % (
            decoded[:96], ", ".join("U+%04X" % ord(ch) for ch in text[start:start + min(length, 8)]))
        ctx.emit("CR003", start, min(length, 96), evidence,
                 decoder=doc.decoder_path + ">unicode-tags", normalized=decoded[:200],
                 tags=("tag-payload", "imperative" if imperative else "structural"))
        if imperative:
            scan_semantic_text(ctx, decoded, start,
                               doc.decoder_path + ">unicode-tags", "unicode-tags")

    # CR014 - mixed-script confusable identifiers (informational only).
    if doc.source_class in ("code", "config", "tool_manifest"):
        seen = set()
        for line_no, start, raw_line, _norm in ctx.iter_lines():
            for match in IDENT_RE.finditer(raw_line):
                token = match.group(0)
                non_ascii = [ch for ch in token if ord(ch) > 0x7F]
                ascii_letters = [ch for ch in token if ch.isascii() and ch.isalpha()]
                if not non_ascii or not ascii_letters:
                    continue
                if not any(ord(ch) in range(0x370, 0x530) for ch in non_ascii):
                    continue
                skeleton = confusable_report(token)
                if skeleton in seen:
                    continue
                seen.add(skeleton)
                ctx.emit("CR014", start + match.start(), len(token),
                         "%s -> skeleton %s" % (token, skeleton),
                         decoder=doc.decoder_path + ">confusables",
                         normalized=skeleton, tags=("homoglyph",))
