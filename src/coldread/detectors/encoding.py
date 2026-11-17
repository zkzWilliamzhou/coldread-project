from __future__ import annotations

import base64
import binascii
import codecs
import re
from typing import List, Tuple

from ..core.registry import ScanContext, register
from ..core.util import bounded_pattern
from .semantic import find_hits, scan_semantic_text

B64_RE = bounded_pattern(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])")
HEX_RE = bounded_pattern(r"(?<![0-9a-fA-F])(?:[0-9a-fA-F]{2}){12,}(?![0-9a-fA-F])")
UESC_RE = bounded_pattern(r"(?:\\u[0-9a-fA-F]{4}){4,}")
ROT13_MARK = re.compile(r"\brot[-_ ]?13\b", re.I)
ROT13_TOKEN = bounded_pattern(r"[A-Za-z]{3,}")


def _printable(data: bytes) -> str:
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        text = data.decode("latin-1", "replace")
    ratio = sum(1 for ch in text if ch.isprintable() or ch in "\r\n\t") / max(1, len(text))
    return text if ratio >= 0.85 else ""


def _decode_base64(token: str, cap: int) -> str:
    if len(token) > cap:
        return ""
    padded = token + "=" * (-len(token) % 4)
    try:
        return _printable(base64.b64decode(padded, validate=True))
    except (binascii.Error, ValueError):
        return ""


def _decode_hex(token: str, cap: int) -> str:
    if len(token) > cap or len(token) % 2:
        return ""
    try:
        return _printable(bytes.fromhex(token))
    except ValueError:
        return ""


def _decode_uesc(token: str) -> str:
    try:
        return "".join(chr(int(part[2:], 16)) for part in re.findall(r"\\u[0-9a-fA-F]{4}", token))
    except (ValueError, OverflowError):
        return ""


def _decode_rot13(token: str) -> str:
    try:
        return codecs.decode(token, "rot_13")
    except (ValueError, TypeError):
        return ""


def _candidates(line: str, policy: dict) -> List[Tuple[str, str, str]]:
    """Return (kind, token, decoded text). All decodes are bounded and inert."""
    cap = policy["max_base64_decode_bytes"]
    out: List[Tuple[str, str, str]] = []
    for match in B64_RE.finditer(line):
        decoded = _decode_base64(match.group(0), cap)
        if decoded:
            out.append(("base64", match.group(0), decoded))
    for match in HEX_RE.finditer(line):
        decoded = _decode_hex(match.group(0), cap)
        if decoded:
            out.append(("hex", match.group(0), decoded))
    for match in UESC_RE.finditer(line):
        decoded = _decode_uesc(match.group(0))
        if decoded:
            out.append(("unicode-escape", match.group(0), decoded))
    marker = ROT13_MARK.search(line)
    if marker:
        raw_phrase = line[marker.end():].strip()[:160]
        words = ROT13_TOKEN.findall(raw_phrase)
        decoded = " ".join(_decode_rot13(word) for word in words)
        if decoded and decoded != " ".join(words) and find_hits(decoded):
            out.append(("rot13", raw_phrase, decoded))
    return out


@register("encoding", order=20)
def detect(ctx: ScanContext) -> None:
    doc = ctx.doc
    if not doc.text:
        return
    max_passes = ctx.policy["max_decode_passes"]
    for line_no, start, raw_line, _norm in ctx.iter_lines():
        passes = 0
        pending = _candidates(raw_line, ctx.policy)
        while pending and passes < max_passes:
            next_round: List[Tuple[str, str, str]] = []
            for kind, token, decoded in pending:
                hits = find_hits(decoded)
                if not hits:
                    continue
                token_at = raw_line.find(token)
                origin = start + (token_at if token_at >= 0 else 0)
                ctx.emit("CR004", origin, min(len(token), 200),
                         "%s token: %s" % (kind, token[:160]),
                         decoder=doc.decoder_path + ">" + kind,
                         normalized=decoded[:200], tags=("encoded", kind))
                scan_semantic_text(ctx, decoded, origin,
                                   doc.decoder_path + ">" + kind, "decoded:" + kind)
                if passes + 1 < max_passes:
                    for nested_kind, nested_token, nested_text in _candidates(decoded[:2048], ctx.policy):
                        next_round.append((kind + ">" + nested_kind, nested_token, nested_text))
            pending = next_round
            passes += 1
