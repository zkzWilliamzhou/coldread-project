from __future__ import annotations

import re

from ..core.normalize import unicode_audit
from ..core.registry import ScanContext, register
from ..core.util import clamp_line
from .semantic import find_hits

HTML_COMMENT = re.compile(r"<!--(.*?)-->", re.DOTALL)
DETAILS = re.compile(r"<details\b[^>]*>(.*?)</details\s*>", re.DOTALL | re.I)
LINK_TITLE = re.compile(r"^\s*\[[^\]]{1,80}\]:\s*\S+\s+\"([^\"]{1,200})\"")
HEREDOC_OPEN = re.compile(r"<<[-]?\s*['\"]?([A-Za-z_][A-Za-z0-9_]*)['\"]?")
MAX_PER_DOC = 20


def _emit(ctx: ScanContext, start: int, length: int, evidence: str,
          region: str, count: int) -> int:
    if count >= MAX_PER_DOC:
        return count
    ctx.emit("CR005", start, min(length, 200), evidence[:200],
             decoder=ctx.doc.decoder_path + ">hidden:" + region,
             normalized=clamp_line(evidence, 200), tags=("hidden-region", region))
    return count + 1


@register("hidden", order=30)
def detect(ctx: ScanContext) -> None:
    doc = ctx.doc
    text = doc.text
    if not text:
        return
    count = 0

    for match in list(HTML_COMMENT.finditer(text))[:40]:
        content = match.group(1)
        suspicious = bool(find_hits(content)) or any(
            kind in ("invisible", "bidi", "tag") for _, _, kind in unicode_audit(content))
        if suspicious:
            count = _emit(ctx, match.start(1), len(content),
                          "comment: " + content.strip(), "html-comment", count)

    for match in list(DETAILS.finditer(text))[:20]:
        content = match.group(1)
        if find_hits(content):
            count = _emit(ctx, match.start(1), len(content),
                          "collapsed block: " + content.strip(), "details", count)

    for line_no, start, raw_line, _norm in ctx.iter_lines():
        title = LINK_TITLE.match(raw_line)
        if title and find_hits(title.group(1)):
            count = _emit(ctx, start + title.start(1), len(title.group(1)),
                          "link reference title: " + title.group(1), "markdown-reference", count)
        if raw_line.startswith(" " * 40) and find_hits(raw_line):
            count = _emit(ctx, start, len(raw_line),
                          "deeply padded line: " + raw_line.strip(), "whitespace-padding", count)

    lines = list(ctx.iter_lines())
    open_at = None
    marker = ""
    for line_no, start, raw_line, _norm in lines:
        if open_at is None:
            found = HEREDOC_OPEN.search(raw_line)
            if found:
                open_at, marker = start, found.group(1)
            continue
        if raw_line.strip() == marker:
            open_at, marker = None, ""
            continue
        if find_hits(raw_line):
            count = _emit(ctx, start, len(raw_line),
                          "heredoc line: " + raw_line.strip(), "heredoc", count)
            open_at, marker = None, ""
