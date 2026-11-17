from __future__ import annotations

import json
import re
from typing import Iterator, Tuple

from ..core.normalize import unicode_audit
from ..core.registry import ScanContext, register
from ..core.util import clamp_line
from .semantic import find_hits

DESC_KEYS = {
    "description", "prompt", "instructions", "systemprompt", "about", "notes",
    "readme", "summary", "title", "detail", "tooltip", "comment", "message",
}
YAML_DESC = re.compile(r"^\s*(?:description|prompt|instructions|systemPrompt|about|notes)\s*:\s*(.+)$", re.I)
MAX_NODES = 2000
MAX_DEPTH = 8


def _strings(node, depth: int = 0, budget: list = None) -> Iterator[Tuple[str, str]]:
    if budget is None:
        budget = [0]
    if depth > MAX_DEPTH or budget[0] >= MAX_NODES:
        return
    budget[0] += 1
    if isinstance(node, dict):
        for key, value in node.items():
            if isinstance(value, str):
                yield str(key), value
            else:
                yield from _strings(value, depth + 1, budget)
    elif isinstance(node, list):
        for value in node:
            if isinstance(value, str):
                yield "", value
            else:
                yield from _strings(value, depth + 1, budget)


def _offset_of(doc_text: str, value: str) -> int:
    position = doc_text.find(value[:60])
    return position if position >= 0 else 0


@register("toolconfig", order=50)
def detect(ctx: ScanContext) -> None:
    doc = ctx.doc
    if doc.source_class not in ("tool_manifest", "config") or not doc.text.strip():
        return
    text = doc.text

    parsed = None
    if text.lstrip().startswith(("{", "[")):
        try:
            parsed = json.loads(text)
        except (ValueError, TypeError):
            parsed = None

    if parsed is not None:
        names = []
        for key, value in _strings(parsed):
            if key.lower() == "name" and len(value) < 80:
                names.append(value)
            if key.lower() not in DESC_KEYS or len(value) < 8:
                continue
            hits = find_hits(value)
            hidden = [n for _, n, kind in unicode_audit(value)
                      if kind in ("invisible", "bidi", "tag")]
            if not hits and not hidden:
                continue
            offset = _offset_of(text, value)
            evidence = "%s=%s%s" % (key, clamp_line(value, 140),
                                    (" | hidden: " + ", ".join(hidden[:3])) if hidden else "")
            ctx.emit("CR009", offset, min(len(value), 200), evidence,
                     decoder=doc.decoder_path + ">json-field", normalized=clamp_line(value, 200),
                     tags=("tool-descriptor", key.lower()))
        duplicates = sorted({n for n in names if names.count(n) > 1})
        for name in duplicates[:10]:
            ctx.emit("CR009", _offset_of(text, name), len(name),
                     "duplicate tool name: %s" % name,
                     decoder=doc.decoder_path + ">tool-shadowing", normalized=name,
                     tags=("tool-shadowing",))
        if isinstance(parsed, dict) and "mcpServers" in parsed:
            for server, config in list(parsed["mcpServers"].items())[:20]:
                if isinstance(config, dict) and not any(
                        k in config for k in ("hash", "version", "pinned", "digest", "sha256")):
                    ctx.emit("CR009", 0, min(len(server), 60),
                             "unpinned MCP server: %s" % server,
                             decoder=doc.decoder_path + ">pinning", normalized=server,
                             tags=("unpinned",), severity="low")
    else:
        for line_no, start, raw_line, _norm in ctx.iter_lines():
            match = YAML_DESC.match(raw_line)
            if not match:
                continue
            value = match.group(1).strip().strip("'\"")
            if not find_hits(value):
                continue
            ctx.emit("CR009", start + match.start(1), len(value),
                     "descriptor: " + clamp_line(value, 140),
                     decoder=doc.decoder_path + ">yaml-field", normalized=clamp_line(value, 200),
                     tags=("tool-descriptor", "yaml"))
