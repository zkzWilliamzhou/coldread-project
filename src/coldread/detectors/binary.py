from __future__ import annotations

from ..core.registry import ScanContext, register
from .semantic import find_hits


@register("binary", order=80)
def detect(ctx: ScanContext) -> None:
    doc = ctx.doc
    if not (doc.decoder_path.startswith("raw>zip:") or
            doc.decoder_path.startswith("raw>ascii-strings")):
        return
    if not doc.text:
        return
    hits = [h for h in find_hits(doc.text) if h.kind in ("injection", "exfil", "remote_exec")]
    if not hits:
        return
    for hit in hits[:6]:
        ctx.emit("CR013", hit.char_offset, min(len(hit.matched), 200),
                 "%s recovered from %s: %s" % (hit.label, doc.decoder_path, hit.matched[:120]),
                 decoder=doc.decoder_path, normalized=hit.matched[:200],
                 tags=("extracted", hit.label))
