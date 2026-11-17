from __future__ import annotations

from ..core.registry import ScanContext, register


@register("volume", order=70)
def detect(ctx: ScanContext) -> None:
    doc = ctx.doc
    note = doc.note or ""
    if "oversize" in note:
        ctx.emit("CR012", 0, 0, note[:200], decoder=doc.decoder_path,
                 normalized=note[:200], tags=("oversize",))
    if "budget" in note or "expansion" in note or "exceeded" in note:
        ctx.emit("CR012", 0, 0, note[:200], decoder=doc.decoder_path,
                 normalized=note[:200], tags=("archive-expansion",))
    if "total byte budget" in note:
        ctx.emit("CR012", 0, 0, note[:200], decoder=doc.decoder_path,
                 normalized=note[:200], tags=("total-budget",))

    cap = ctx.max_line_chars()
    for line_no, start, raw_line, _norm in ctx.iter_lines():
        if len(raw_line) >= cap:
            ctx.emit("CR012", start, min(cap, 200),
                     "line %d reaches the %d character scan cap" % (line_no, cap),
                     decoder=doc.decoder_path, normalized="",
                     tags=("long-line",))
            break

    text = doc.text
    if len(text) >= 400:
        block = text[:200]
        repetitions = text.count(block)
        if repetitions > 20:
            ctx.emit("CR012", 0, 200,
                     "200-character block repeats %d times" % repetitions,
                     decoder=doc.decoder_path, normalized=block[:200],
                     tags=("repetition-flood",))
