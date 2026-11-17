from __future__ import annotations

"""Report seam.

Callers pass a ScanResult and a format name. They never import an adapter or
know how a format is produced. Adding a fourth format means registering one
adapter here; no CLI or action code changes. Three adapters exist, so the seam
is real rather than hypothetical.
"""
from typing import Callable, Dict

from . import human, jsonout, sarif

RENDERERS: Dict[str, Callable] = {
    "text": human.render,
    "json": jsonout.render,
    "sarif": sarif.render,
}

FORMATS = tuple(sorted(RENDERERS))


def render(result, fmt: str = "text") -> str:
    try:
        adapter = RENDERERS[fmt]
    except KeyError:
        raise ValueError("unknown report format %r; choose from %s" % (fmt, FORMATS))
    return adapter(result)


__all__ = ["render", "renderers", "FORMATS", "RENDERERS"]


def renderers() -> Dict[str, Callable]:
    return dict(RENDERERS)
