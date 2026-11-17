from __future__ import annotations

import json
from typing import Any


def canonical(obj: Any) -> str:
    """Compact, sorted, environment-independent JSON. Used by the behaviour lock."""
    return json.dumps(obj, sort_keys=True, ensure_ascii=False,
                      separators=(",", ":"), default=str)


def render(result, pretty: bool = True) -> str:
    if pretty:
        return json.dumps(result.to_dict(), sort_keys=True, ensure_ascii=False, indent=2,
                          default=str) + "\n"
    return canonical(result.to_dict()) + "\n"
