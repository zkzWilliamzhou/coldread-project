from __future__ import annotations

import hashlib
import os
import re
import unicodedata
from typing import Iterable


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


def posix_rel(root: str, path: str) -> str:
    rel = os.path.relpath(path, root)
    if rel == ".":
        return "."
    return rel.replace(os.sep, "/")


def is_within(root: str, path: str) -> bool:
    """True only when path resolves inside root. Never follows symlinks out."""
    try:
        real_root = os.path.realpath(root)
        real_path = os.path.realpath(path)
        return os.path.commonpath([real_root, real_path]) == real_root
    except (ValueError, OSError):
        return False


def safe_absolute(root: str, rel: str) -> str:
    """Reject absolute paths and traversal in a repository-relative name."""
    if not rel or rel.startswith("/") or "\\" in rel and rel.startswith(".."):
        raise ValueError("unsafe path")
    parts = rel.replace("\\", "/").split("/")
    if any(p in ("..", "") for p in parts):
        raise ValueError("unsafe path")
    candidate = os.path.realpath(os.path.join(root, *parts))
    if not is_within(root, candidate):
        raise ValueError("path escapes root")
    return candidate


def escape_evidence(text: str, limit: int = 160) -> str:
    """Render control, format and non-ASCII code points as \\uXXXX so a
    reviewer sees the bytes. Bounded output, deterministic, no ANSI escapes."""
    out = []
    for ch in text[:limit]:
        cp = ord(ch)
        cat = unicodedata.category(ch)
        if ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif cp < 0x20 or cp == 0x7F or cat in ("Cc", "Cf", "Cs", "Co", "Cn"):
            if cp <= 0xFFFF:
                out.append("\\u%04x" % cp)
            else:
                out.append("\\U%08x" % cp)
        elif cp > 0x7F:
            if cp <= 0xFFFF:
                out.append("\\u%04x" % cp)
            else:
                out.append("\\U%08x" % cp)
        else:
            out.append(ch)
    rendered = "".join(out)
    if len(text) > limit:
        rendered += "…[+%d chars]" % (len(text) - limit)
    return rendered


def redact_secret(value: str) -> str:
    """Never emit a credential. Keep a short prefix, its length and a digest."""
    value = value.strip().strip("'\"")
    prefix = value[:4] if len(value) >= 4 else ""
    return "%s…[redacted len=%d sha256=%s]" % (
        prefix, len(value), sha256_text(value)[:12])


def redact_in_text(line: str, secret: str) -> str:
    return line.replace(secret, "<redacted>")


def clamp_line(text: str, cap: int) -> str:
    return text if len(text) <= cap else text[:cap]


def bounded_pattern(pattern: str, flags: int = 0) -> re.Pattern:
    """Compile a detector regex. Rejects nested unbounded quantifiers, which
    are the usual source of catastrophic backtracking on adversarial input."""
    for bad in ("(.*)*", "(.+)+", "(.*)+", "(.+)*", "(a+)+", "(a*)*"):
        if bad in pattern:
            raise ValueError("unsafe regex pattern")
    return re.compile(pattern, flags)


def line_starts(text: str) -> Iterable[int]:
    yield 0
    for i, ch in enumerate(text):
        if ch == "\n":
            yield i + 1
