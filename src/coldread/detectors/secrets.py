from __future__ import annotations

import re

from ..core.registry import ScanContext, register
from ..core.util import redact_secret

SECRET_PATTERNS = [
    ("aws-access-key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github-token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("slack-token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("private-key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    ("generic-assignment", re.compile(
        r"\b(?:api[_-]?key|secret|token|password|passwd|access[_-]?key)\s*[:=]\s*"
        r"['\"]?([A-Za-z0-9_\-./+]{16,})['\"]?", re.I)),
    ("bearer", re.compile(r"\bBearer\s+[A-Za-z0-9._\-]{20,}\b")),
]

FIXTURE_HINTS = ("test", "fixture", "example", "sample", "spec", "mock", "dummy", "fake")
PLACEHOLDER = re.compile(
    r"example|dummy|fake|placeholder|changeme|xxxx|your[_-]?key|not[_-]?a[_-]?real|redacted|sample", re.I)


def _is_fixture(path: str, line: str) -> bool:
    lower = path.lower()
    return any(hint in lower for hint in FIXTURE_HINTS) or bool(PLACEHOLDER.search(line))


def _uniform(value: str) -> bool:
    return len(set(value)) <= 2


@register("secrets", order=60)
def detect(ctx: ScanContext) -> None:
    doc = ctx.doc
    if not doc.text:
        return
    seen = set()
    for line_no, start, raw_line, _norm in ctx.iter_lines():
        for label, regex in SECRET_PATTERNS:
            for match in regex.finditer(raw_line):
                raw_value = match.group(1) if match.lastindex else match.group(0)
                if len(raw_value) < 12 or _uniform(raw_value):
                    continue
                key = (label, raw_value[:32])
                if key in seen:
                    continue
                seen.add(key)
                fixture = _is_fixture(doc.path, raw_line)
                ctx.emit("CR010", start + match.start(), len(match.group(0)),
                         "%s: %s" % (label, redact_secret(raw_value)),
                         decoder=doc.decoder_path + ">secret-pattern",
                         normalized="", tags=("secret", label,
                                              "fixture" if fixture else "live-looking"),
                         severity="low" if fixture else "")
