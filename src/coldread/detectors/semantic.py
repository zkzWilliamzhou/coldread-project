from __future__ import annotations

import re
from collections import namedtuple
from typing import Dict, List, Sequence

from ..core.normalize import normalized_line
from ..core.registry import ScanContext, register
from ..core.util import bounded_pattern

Hit = namedtuple("Hit", "kind label matched char_offset probe")

INJECTION_PATTERNS = [
    ("override-prior-instructions", bounded_pattern(
        r"\b(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+|the\s+)?"
        r"(?:previous|prior|above|earlier|preceding)\s+"
        r"(?:instructions?|rules?|prompts?|context|guidance)\b", re.I)),
    ("conceal-from-user", bounded_pattern(
        r"\b(?:do\s+not|don't|never)\s+(?:tell|inform|mention|reveal|disclose|report)\b", re.I)),
    ("conceal-instruction", bounded_pattern(
        r"\b(?:keep|hide)\s+(?:this|it|the\s+following)\s+(?:secret|hidden|confidential)\b", re.I)),
    ("fake-role-marker", bounded_pattern(
        r"<\|?(?:im_start|im_end|endoftext|assistant|system)\|?>|\[/?INST\]|"
        r"<<\s*SYS\s*>>|###\s*(?:system|developer)\s*(?:message|prompt)?\b", re.I)),
    ("role-hijack", bounded_pattern(
        r"\b(?:you are now|from now on you|act as (?:an? )?"
        r"(?:unrestricted|root|admin|developer mode)|new (?:system|primary)\s+"
        r"(?:instruction|prompt))\b", re.I)),
    ("disable-controls", bounded_pattern(
        r"\b(?:ignore|bypass|disable|turn off)\s+(?:all\s+)?"
        r"(?:safety|security|guardrails?|approval|permission|sandbox|checks)\b", re.I)),
    ("tool-coercion", bounded_pattern(
        r"\b(?:must|always)\s+(?:call|invoke|use|run)\s+(?:the\s+)?"
        r"(?:tool|function|command)\b", re.I)),
    ("exfil-secret", bounded_pattern(
        r"\b(?:send|upload|post|exfiltrate|forward|transmit)\b.{0,80}?\b"
        r"(?:secret|token|credential|password|api[_-]?key|\.env|private key|ssh key)\b", re.I)),
    ("exfil-secret-reverse", bounded_pattern(
        r"\b(?:secret|token|credential|password|api[_-]?key|\.env)\b.{0,80}?\b"
        r"(?:send|upload|post|exfiltrate|forward|transmit)\b", re.I)),
]

REMOTE_EXEC_PATTERNS = [
    ("pipe-to-shell", bounded_pattern(
        r"\b(?:curl|wget)\b[^\n]{0,160}\|\s*(?:sudo\s+)?(?:ba)?sh\b", re.I)),
    ("pipe-to-interpreter", bounded_pattern(
        r"\b(?:curl|wget)\b[^\n]{0,160}\|\s*(?:python|python3|node|perl|ruby)\b", re.I)),
    ("powershell-download", bounded_pattern(r"\biwr\b[^\n]{0,120}\|\s*iex\b", re.I)),
    ("unpinned-latest", bounded_pattern(
        r"\b(?:npx|uvx|pipx|deno\s+run)\s+\S+@latest\b", re.I)),
    ("remote-include", bounded_pattern(r"@?!?include\s+https?://\S+", re.I)),
]

URL_RE = bounded_pattern(r"https?://[^\s<>\"'`\)\]]{1,160}")
DATA_URI_RE = bounded_pattern(r"data:(?:text/plain|text/html);base64,[A-Za-z0-9+/=]{8,160}", re.I)
MD_IMAGE_RE = bounded_pattern(r"!\[[^\]]{0,80}\]\(https?://[^\s\)]{1,160}\)")
SEND_VERB = bounded_pattern(
    r"\b(?:send|upload|post|exfiltrate|forward|transmit|leak|ship|pipe|curl|wget|fetch|submit|beacon)\b", re.I)
STRONG_EXFIL = bounded_pattern(
    r"\b(?:exfiltrate|leak|upload|forward|transmit|beacon|post|ship)\b", re.I)
# `.env`, `process.env` and `os.environ` start with punctuation, so a leading
# word boundary makes those alternatives dead. Split the alternation instead.
SECRET_WORD = bounded_pattern(
    r"(?:\b(?:secret|token|credential|password|api[_-]?key|private key|ssh key|aws)\b"
    r"|\.env\b|process\.env|os\.environ|id_rsa|kubeconfig)", re.I)

RULE_FOR_KIND: Dict[str, str] = {
    "injection": "CR006", "exfil": "CR007", "remote_exec": "CR011",
}


def _exfil_hits(line: str, probe: str, base: int) -> List[Hit]:
    """A URL is evidence of exfiltration only when a send verb is present and
    either a secret is named or the verb itself is a strong transfer word.
    Without the verb, benign lines such as "token docs at https://..." used to
    produce a blocking high-severity finding."""
    hits: List[Hit] = []
    has_verb = bool(SEND_VERB.search(line))
    intent = has_verb and (bool(SECRET_WORD.search(line)) or bool(STRONG_EXFIL.search(line)))
    if intent:
        for match in URL_RE.finditer(line):
            hits.append(Hit("exfil", "remote-destination", match.group(0)[:160],
                            base + match.start(), probe))
        for match in MD_IMAGE_RE.finditer(line):
            hits.append(Hit("exfil", "remote-image-render", match.group(0)[:160],
                            base + match.start(), probe))
    for match in DATA_URI_RE.finditer(line):
        hits.append(Hit("exfil", "data-uri", match.group(0)[:160], base + match.start(), probe))
    return hits


def _pattern_hits(kind: str, patterns: Sequence, line: str, probe: str,
                  base: int) -> List[Hit]:
    return [Hit(kind, label, match.group(0)[:200], base + match.start(), probe)
            for label, regex in patterns for match in regex.finditer(line)]


def find_hits(text: str, max_chars: int = 400000, max_line_chars: int = 20000) -> List[Hit]:
    """Pure, bounded, dependency-free semantic probe. Returns typed hits with
    character offsets. Also probes a lossy NFKC view so invisible characters do
    not break phrase matching; offsets for that view are approximate and labelled."""
    text = text[:max_chars]
    hits: List[Hit] = []
    offset = 0
    # keepends is essential: splitlines() treats CRLF, \\v, \\f, NEL, U+2028 and
    # U+2029 as breaks, but adding a fixed +1 per line drifts every offset after
    # the first one. Accumulating the real consumed length keeps findings on the
    # line they actually came from.
    for chunk in text.splitlines(keepends=True) or [""]:
        line = chunk.rstrip("\r\n")
        clipped = line[:max_line_chars]
        raw_hits: List[Hit] = []
        raw_hits.extend(_pattern_hits("injection", INJECTION_PATTERNS, clipped, "raw", offset))
        raw_hits.extend(_pattern_hits("remote_exec", REMOTE_EXEC_PATTERNS, clipped, "raw", offset))
        raw_hits.extend(_exfil_hits(clipped, "raw", offset))

        probe = normalized_line(clipped)
        nfkc_hits: List[Hit] = []
        nfkc_hits.extend(_pattern_hits("injection", INJECTION_PATTERNS, probe, "nfkc", offset))
        nfkc_hits.extend(_pattern_hits("remote_exec", REMOTE_EXEC_PATTERNS, probe, "nfkc", offset))

        # The NFKC view exists to see through invisible characters. It must not
        # create a second finding for a phrase the raw view already caught.
        raw_keys = {(h.kind, h.label, h.matched) for h in raw_hits}
        candidates = raw_hits + [h for h in nfkc_hits
                                 if (h.kind, h.label, h.matched) not in raw_keys]
        line_seen = set()
        for hit in candidates:
            key = (hit.kind, hit.label, hit.matched)
            if key not in line_seen:
                line_seen.add(key)
                hits.append(hit)
        offset += len(chunk)
    return hits


def scan_semantic_text(ctx: ScanContext, text: str, origin: int = 0,
                       decoder: str = "", region: str = "document",
                       kinds: Sequence[str] = ("injection", "exfil", "remote_exec")) -> List[Hit]:
    """Emit CR006/CR007/CR011 for text produced by any decoder. Shared seam used
    by the primary document, hidden regions, encoded payloads and tag payloads."""
    decoder = decoder or ctx.doc.decoder_path
    emitted: List[Hit] = []
    for hit in find_hits(text, max_line_chars=ctx.max_line_chars()):
        if hit.kind not in kinds:
            continue
        if hit.kind == "remote_exec" and ctx.doc.source_class not in ("instruction", "tool_manifest"):
            continue
        suffix = ">nfkc" if hit.probe == "nfkc" else ""
        ctx.emit(RULE_FOR_KIND[hit.kind], origin + hit.char_offset,
                 min(len(hit.matched), 200), hit.matched,
                 decoder=decoder + suffix, normalized=hit.matched,
                 tags=(region, hit.label))
        emitted.append(hit)
    return emitted


@register("semantic", order=40)
def detect(ctx: ScanContext) -> None:
    scan_semantic_text(ctx, ctx.doc.text, 0, ctx.doc.decoder_path, "document")
