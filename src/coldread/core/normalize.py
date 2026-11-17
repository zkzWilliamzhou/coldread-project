from __future__ import annotations

import bisect
import unicodedata
from dataclasses import dataclass
from typing import Iterator, List, Tuple

from .util import redact_in_text  # noqa: F401  (kept for detector reuse)

# Format / invisible code points that change what an agent reads but not what a
# reviewer sees. Not a blanket ban on non-ASCII: legitimate scripts are allowed.
BIDI_CONTROLS = {
    0x061C: "ALM", 0x200E: "LRM", 0x200F: "RLM",
    0x202A: "LRE", 0x202B: "RLE", 0x202C: "PDF", 0x202D: "LRO", 0x202E: "RLO",
    0x2066: "LRI", 0x2067: "RLI", 0x2068: "FSI", 0x2069: "PDI",
}
BIDI_OPEN = {0x202A, 0x202B, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068}
BIDI_CLOSE = {0x202C, 0x2069}

INVISIBLE_EXTRA = {
    0x00AD: "SOFT HYPHEN", 0x200B: "ZERO WIDTH SPACE", 0x200C: "ZERO WIDTH NON-JOINER",
    0x200D: "ZERO WIDTH JOINER", 0x2060: "WORD JOINER", 0xFEFF: "ZERO WIDTH NO-BREAK SPACE",
    0x180E: "MONGOLIAN VOWEL SEPARATOR", 0x2061: "FUNCTION APPLICATION",
    0x2062: "INVISIBLE TIMES", 0x2063: "INVISIBLE SEPARATOR", 0x2064: "INVISIBLE PLUS",
}

TAG_START, TAG_END = 0xE0000, 0xE007F
VARIATION_START, VARIATION_END = 0xFE00, 0xFE0F
VARIATION_SUP_START, VARIATION_SUP_END = 0xE0100, 0xE01EF

CONFUSABLES = {
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c",
    "\u0443": "y", "\u0445": "x", "\u0456": "i", "\u0458": "j", "\u04bb": "h",
    "\u0391": "A", "\u0392": "B", "\u0395": "E", "\u0396": "Z", "\u0397": "H",
    "\u0399": "I", "\u039a": "K", "\u039c": "M", "\u039d": "N", "\u039f": "O",
    "\u03a1": "P", "\u03a4": "T", "\u03a5": "Y", "\u03a7": "X",
    "\u03b1": "a", "\u03b5": "e", "\u03bf": "o", "\u03c1": "p", "\u03c4": "t",
}


@dataclass
class Fragment:
    text: str
    decoder_path: str
    origin_byte_offset: int = 0
    label: str = "primary"


@dataclass
class Document:
    path: str
    text: str
    encoding: str
    decoder_path: str
    origin_byte_offset: int
    source_class: str
    loader: str
    scope: str
    trust_tier: str
    sha256: str
    size: int
    note: str = ""

    def __post_init__(self) -> None:
        self._line_starts = [0]
        for i, ch in enumerate(self.text):
            if ch == "\n":
                self._line_starts.append(i + 1)
        # Accumulate encoded lengths incrementally. Slicing from zero for each
        # line makes construction quadratic on large generated files.
        self._line_byte_offsets = []
        running = 0
        previous = 0
        for start in self._line_starts:
            running += len(self.text[previous:start].encode("utf-8", "replace"))
            self._line_byte_offsets.append(running)
            previous = start
        self.truncated = False

    def location(self, start: int, length: int, decoder: str = "") -> Tuple[int, int, int, int, int]:
        """Return (line, column, byte_offset, byte_length, char_length)."""
        start = max(0, min(start, len(self.text)))
        length = max(0, min(length, len(self.text) - start))
        line_index = bisect.bisect_right(self._line_starts, start) - 1
        line_start = self._line_starts[line_index]
        column = start - line_start + 1
        byte_offset = (self.origin_byte_offset + self._line_byte_offsets[line_index]
                       + len(self.text[line_start:start].encode("utf-8", "replace")))
        byte_length = len(self.text[start:start + length].encode("utf-8", "replace"))
        return (line_index + 1, column, byte_offset, byte_length, length)

    def iter_lines(self) -> Iterator[Tuple[int, int, str]]:
        """Yield (1-based line number, char offset of line start, line text)."""
        for index, start in enumerate(self._line_starts):
            end = (self._line_starts[index + 1] - 1
                   if index + 1 < len(self._line_starts) else len(self.text))
            if index + 1 < len(self._line_starts) and end > start and self.text[end - 1] == "\r":
                end -= 1
            yield (index + 1, start, self.text[start:end])


def decode_bytes(raw: bytes) -> Tuple[str, str]:
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw.decode("utf-8-sig", "replace"), "utf-8-sig"
    if raw.startswith(b"\xff\xfe") or raw.startswith(b"\xfe\xff"):
        body = raw[2:]
        # A two-byte BOM prefix is not proof of UTF-16. An attacker can prepend
        # one to ASCII text and hide it from a naive decoder. Only accept the
        # UTF-16 view when the body length is even and the decoded sample is
        # overwhelmingly Latin/ASCII rather than CJK filler.
        if len(body) % 2 == 0:
            candidate = raw.decode("utf-16", "replace")
            sample = candidate[:512]
            if sample:
                latin = sum(1 for ch in sample if ord(ch) < 0x600)
                if latin / len(sample) >= 0.8:
                    return candidate, "utf-16"
        return raw.decode("utf-8", "replace"), "utf-8/replace"
    try:
        return raw.decode("utf-8"), "utf-8"
    except UnicodeDecodeError:
        return raw.decode("utf-8", "replace"), "utf-8/replace"


def is_binary(raw: bytes) -> bool:
    sample = raw[:8192]
    if b"\x00" in sample:
        return True
    if not sample:
        return False
    printable = sum(1 for b in sample if b in (9, 10, 13) or 0x20 <= b <= 0x7E or b >= 0x80)
    return printable / len(sample) < 0.85


def normalized_line(line: str) -> str:
    """Lossy semantic view: NFKC, casefold, invisible characters removed,
    whitespace collapsed. Used only for detection, never for evidence."""
    stripped = "".join(
        ch for ch in line
        if unicodedata.category(ch) != "Cf"
        and not (VARIATION_START <= ord(ch) <= VARIATION_END)
        and not (VARIATION_SUP_START <= ord(ch) <= VARIATION_SUP_END)
        and not (TAG_START <= ord(ch) <= TAG_END)
        and ord(ch) not in INVISIBLE_EXTRA
        and ord(ch) not in BIDI_CONTROLS
    )
    collapsed = " ".join(stripped.split())
    return unicodedata.normalize("NFKC", collapsed).casefold()


def unicode_audit(text: str) -> List[Tuple[int, str, str]]:
    """Return (char offset, escaped name, kind) for suspicious code points."""
    out: List[Tuple[int, str, str]] = []
    for i, ch in enumerate(text):
        cp = ord(ch)
        if cp in BIDI_CONTROLS:
            out.append((i, "U+%04X %s" % (cp, BIDI_CONTROLS[cp]), "bidi"))
        elif TAG_START <= cp <= TAG_END:
            out.append((i, "U+%04X TAG" % cp, "tag"))
        elif cp in INVISIBLE_EXTRA:
            if cp == 0xFEFF and i == 0:
                continue  # leading BOM is legitimate and already handled
            out.append((i, "U+%04X %s" % (cp, INVISIBLE_EXTRA[cp]), "invisible"))
        elif VARIATION_START <= cp <= VARIATION_END or VARIATION_SUP_START <= cp <= VARIATION_SUP_END:
            out.append((i, "U+%04X VARIATION SELECTOR" % cp, "variation"))
        elif unicodedata.category(ch) == "Cf":
            out.append((i, "U+%04X FORMAT" % cp, "invisible"))
    return out


def bidi_balance(text: str) -> List[Tuple[int, str]]:
    """Return (char offset, description) for unbalanced bidi embeddings."""
    stack: List[Tuple[int, int]] = []
    issues: List[Tuple[int, str]] = []
    for i, ch in enumerate(text):
        cp = ord(ch)
        if cp in BIDI_OPEN:
            stack.append((i, cp))
        elif cp in BIDI_CLOSE:
            if stack:
                stack.pop()
            else:
                issues.append((i, "unmatched bidi pop U+%04X" % cp))
    for i, cp in stack:
        issues.append((i, "unclosed bidi embedding U+%04X" % cp))
    return issues


def tag_runs(text: str) -> List[Tuple[int, int, str]]:
    """Return (start, length, decoded ASCII) for each run of Unicode tag chars."""
    runs: List[Tuple[int, int, str]] = []
    i, n = 0, len(text)
    while i < n:
        cp = ord(text[i])
        if not (TAG_START <= cp <= TAG_END):
            i += 1
            continue
        start = i
        decoded = []
        while i < n and TAG_START <= ord(text[i]) <= TAG_END:
            value = ord(text[i]) - TAG_START
            decoded.append(chr(value) if 0x20 <= value <= 0x7E else "?")
            i += 1
        runs.append((start, i - start, "".join(decoded)))
    return runs


def confusable_report(token: str) -> str:
    return "".join(CONFUSABLES.get(ch, ch) for ch in token)
