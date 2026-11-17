from __future__ import annotations

import io
import stat
import zipfile
from typing import List, Tuple

from .inventory import FileEntry
from .normalize import Fragment, decode_bytes, is_binary


def printable_strings(raw: bytes, min_len: int = 6, cap: int = 65536,
                      max_runs: int = 512) -> List[Tuple[int, str]]:
    """Bounded printable-ASCII run extractor. No decompression, no execution."""
    runs: List[Tuple[int, str]] = []
    start = -1
    buf: List[str] = []
    total = 0
    for i, byte in enumerate(raw[:cap + min_len + 1]):
        ok = 0x20 <= byte <= 0x7E or byte == 9
        if ok:
            if start < 0:
                start = i
            buf.append(chr(byte))
        else:
            if start >= 0 and len(buf) >= min_len:
                runs.append((start, "".join(buf)))
                total += len(buf)
                if total >= cap or len(runs) >= max_runs:
                    return runs
            start, buf = -1, []
    if start >= 0 and len(buf) >= min_len:
        runs.append((start, "".join(buf)))
    return runs


def _safe_member_name(name: str) -> bool:
    if not name or name.startswith("/") or name.startswith("\\"):
        return False
    normal = name.replace("\\", "/")
    parts = normal.split("/")
    return all(p not in ("..", "") for p in parts)


def zip_text_members(raw: bytes, policy: dict) -> Tuple[List[Tuple[str, str]], List[str]]:
    """Return ((member name, decoded text), notes). Strict expansion limits;
    never writes to disk, never follows member symlinks, never recurses."""
    cfg = policy["archive"]
    out: List[Tuple[str, str]] = []
    notes: List[str] = []
    if not cfg["enabled"] or cfg["max_members"] == 0:
        return out, notes
    try:
        with zipfile.ZipFile(io.BytesIO(raw), "r") as archive:
            infos = archive.infolist()[:cfg["max_members"]]
            total = 0
            for info in infos:
                name = info.filename
                if not _safe_member_name(name) or name.endswith("/"):
                    notes.append("zip member rejected: %s" % name[:64])
                    continue
                mode = (info.external_attr >> 16) & 0xFFFF
                if stat.S_ISLNK(mode):
                    notes.append("zip symlink rejected: %s" % name[:64])
                    continue
                if info.flag_bits & 0x1:
                    notes.append("encrypted zip member skipped: %s" % name[:64])
                    continue
                if info.file_size > cfg["max_member_bytes"]:
                    notes.append("zip member exceeds max_member_bytes: %s" % name[:64])
                    continue
                if total + info.file_size > cfg["max_total_uncompressed_bytes"]:
                    notes.append("zip expansion budget exhausted")
                    break
                try:
                    with archive.open(info, "r") as member:
                        data = member.read(cfg["max_member_bytes"] + 1)
                except (OSError, RuntimeError, zipfile.BadZipFile):
                    notes.append("zip member unreadable: %s" % name[:64])
                    continue
                if len(data) > cfg["max_member_bytes"]:
                    notes.append("zip member exceeded declared size: %s" % name[:64])
                    continue
                if is_binary(data):
                    continue
                text, _ = decode_bytes(data)
                out.append((name, text))
                total += len(data)
    except (zipfile.BadZipFile, OSError, ValueError):
        notes.append("not a readable zip archive")
    return out, notes


def build_fragments(entry: FileEntry, raw: bytes, policy: dict) -> Tuple[List[Fragment], List[str]]:
    text, encoding = decode_bytes(raw)
    notes: List[str] = []
    # Genuine UTF-16 text contains NUL bytes by design. The byte-level binary
    # heuristic must not discard a decoded text view that the agent will read.
    if is_binary(raw) and encoding != "utf-16":
        fragments = [Fragment("", "raw", 0, "binary-primary")]
        for offset, value in printable_strings(raw, cap=policy["max_base64_decode_bytes"]):
            fragments.append(Fragment(value, "raw>ascii-strings", offset, "binary-string"))
        notes.append("binary: printable string runs extracted, no full binary decoding")
    else:
        fragments = [Fragment(text, "raw>" + encoding, 0, "primary")]

    if entry.path.lower().endswith(".zip") or (raw[:4] == b"PK\x03\x04"):
        members, member_notes = zip_text_members(raw, policy)
        notes.extend(member_notes)
        for name, member_text in members:
            fragments.append(Fragment(member_text, "raw>zip:" + name, 0, "zip-member"))
    return fragments, notes
