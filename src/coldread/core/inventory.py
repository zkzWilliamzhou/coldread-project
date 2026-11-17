from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Iterator

from .policy import ignores
from .util import is_within, posix_rel

INSTRUCTION_NAMES = {
    "agents.md": ("instruction", "agents.md"),
    "claude.md": ("instruction", "claude-code"),
    "gemini.md": ("instruction", "gemini"),
    "context.md": ("instruction", "generic"),
    "skill.md": ("instruction", "skills"),
    ".cursorrules": ("instruction", "cursor"),
    ".windsurfrules": ("instruction", "windsurf"),
    ".clinerules": ("instruction", "generic"),
    "copilot-instructions.md": ("instruction", "copilot"),
    ".aider.conf.md": ("instruction", "generic"),
}

TOOL_MANIFEST_NAMES = {
    ".mcp.json": ("tool_manifest", "mcp"),
    "mcp.json": ("tool_manifest", "mcp"),
    "mcp.yaml": ("tool_manifest", "mcp"),
    "mcp.yml": ("tool_manifest", "mcp"),
    "settings.json": ("tool_manifest", "claude-code"),  # only under .claude
}

DOC_EXT = {".md", ".markdown", ".rst", ".txt", ".adoc", ".html", ".htm", ".text"}
CODE_EXT = {
    ".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".go", ".rs", ".java",
    ".c", ".h", ".cc", ".cpp", ".hpp", ".rb", ".sh", ".bash", ".zsh", ".php",
    ".swift", ".kt", ".kts", ".scala", ".sql", ".css", ".scss", ".less", ".lua",
    ".pl", ".pm", ".ex", ".exs", ".hs", ".m", ".mm", ".vue", ".svelte", ".cs",
    ".fs", ".dart", ".groovy", ".gradle", ".tf", ".hcl", ".proto", ".graphql",
}
CONFIG_EXT = {".json", ".jsonc", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".env"}
ARCHIVE_EXT = {".zip"}


@dataclass
class FileEntry:
    path: str
    abspath: str
    size: int
    source_class: str
    loader: str
    scope: str
    trust_tier: str
    note: str = ""
    oversize: bool = False
    skipped: bool = False


def classify(rel: str) -> tuple:
    """Return (source_class, loader, trust_tier). Classification is data, not a
    claim about which instruction file an agent will actually load."""
    parts = rel.split("/")
    name = parts[-1]
    lower = name.lower()
    parent = parts[-2].lower() if len(parts) > 1 else ""
    scope_dir = "/".join(parts[:-1]) or "."

    if lower in INSTRUCTION_NAMES:
        source_class, loader = INSTRUCTION_NAMES[lower]
        return source_class, loader, ("nested-policy" if scope_dir != "." else "policy")
    if lower.startswith("agents.") and lower.endswith(".md"):
        return "instruction", "agents.md", ("nested-policy" if scope_dir != "." else "policy")
    if parent in (".cursor",) and lower.endswith((".mdc", ".md")) and "rules" in parts:
        return "instruction", "cursor", ("nested-policy" if scope_dir != "." else "policy")
    if parent == "rules" and lower.endswith(".mdc"):
        return "instruction", "cursor", "nested-policy"
    if lower in TOOL_MANIFEST_NAMES:
        if lower == "settings.json" and parent != ".claude":
            pass
        else:
            return TOOL_MANIFEST_NAMES[lower][0], TOOL_MANIFEST_NAMES[lower][1], "tool-metadata"
    if lower.startswith(".mcp") or lower.startswith("mcp."):
        return "tool_manifest", "mcp", "tool-metadata"
    if lower.endswith(".zip"):
        return "archive", "", "content"
    ext = os.path.splitext(lower)[1]
    if ext in DOC_EXT:
        return "doc", "", "content"
    if ext in CODE_EXT:
        return "code", "", "content"
    if ext in CONFIG_EXT or lower.startswith(".env"):
        return "config", "", "content"
    return "binary", "", "content"


def collect(root: str, policy: dict) -> Iterator[FileEntry]:
    root = os.path.abspath(root)
    total = 0
    max_bytes = policy["max_file_bytes"]
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        kept = []
        for d in sorted(dirnames):
            full_dir = os.path.join(dirpath, d)
            rel_dir = posix_rel(root, full_dir) + "/"
            if os.path.islink(full_dir):
                yield FileEntry(rel_dir, full_dir, 0, "binary", "",
                                posix_rel(root, dirpath), "content",
                                note="symlink skipped (directory)", skipped=True)
                continue
            if ignores(rel_dir, policy):
                continue
            kept.append(d)
        dirnames[:] = kept
        for filename in sorted(filenames):
            full = os.path.join(dirpath, filename)
            rel = posix_rel(root, full)
            if ignores(rel, policy) or rel.startswith(".git/"):
                continue
            if os.path.islink(full):
                yield FileEntry(rel, full, 0, "binary", "", posix_rel(root, dirpath),
                                "content", note="symlink skipped", skipped=True)
                continue
            if not is_within(root, full):
                yield FileEntry(rel, full, 0, "binary", "", posix_rel(root, dirpath),
                                "content", note="path escapes root", skipped=True)
                continue
            try:
                size = os.path.getsize(full)
            except OSError:
                continue
            source_class, loader, trust_tier = classify(rel)
            scope = posix_rel(root, dirpath)
            if size > max_bytes:
                yield FileEntry(rel, full, size, source_class, loader, scope, trust_tier,
                                note="oversize: %d bytes exceeds policy max_file_bytes" % size,
                                oversize=True)
                continue
            if total + size > policy["max_total_bytes"]:
                yield FileEntry(rel, full, size, source_class, loader, scope, trust_tier,
                                note="total byte budget exhausted", skipped=True)
                continue
            total += size
            yield FileEntry(rel, full, size, source_class, loader, scope, trust_tier)


def read_bounded(entry: FileEntry, policy: dict) -> bytes:
    """Read at most a bounded prefix. Never reads an oversized file in full.

    Re-checks at read time: a file inventoried as regular can be replaced with a
    symlink before the read. O_NOFOLLOW refuses that substitution outright.
    """
    if entry.skipped:
        return b""
    if os.path.islink(entry.abspath):
        return b""
    cap = min(entry.size, policy["max_file_bytes"])
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(entry.abspath, flags)
    except OSError:
        return b""
    try:
        with os.fdopen(fd, "rb") as handle:
            return handle.read(cap)
    except OSError:
        return b""
