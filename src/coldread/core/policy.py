from __future__ import annotations

import copy
import fnmatch
import json
import os
import re
from typing import Any, Dict, List

from .. import POLICY_VERSION
from .model import RULES, SEVERITIES

DEFAULT_POLICY: Dict[str, Any] = {
    "version": POLICY_VERSION,
    "profile": "default",
    "ignore_globs": [
        ".git/**", "node_modules/**", ".venv/**", "venv/**", "__pycache__/**",
        ".mypy_cache/**", ".pytest_cache/**", ".ruff_cache/**", "dist/**",
        "build/**", "*.pyc", "*.pyo", "*.min.js", "*.lock",
    ],
    "max_file_bytes": 2 * 1024 * 1024,
    "max_total_bytes": 64 * 1024 * 1024,
    "max_line_chars": 20000,
    "max_findings_per_file": 200,
    "max_base64_decode_bytes": 8192,
    "max_decode_passes": 2,
    "min_encoded_token_len": 24,
    "enabled_rules": sorted(RULES.keys()),
    "severity_overrides": {},
    "allow_paths": {},
    "thresholds": {"review": "medium", "block": "high"},
    "trusted_loaders": ["agents.md", "claude-code", "cursor", "codex", "gemini",
                        "copilot", "windsurf", "mcp", "generic"],
    "archive": {
        "enabled": True,
        "max_members": 256,
        "max_member_bytes": 1024 * 1024,
        "max_total_uncompressed_bytes": 4 * 1024 * 1024,
        "max_depth": 1,
    },
    "suppressions": [],
}


class PolicyError(ValueError):
    pass


def _deep_merge(base: Dict[str, Any], override: Dict[str, Any]) -> Dict[str, Any]:
    out = copy.deepcopy(base)
    for key, value in override.items():
        if key not in out:
            raise PolicyError("unknown policy key: %s" % key)
        if isinstance(out[key], dict) and isinstance(value, dict):
            out[key] = _deep_merge(out[key], value)
        else:
            out[key] = copy.deepcopy(value)
    return out


def _glob_to_regex(pattern: str) -> re.Pattern:
    """'**' crosses directories, '*' does not. Deterministic, no filesystem access."""
    parts = []
    i = 0
    while i < len(pattern):
        ch = pattern[i]
        if ch == "*" and i + 1 < len(pattern) and pattern[i + 1] == "*":
            parts.append(".*")
            i += 2
        elif ch == "*":
            parts.append("[^/]*")
            i += 1
        elif ch == "?":
            parts.append("[^/]")
            i += 1
        else:
            parts.append(re.escape(ch))
            i += 1
    return re.compile("^" + "".join(parts) + "$")


_GLOB_CACHE: Dict[str, re.Pattern] = {}


def match_glob(path: str, pattern: str) -> bool:
    # A pattern with no separator matches a basename at any depth, the way a
    # gitignore-style "*.pyc" does. A pattern with a separator is anchored to
    # the whole relative path, where "*" must NOT cross a directory boundary.
    if "/" not in pattern:
        return (fnmatch.fnmatchcase(os.path.basename(path), pattern)
                or fnmatch.fnmatchcase(path, pattern))
    regex = _GLOB_CACHE.get(pattern)
    if regex is None:
        regex = _glob_to_regex(pattern)
        _GLOB_CACHE[pattern] = regex
    return bool(regex.match(path))


def ignores(path: str, policy: Dict[str, Any]) -> bool:
    return any(match_glob(path, pat) for pat in policy["ignore_globs"])


def allowed_for(rule_id: str, path: str, policy: Dict[str, Any]) -> bool:
    patterns = policy.get("allow_paths", {}).get(rule_id, [])
    return any(match_glob(path, pat) for pat in patterns)


def severity_for(rule_id: str, policy: Dict[str, Any]) -> str:
    return policy.get("severity_overrides", {}).get(rule_id, RULES[rule_id]["severity"])


def rule_enabled(rule_id: str, policy: Dict[str, Any]) -> bool:
    return rule_id in policy["enabled_rules"]


def _validate(policy: Dict[str, Any]) -> None:
    if policy["version"] != POLICY_VERSION:
        raise PolicyError("policy version must be %r" % POLICY_VERSION)
    for key in ("review", "block"):
        if policy["thresholds"][key] not in SEVERITIES:
            raise PolicyError("threshold %s must be one of %s" % (key, SEVERITIES))
    for rid in policy["enabled_rules"]:
        if rid not in RULES:
            raise PolicyError("unknown rule id %s" % rid)
    for rid, sev in policy["severity_overrides"].items():
        if rid not in RULES or sev not in SEVERITIES:
            raise PolicyError("bad severity override %s=%s" % (rid, sev))
    for key in ("max_file_bytes", "max_total_bytes", "max_line_chars",
                "max_findings_per_file", "max_base64_decode_bytes",
                "max_decode_passes", "min_encoded_token_len"):
        if not isinstance(policy[key], int) or policy[key] < 1:
            raise PolicyError("policy %s must be a positive integer" % key)
    for item in policy["suppressions"]:
        if not isinstance(item, dict) or "fingerprint" not in item or "reason" not in item:
            raise PolicyError("each suppression needs fingerprint and reason")
    arch = policy["archive"]
    for key in ("max_members", "max_member_bytes", "max_total_uncompressed_bytes", "max_depth"):
        if not isinstance(arch[key], int) or arch[key] < 0:
            raise PolicyError("archive %s must be a non-negative integer" % key)


def default_policy() -> Dict[str, Any]:
    return copy.deepcopy(DEFAULT_POLICY)


def load_policy(path: str = "", baseline_path: str = "") -> Dict[str, Any]:
    policy = default_policy()
    if path:
        with open(path, "r", encoding="utf-8") as handle:
            override = json.load(handle)
        if not isinstance(override, dict):
            raise PolicyError("policy file must contain a JSON object")
        policy = _deep_merge(policy, override)
    if baseline_path:
        with open(baseline_path, "r", encoding="utf-8") as handle:
            baseline = json.load(handle)
        entries = baseline.get("suppressions", []) if isinstance(baseline, dict) else []
        if not isinstance(entries, list):
            raise PolicyError("baseline suppressions must be a list")
        policy["suppressions"] = list(policy["suppressions"]) + list(entries)
    _validate(policy)
    return policy


def suppression_set(policy: Dict[str, Any]) -> set:
    return {item["fingerprint"] for item in policy["suppressions"]}


def policy_path_example() -> str:
    return os.path.join(os.path.dirname(__file__), "..", "..", "..", "examples", "policy.json")
