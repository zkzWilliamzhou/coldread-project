from __future__ import annotations

import argparse
import json
import os
import sys
from typing import List, Optional

from . import VERSION, POLICY_VERSION
from .actions.baseline import write_baseline
from .actions.diff import diff
from .actions.gate import evaluate
from .actions.sanitize import sanitize_tree
from .core.model import RULES, SEVERITIES
from .core.policy import load_policy
from .core.scan import scan_tree
from .report import FORMATS, render as render_report

EXIT_ERROR = 3
DESCRIPTION = """coldread - a deterministic pre-flight trust gate for AI coding agents.

It inventories every context unit an agent may read, renders hidden and decoded
content with provenance, resolves instruction-file conflicts, and binds the
result to a versioned policy decision. It never claims a repository is safe.

Exit codes for `gate`: 0 allow, 1 review, 2 block, 3 tool error.
Other commands return 0 on success and 3 on error.
"""


def _add_common(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("path", nargs="?", default=".", help="repository root (default: .)")
    parser.add_argument("--policy", default="", help="JSON policy file overriding defaults")
    parser.add_argument("--baseline", default="", help="reviewed suppression file")
    parser.add_argument("--max-bytes", type=int, default=0,
                        help="override max_file_bytes for this run")
    parser.add_argument("--no-archive", action="store_true",
                        help="disable ZIP member extraction")
    parser.add_argument("--profile", default="", help="label for this run's policy profile")


def _policy_for(args) -> dict:
    policy = load_policy(args.policy, getattr(args, "baseline", ""))
    if getattr(args, "max_bytes", 0):
        policy["max_file_bytes"] = args.max_bytes
    if getattr(args, "no_archive", False):
        policy["archive"]["enabled"] = False
    if getattr(args, "profile", ""):
        policy["profile"] = args.profile
    return policy


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="coldread", description=DESCRIPTION,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--version", action="version",
                        version="coldread %s (policy %s)" % (VERSION, POLICY_VERSION))
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="inventory, detect and report")
    _add_common(scan)
    scan.add_argument("--format", choices=FORMATS, default="text")
    scan.add_argument("--out", default="", help="write report to this file instead of stdout")

    gate = sub.add_parser("gate", help="CI decision with exact exit codes")
    _add_common(gate)
    gate.add_argument("--fail-on", choices=SEVERITIES, default="",
                      help="override the block threshold for this run")
    gate.add_argument("--out", default="", help="also write the JSON scan to this file")

    sanitize = sub.add_parser("sanitize", help="build a reversible sanitized context bundle")
    _add_common(sanitize)
    sanitize.add_argument("--out", required=True,
                          help="output directory, must be outside the scanned tree")

    diff_cmd = sub.add_parser("diff", help="compare two coldread JSON documents")
    diff_cmd.add_argument("old")
    diff_cmd.add_argument("new")
    diff_cmd.add_argument("--format", choices=("text", "json"), default="text")

    baseline = sub.add_parser("baseline", help="write a reviewed suppression file")
    _add_common(baseline)
    baseline.add_argument("--out", required=True)
    baseline.add_argument("--reason", default="accepted in review")

    rules = sub.add_parser("rules", help="list every rule and its default severity")
    rules.add_argument("--format", choices=("text", "json"), default="text")

    explain = sub.add_parser("explain", help="show one rule's heuristic and false positives")
    explain.add_argument("rule_id")

    return parser


def _write(text: str, out: str) -> None:
    if out:
        with open(out, "w", encoding="utf-8") as handle:
            handle.write(text)
    else:
        sys.stdout.write(text)


def _cmd_scan(args) -> int:
    result = scan_tree(args.path, policy=_policy_for(args))
    _write(render_report(result, args.format), args.out)
    return 0


def _cmd_gate(args) -> int:
    policy = _policy_for(args)
    result = scan_tree(args.path, policy=policy)
    result.decision = evaluate(result, policy, args.fail_on)
    _write(render_report(result, "text"), "")
    if args.out:
        _write(render_report(result, "json"), args.out)
    return int(result.decision["exit_code"])


def _cmd_sanitize(args) -> int:
    outcome = sanitize_tree(args.path, args.out, _policy_for(args))
    sys.stdout.write(json.dumps(outcome, sort_keys=True, ensure_ascii=False, indent=2) + "\n")
    return 0


def _cmd_diff(args) -> int:
    with open(args.old, "r", encoding="utf-8") as handle:
        old = json.load(handle)
    with open(args.new, "r", encoding="utf-8") as handle:
        new = json.load(handle)
    result = diff(old, new)
    if args.format == "json":
        sys.stdout.write(json.dumps(result, sort_keys=True, ensure_ascii=False, indent=2) + "\n")
    else:
        sys.stdout.write("decision: %s -> %s\n" % (result["decision"]["from"],
                                                  result["decision"]["to"]))
        sys.stdout.write("findings added: %d  removed: %d\n" %
                         (result["findings_added"], result["findings_removed"]))
        for label in ("context_units_added", "context_units_removed", "context_units_changed"):
            sys.stdout.write("%s: %d\n" % (label, len(result[label])))
            for item in result[label][:20]:
                sys.stdout.write("  " + item + "\n")
        if result["new_authority_conflicts"]:
            sys.stdout.write("new authority conflicts: %s\n" %
                             ", ".join(result["new_authority_conflicts"]))
        sys.stdout.write(result["note"] + "\n")
    return 0


def _cmd_baseline(args) -> int:
    outcome = write_baseline(args.path, args.out, _policy_for(args), args.reason)
    sys.stdout.write(json.dumps(outcome, sort_keys=True, ensure_ascii=False, indent=2) + "\n")
    return 0


def _cmd_rules(args) -> int:
    if args.format == "json":
        sys.stdout.write(json.dumps(RULES, sort_keys=True, ensure_ascii=False, indent=2) + "\n")
    else:
        for rule_id in sorted(RULES):
            meta = RULES[rule_id]
            sys.stdout.write("%s  %-8s  %-8s  %s\n" %
                             (rule_id, meta["severity"], meta["confidence"], meta["title"]))
    return 0


def _cmd_explain(args) -> int:
    rule_id = args.rule_id.upper()
    if rule_id not in RULES:
        sys.stderr.write("unknown rule %s; run `coldread rules`\n" % rule_id)
        return EXIT_ERROR
    meta = RULES[rule_id]
    sys.stdout.write("%s - %s\n" % (rule_id, meta["title"]))
    for key in ("severity", "confidence", "category", "explanation",
                "remediation", "false_positives"):
        sys.stdout.write("%s: %s\n" % (key, meta[key]))
    sys.stdout.write("Detection is deterministic and heuristic. A finding is evidence, "
                     "not a verdict.\n")
    return 0


HANDLERS = {
    "scan": _cmd_scan, "gate": _cmd_gate, "sanitize": _cmd_sanitize,
    "diff": _cmd_diff, "baseline": _cmd_baseline, "rules": _cmd_rules,
    "explain": _cmd_explain,
}


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        # argparse errors exit 2, which is the documented `gate` blocking code.
        # A malformed command line is a tool error, not a policy decision.
        return 0 if exc.code in (None, 0) else EXIT_ERROR
    try:
        return HANDLERS[args.command](args)
    except (OSError, ValueError, json.JSONDecodeError, NotADirectoryError) as exc:
        sys.stderr.write("coldread error: %s\n" % exc)
        return EXIT_ERROR
