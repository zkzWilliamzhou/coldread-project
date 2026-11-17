from __future__ import annotations


def render(result) -> str:
    out = []
    summary = result.summary
    decision = result.decision
    out.append("coldread %s  |  policy %s  |  profile %s"
               % (result.tool_version, result.policy_version, summary.get("policy_profile", "default")))
    out.append("decision: %s (exit %s)" % (decision.get("status", "allow"),
                                           decision.get("exit_code", 0)))
    for reason in decision.get("reasons", []):
        out.append("  - " + reason)
    out.append("")
    out.append("files seen: %d  context units: %d  bytes read: %d  findings: %d  suppressed: %d"
               % (summary.get("files_seen", 0), summary.get("context_units", 0),
                  summary.get("bytes_read", 0), summary.get("findings_total", 0),
                  summary.get("suppressed", 0)))
    counts = summary.get("by_severity", {})
    out.append("by severity: " + "  ".join("%s=%d" % (k, counts.get(k, 0))
                                           for k in ("critical", "high", "medium", "low", "info")))
    out.append("")

    findings = sorted(result.findings, key=lambda f: f.sort_key())
    if not findings:
        out.append("No findings from the configured rules. This is not a safety guarantee.")
    else:
        for finding in findings:
            loc = finding.location
            marker = " [suppressed]" if finding.suppressed else ""
            out.append("%s  %s  %s:%d:%d%s"
                       % (finding.severity.upper().ljust(8), finding.rule_id,
                          loc.path, loc.line, loc.column, marker))
            out.append("    %s" % finding.title)
            out.append("    evidence: %s" % finding.evidence)
            out.append("    decoder : %s" % finding.decoder)
            out.append("    fix     : %s" % finding.remediation)
            out.append("")
    for entry in summary.get("skipped", [])[:10]:
        out.append("skipped: " + entry)
    for entry in summary.get("truncated_files", [])[:10]:
        out.append("truncated (finding cap): " + entry)
    for note in summary.get("limitations", []):
        out.append("limit: " + note)
    return "\n".join(out) + "\n"
