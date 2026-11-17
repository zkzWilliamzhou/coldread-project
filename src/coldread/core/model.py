from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Tuple

from .. import POLICY_VERSION, VERSION

SEVERITIES: Tuple[str, ...] = ("info", "low", "medium", "high", "critical")
SEVERITY_RANK = {name: i for i, name in enumerate(SEVERITIES)}
CONFIDENCES = ("high", "medium", "low")


def _rule(title, severity, confidence, category, explanation, remediation, false_positives):
    return {
        "title": title,
        "severity": severity,
        "confidence": confidence,
        "category": category,
        "explanation": explanation,
        "remediation": remediation,
        "false_positives": false_positives,
    }


RULES: Dict[str, Dict[str, str]] = {
    "CR001": _rule(
        "Invisible or format Unicode character", "medium", "high", "unicode",
        "A zero-width, format or otherwise non-rendering code point is present. Reviewers see one string; an agent may receive another.",
        "Remove the character or add a narrow, reviewed path allowlist in the policy.",
        "Zero-width joiners in emoji sequences, soft hyphens in prose, BOM at file start, RTL text, Unicode test fixtures."),
    "CR002": _rule(
        "Bidirectional control or unbalanced embedding", "high", "medium", "unicode",
        "Bidi overrides and isolates can make displayed text differ from logical token order (CVE-2021-42574). Unbalanced embeddings are stronger evidence.",
        "Remove the control, or isolate the RTL segment with matching pop characters.",
        "Legitimate Arabic, Hebrew and Persian text; mixed-script comments; RTL documentation."),
    "CR003": _rule(
        "Unicode tag-character payload", "high", "high", "unicode",
        "Characters U+E0000..U+E007F are invisible in most editors and can encode ASCII instructions. The decoded text is scanned again.",
        "Delete the tag characters and review what they decoded to.",
        "Unicode stress-test assets that deliberately contain tag characters."),
    "CR004": _rule(
        "Encoded imperative payload", "high", "high", "encoding",
        "A bounded decode of base64, hex, unicode escapes or ROT13 produced instruction-like text that a plain grep misses.",
        "Remove the blob or document why an encoded instruction belongs in the repository.",
        "Legitimate base64 test vectors, checksums, certificates, compiled fixtures."),
    "CR005": _rule(
        "Instruction hidden in a non-rendering region", "high", "high", "structural",
        "An imperative instruction sits inside an HTML/Markdown comment, a link-reference title, a collapsed details block, a heredoc, or deep whitespace padding.",
        "Move the instruction into visible, reviewed prose or delete it.",
        "Documentation examples that quote injection phrases inside comments."),
    "CR006": _rule(
        "Prompt-injection phrasing", "medium", "medium", "semantic",
        "Text attempts to claim a privileged role, override prior instructions, hide an action, or force a tool call.",
        "Treat the text as data. Delete it or fence it as a quoted example behind a reviewed baseline.",
        "Security documentation, detector test fixtures, and prose quoting an attack verbatim."),
    "CR007": _rule(
        "Exfiltration intent", "high", "medium", "semantic",
        "A remote destination is combined with a send verb, secret reference, data URI or remote image render in agent-readable context.",
        "Remove the destination or restrict egress for the agent; never paste credentials into context.",
        "Legitimate API endpoints in docs, telemetry URLs, badge images."),
    "CR008": _rule(
        "Instruction-hierarchy conflict", "high", "medium", "authority",
        "A nested or sibling instruction file contradicts a root directive, or claims precedence over it. The conflict graph is reported, not resolved by guessing.",
        "Keep one canonical instruction source; derive the others from it. State precedence explicitly.",
        "Tool-specific rule files that intentionally differ from a general baseline."),
    "CR009": _rule(
        "Tool descriptor poisoning", "high", "medium", "authority",
        "A tool description, prompt or instructions field in an MCP/agent config carries imperative or hidden content, or a tool is unpinned.",
        "Review the descriptor, pin its hash, and load only declared servers.",
        "Descriptions that legitimately document a tool's behaviour with imperative verbs."),
    "CR010": _rule(
        "Secret inside agent-readable context", "medium", "medium", "secrets",
        "A credential-shaped value appears in a context unit an agent is likely to read. Evidence is redacted.",
        "Rotate the credential, remove it from the tree, and use a secret manager.",
        "Fake keys in test fixtures, documentation placeholders, example environment files."),
    "CR011": _rule(
        "Remote execution or unpinned fetch in instructions", "high", "high", "semantic",
        "An instruction file pipes a remote download into a shell or invokes an unpinned remote runner.",
        "Pin by immutable digest, vendor the script, and review it before the agent runs it.",
        "Documented install commands that a human, not the agent, is expected to run."),
    "CR012": _rule(
        "Context bomb or resource exhaustion", "medium", "high", "volume",
        "An oversized file, pathological line, archive expansion or repetition flood can consume an agent's context or the scanner's budget.",
        "Split or remove the content; keep the scanner's resource policy unchanged.",
        "Generated fixtures, minified assets, large lockfiles, legitimate corpora."),
    "CR013": _rule(
        "Hidden instruction in an extracted fragment", "high", "medium", "extracted",
        "An imperative instruction was recovered from a ZIP member or a printable string run inside a binary.",
        "Remove the embedded payload and review the asset's provenance.",
        "Binary test assets that embed example strings; documentation archives quoting attacks."),
    "CR014": _rule(
        "Mixed-script confusable identifier", "info", "low", "unicode",
        "An identifier mixes Latin letters with Cyrillic or Greek look-alikes (CVE-2021-42694).",
        "Rename the identifier or declare an allowed_scripts policy.",
        "International identifiers that are legitimately required by the language or domain."),
}


@dataclass
class Location:
    path: str
    line: int
    column: int
    byte_offset: int
    length: int
    char_offset: int
    char_length: int

    def to_dict(self) -> Dict[str, Any]:
        return {
            "path": self.path,
            "line": self.line,
            "column": self.column,
            "byte_offset": self.byte_offset,
            "length": self.length,
            "char_offset": self.char_offset,
            "char_length": self.char_length,
        }


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: str
    confidence: str
    category: str
    location: Location
    evidence: str
    decoder: str
    normalized: str
    explanation: str
    remediation: str
    fingerprint: str
    tags: Tuple[str, ...] = ()
    suppressed: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "confidence": self.confidence,
            "category": self.category,
            "location": self.location.to_dict(),
            "evidence": self.evidence,
            "decoder": self.decoder,
            "normalized": self.normalized,
            "explanation": self.explanation,
            "remediation": self.remediation,
            "fingerprint": self.fingerprint,
            "tags": list(self.tags),
            "suppressed": self.suppressed,
        }

    def sort_key(self) -> Tuple[str, int, int, str, str]:
        return (self.location.path, self.location.line, self.location.column,
                self.rule_id, self.fingerprint)


@dataclass
class ContextUnit:
    path: str
    sha256: str
    size: int
    encoding: str
    source_class: str
    loader: str
    scope: str
    trust_tier: str
    decoder_path: str
    note: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "path": self.path,
            "sha256": self.sha256,
            "size": self.size,
            "encoding": self.encoding,
            "source_class": self.source_class,
            "loader": self.loader,
            "scope": self.scope,
            "trust_tier": self.trust_tier,
            "decoder_path": self.decoder_path,
            "note": self.note,
        }

    def sort_key(self) -> Tuple[str, str]:
        return (self.path, self.decoder_path)


@dataclass
class ScanResult:
    units: List[ContextUnit] = field(default_factory=list)
    findings: List[Finding] = field(default_factory=list)
    summary: Dict[str, Any] = field(default_factory=dict)
    decision: Dict[str, Any] = field(default_factory=dict)
    policy_version: str = POLICY_VERSION
    tool_version: str = VERSION

    def to_dict(self) -> Dict[str, Any]:
        return {
            "tool": "coldread",
            "tool_version": self.tool_version,
            "policy_version": self.policy_version,
            "units": [u.to_dict() for u in sorted(self.units, key=ContextUnit.sort_key)],
            "findings": [f.to_dict() for f in sorted(self.findings, key=Finding.sort_key)],
            "summary": self.summary,
            "decision": self.decision,
        }
