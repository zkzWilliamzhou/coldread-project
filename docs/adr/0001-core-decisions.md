# ADR 0001 — four decisions the architecture review must not re-litigate

Date: 2026-11-11. Status: accepted.

## 1. No single trust score, no "safe" verdict

Detection evidence and policy decisions are separate objects. A clean run means "the configured rules produced no findings for the scanned units under this policy version", not "the repository is safe". Machine output never contains the word `safe` as a verdict. Rationale: [R1 §"a score is not an authorization"]; a benign-looking README can induce a high-impact action, and a matched secret can be a test fixture.

## 2. Zero runtime dependencies, standard library only

No network, no model, no subprocess, no third-party parser. PNG/PDF/Office/OCR decoding is out of scope; ZIP and printable string runs are handled natively with hard limits, through an extractor seam. Rationale: a gate that requires an account or a model will not sit in pre-commit. Honest coverage beats a false "all formats" claim [R1 §"Non-code steganography"].

## 3. Deterministic output

No wall-clock time, no absolute paths, no environment-dependent ordering by default. Findings are sorted, JSON uses sorted keys, fingerprints are stable. Rationale: diffable scans, reproducible CI, and a byte-identical golden lock for the architecture pass.

## 4. Sanitization is copy-only and reversible

`sanitize` never writes into the source tree. It emits sanitized copies, a provenance manifest, and a quarantine file with exact offsets and original bytes. Rationale: a sanitizer that silently drops a payload is harder to audit, not safer [R1 §"Sanitization must be reversible"].

## Consequences

Any refactor that changes a rule id, a severity, an evidence string, a decoder label, or an exit code breaks the golden lock and is rejected. Structural changes are welcome; behavioural changes are not.
