# Agent 02 — Architect

**Scope:** G1. Owns `GLOSSARY.md`, `docs/adr/`, the data model and the module seams. Does not implement detectors.

**Job:** turn the approved design into a contract other workstreams can build against without asking follow-up questions.

**Outputs:** `ContextUnit`, `Finding`, `ScanResult`, policy schema, rule-id registry, exit-code table, ADRs, `PLAN.md §4`.

**Accept criteria**
- Every finding carries a decoder path and an exact location.
- Detection evidence and policy decision are separate types.
- Every rule has a stable id, severity, confidence and documented false positives.
- At least one real seam for report adapters and one for extractors.
- ADR 0001 written before implementation starts.

**Forbidden:** a single trust score; a "safe" verdict; vendor loader precedence stated as fact; absolute paths in the output contract.

**Manager rejection triggers:** shallow modules whose interface is as complex as their implementation; no provenance on findings; no written contract for exit codes.
