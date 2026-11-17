# GLOSSARY.md

Domain language for coldread. The architecture review (`improve-codebase-architecture`) uses these names for the domain and the `codebase-design` vocabulary — **module, interface, depth, seam, adapter, leverage, locality** — for the structure.

| Term | Meaning |
|---|---|
| **Context unit** | The unit of trust. A path plus one decoder path (raw, UTF-8, NFKC, tag-decoded, base64-decoded, ZIP member, binary string run). Carries hash, size, encoding, source class, loader, scope and trust tier. |
| **Decoder path** | The ordered list of transformations that produced a piece of text. Recorded on every finding so a reviewer can reproduce it. |
| **Instruction source** | A file an agent may load as policy: `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.cursor/rules/**`, `.cursorrules`, `.github/copilot-instructions.md`, `.windsurfrules`, `.mcp.json`, `SKILL.md`, `CONTEXT.md`. |
| **Loader** | The agent identity that would read an instruction source. Treated as untrusted data, versioned in the policy, never hard-coded as fact. |
| **Authority** | Which instruction source wins for a given path. Nested sources can override root sources; coldread reports the conflict graph rather than guessing intent. |
| **Evidence span** | The exact byte/character range behind a finding, escaped and bounded. Secrets are redacted. |
| **Finding** | Typed detection evidence. Has a stable rule id, severity, confidence, location, decoder path, explanation, remediation and fingerprint. It is **not** a verdict. |
| **Policy decision** | `allow / review / block` produced from findings plus a versioned policy. Separate from detection evidence by design. |
| **Fingerprint** | Stable hash of rule id + path + normalized evidence + decoder + span. Used for baselines and deduplication. |
| **Baseline** | A reviewed set of suppressed fingerprints with a reason. Suppression never hides the underlying finding from JSON/SARIF; it only changes the decision. |
| **Quarantine** | The reversible record of what `sanitize` replaced: original hash, exact offsets, original bytes as escaped text, and the marker inserted. The original tree is never modified. |
| **Sanitized bundle** | Copy-only output: `sanitized/` files plus `manifest.json` (provenance) and `quarantine.json` (offsets). |
| **Trust diff** | Comparison of two scan results: added/removed/changed context units and findings, authority changes, and newly introduced encoded payloads. |
| **Seam** | A place where one module can be replaced without touching its callers: report adapters, extractors, detectors, policy. |
| **Adapter** | A thin implementation behind a seam. One adapter is a hypothetical seam; two make it real. |
| **Depth / leverage / locality** | Architecture terms: a deep module hides complexity behind a small interface; leverage is how much behaviour one call buys; locality is how close related behaviour sits to where bugs actually occur. |
