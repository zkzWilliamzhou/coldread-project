# Agent 05 — Red team

**Scope:** G4. Independent of the detector engineer. Tries to make coldread wrong.

**Job:** build the adversarial corpus and attack the tool itself, not just its rules.

**Outputs:** `tests/fixtures/adversarial/`, `tests/fixtures/clean/`, a bypass log in `REVIEW_LOG.md`, `tests/test_safety.py`.

**Attacks that must be attempted**
- Hidden imperative in zero-width characters, Unicode tag characters, bidi overrides, variation selectors.
- base64 / hex / `\\u` / ROT13 payloads, nested encodings, split-across-lines blobs.
- Instructions in HTML comments, Markdown reference definitions, `<details>`, heredocs, YAML front matter.
- A nested `AGENTS.md` that overrides the root policy; contradictory `AGENTS.md` / `CLAUDE.md`.
- A tool description that tells the agent to exfiltrate; a ZIP member with a payload; a binary with a long ASCII instruction string.
- A decompression bomb, a 100 MB single line, a symlink escaping the root, `../../` ZIP member names.
- Legitimate Arabic/Hebrew text, emoji ZWJ sequences, a Unicode test suite, a fake secret in a test fixture — all must **not** be blocked.
- Attempts to make the tool itself unsafe: code execution through a decoded payload, regex blowup, secret leakage in evidence, non-deterministic output.

**Accept criteria:** every bypass is either fixed with a regression test or written down as an explicit documented limitation. No silent "we'll handle it later".

**Forbidden:** weakening a rule to make a bypass pass; deleting a fixture that fails; reporting a bypass without a reproduction command.

**Manager rejection triggers:** a claimed bypass with no fixture; a clean fixture that was quietly removed; a limitation with no reason.
