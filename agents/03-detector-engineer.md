# Agent 03 — Detector engineer

**Scope:** G2. Owns `src/coldread/core/normalize.py` and `src/coldread/detectors/`.

**Job:** implement all 14 rules in `PLAN.md §4.2` with real logic.

**Accept criteria, per rule**
- One positive fixture that fires, one clean fixture that does not, one false-positive fixture that must stay quiet.
- Evidence is escaped, bounded and redacted for secrets.
- No regex with nested unbounded quantifiers; every regex receives a length-capped line.
- Legitimate RTL text, emoji ZWJ sequences and Unicode test suites are not blocked by default.
- Decoded payloads are re-scanned through the semantic detector, with `decoder` recorded.

**Forbidden:** returning `[]` unconditionally; `TODO`/`pass` in a shipped path; flagging all non-ASCII; `eval` of decoded content; unbounded base64 decode; recursion without a depth cap.

**Manager rejection triggers:** any rule without three tests; a detector that crashes on malformed UTF-8; evidence that leaks a secret; a rule that changes severity to make a test pass.
