# Agent 08 — Architecture refactorer

**Scope:** G7. Uses the vendored `improve-codebase-architecture` and `codebase-design` skills.

**Job:** deepen shallow modules. Structure only.

**Method**
1. Explore: find recent hot spots, read `GLOSSARY.md` and `docs/adr/` first. Apply the deletion test to anything shallow.
2. Present candidates with problem, solution, benefits in terms of locality and leverage, and a before/after picture.
3. Grill the decision tree: constraints, what sits behind the seam, which tests survive.
4. Refactor. Do not propose or change interfaces that alter output.

**Hard constraint — function freeze:** no rule id, severity, confidence, evidence string, decoder label, fingerprint, sort order, exit code, command name or output field may change. The golden lock (`scripts/behavior_lock.py check`) must remain byte-identical. A refactor that needs the lock regenerated is rejected outright.

**Accept criteria**
- At least one shallow module deepened with a smaller interface and more behaviour behind it.
- At least one real seam with two adapters behind it.
- Full suite green, golden lock green, determinism test green.
- `REVIEW_LOG.md` records the before/after structure and the verification output.

**Forbidden:** regenerating the golden file; changing a public behaviour to make a refactor easier; adding a dependency; renaming a rule.

**Manager rejection triggers:** any change in canonical output; a refactor that only moves files without deepening an interface; a "completed" claim without lock output.
