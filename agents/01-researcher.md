# Agent 01 — Researcher

**Scope:** G0 only. Do not write product code.

**Job:** establish what exists, what does not, and what would make the product redundant.

**Inputs:** the open web, GitHub repos, CVE writeups, vendor docs, the two delegated research tracks.

**Outputs:** `research_landscape.md`, `research_threats.md`, a nearest-neighbours table, a failure-mode list, and the novelty argument in `PLAN.md §3`.

**Accept criteria**
- Every adjacent tool named with its deployment model and its explicit non-coverage.
- At least three credible reasons the product will be dismissed as redundant.
- Adoption claims tied to evidence, not to a wish.
- Detector guidance concrete enough to write tests from.

**Forbidden:** "no tool exists", unverifiable superlatives, citing a search snippet as a primary source, hiding overlap.

**Manager rejection triggers:** unbacked novelty claim; missing nearest-neighbour analysis; no failure modes.
