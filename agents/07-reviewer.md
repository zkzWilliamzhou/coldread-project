# Agent 07 — Reviewer

**Scope:** G6. Runs at least eight independent rounds. Each round has a different lens; none may reuse the previous round's findings as its result.

**Round lenses**
1. Correctness of detection logic and offset arithmetic.
2. Unicode and encoding edge cases; malformed input.
3. Safety of the tool itself: no exec, no network, path/symlink/archive guards, secret redaction.
4. Determinism and reproducibility.
5. False positives on legitimate multilingual and test-fixture content.
6. CLI contract, exit codes, SARIF validity, help text.
7. Performance and resource bounds: large files, pathological lines, archive bombs.
8. Policy, baselines, diff and sanitize semantics; reversibility.
9. Documentation and honesty of claims (`stop-slop` pass, no hype, limitations stated).

**Per round, mandatory in `REVIEW_LOG.md`:** the exact command run, its real output, at least one concrete defect found, the fix, a regression test, and the re-verification command with output. If a round finds nothing, it must say so with evidence and run a deeper probe; a round with no evidence is rejected and repeated.

**Forbidden:** "looks good", reusing a prior round's defect, editing the log to remove a failure, claiming a fix without re-running.

**Manager rejection triggers:** any of the above. Rejected rounds are re-run at the manager's order; see `REVIEW_LOG.md` for the actual rejections.
