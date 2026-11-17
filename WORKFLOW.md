# Workflow and agent organisation

The manager (me) owns the plan in `PLAN.md`. Eight specialist workstreams execute it. Each has a charter file in `agents/`. A workstream does not mark its own work done: the manager runs the verification command, reads the output, and either accepts or sends it back. "Agent reported success" is explicitly not evidence (`verification-before-completion` skill).

## The pipeline

```
G0  Research        -> landscape + threat reports, novelty argument, plan
G1  Architecture    -> module seams, data model, policy contract, ADRs
G2  Detection       -> 14 rules, normalizer, decoders, fixtures
G3  Platform        -> inventory, archive/binary adapter, CLI, reports, gate, sanitize, diff
G4  Red team        -> adversarial fixtures, fuzzing, safety invariants, bypass attempts
G5  QA              -> full test suite, golden behaviour lock, determinism checks
G6  Review x8+      -> independent rounds; any finding triggers a fix + re-verify
G7  Architecture    -> improve-codebase-architecture pass, behaviour lock must stay green
G8  Release         -> README, docs, CI, licensed vendored skills, final evidence pack
```

Gates are sequential. A failed gate blocks everything downstream. All workstreams work on the same tree, so there is no merge fiction and no handoff loss.

## The eight agents

| # | Role | Charter | Produces | Accept criteria |
|---|---|---|---|---|
| 01 | Researcher | `agents/01-researcher.md` | landscape + threat reports | Every overlap named; no unbacked novelty claim |
| 02 | Architect | `agents/02-architect.md` | data model, seams, ADRs, policy contract | No single trust score; decoder provenance on every finding |
| 03 | Detector engineer | `agents/03-detector-engineer.md` | 14 rules + normalizer | Each rule has a positive, a negative and a false-positive test |
| 04 | Platform engineer | `agents/04-platform-engineer.md` | inventory, CLI, reports, actions | Deterministic JSON; SARIF validates; `gate` exit codes exact |
| 05 | Red team | `agents/05-red-team.md` | adversarial corpus, bypass attempts | Every bypass either fixed or documented as an explicit limitation |
| 06 | QA | `agents/06-qa.md` | test suite + golden lock | Full suite green; two identical runs produce byte-identical output |
| 07 | Reviewer | `agents/07-reviewer.md` | 8+ review rounds | Each round has real command output and at least one concrete defect |
| 08 | Architecture refactorer | `agents/08-architecture-refactorer.md` | deepening refactor | Golden lock byte-identical; no public behaviour change |

## Manager rules (strict)

1. **Evidence or it did not happen.** Every completion claim must be preceded, in the same turn, by a fresh command whose output is read. No "should pass", no extrapolation from a previous run.
2. **Reject on sight:** stub code, `TODO` in a shipped path, a rule that always returns `[]`, a test that asserts only that a function was called, a detector that flags all non-ASCII text, any absolute path in output, any timestamp in default output, any `eval`/`exec`/`subprocess`/network call, silent content deletion, or a "safe" verdict.
3. **Rework loop:** rejected work goes back to the owning workstream with the exact failing command. It returns with the fix AND a regression test. No partial credit.
4. **No faked work.** If something cannot be done in this environment, it is written down as a limitation with the reason. No invented agent conversations, no invented test counts.
5. **Function freeze at G7.** The architecture pass may move code, deepen modules and add seams. It may not add, remove, reorder, reword, or re-severity any finding. `scripts/behavior_lock.py check` is the arbiter.
6. **One boss.** When two charters disagree, `PLAN.md` wins.

## Gate record

See `REVIEW_LOG.md` for the executed rounds, the defects found, the rejections, and the verification output of each pass.
