# coldread — design plan

Status: **approved by the manager (me) after a full grilling pass, 2026-11-11**.
This document is the written design required by the vendored `brainstorming` skill. The user opted out of an interactive interview ("grilling yourself"), so the decision tree is worked out here in public, with the answers I committed to and the reasons.

---

## 0. The one-sentence version

**coldread is a deterministic, offline, zero-runtime-dependency pre-flight trust gate that treats an entire repository as an AI coding agent's prompt.** It inventories every context unit an agent may read, renders what is hidden, resolves instruction-file authority, records provenance, emits SARIF/JSON, and produces a reversible sanitized context bundle. It never claims a repository is safe.

Tagline: *See what your agent is about to be told.*

---

## 1. Self-grilling: the design tree

The `grilling` skill says: map decisions as a tree, work the frontier in rounds, ask the whole frontier at once with a recommended answer, and do not act until the frontier is empty. I ran three rounds. Facts came from the two research reports in `/data/workspace/` and from the tool landscape; decisions were mine to make.

### Round 1 — frontier: what are we even building?

**Q1 — What is the actual user pain, not the buzzword?**
➡️ Recommended: a developer cannot answer "what exactly will my agent believe when I point it at this checkout?" Reviewers see rendered Markdown; agents see bytes, decodings, nested rule files, tool descriptions and binary string runs. A PR can change the agent's effective policy without changing any visible sentence.
**Committed.** This is the pain. It is a *review decision* problem, not a detection-accuracy problem.

**Q2 — Is "a tool that gets 105k stars" an engineering requirement?**
➡️ Recommended: no. Stars are an outcome of repeat utility, low install friction and ecosystem fit, not a property of code. Treat it as an adoption thesis with honest caveats.
**Committed.** Research on >100k-star repos: the commonality is low-cost repeat value and one-line setup, not novelty [R1 §"The star-count evidence"]. I will build for that shape and state plainly that no one can guarantee a star count.

**Q3 — "A function that does not exist in the world already" — can that be proven?**
➡️ Recommended: no, and claiming it would be dishonest. Reframe: no *single* tool covers this integrated workflow; name the nearest neighbours and the exact seams.
**Committed.** See §3. Absolute novelty is unverifiable; overlap is the strongest objection in the landscape report [R1 §"A new tool is more likely to fail"].

**Q4 — Why now, and who is the first user?**
➡️ Recommended: 2026 incidents made repository metadata a live injection path ("Clinejection", "Comment and Control", ToxicSkills audit: 36.82% of 3,984 scanned skills had security flaws) [R2][R3]. First user: a maintainer adding an agent to CI or a team reviewing an unfamiliar PR.
**Committed.** The first-run experience is one command in a checkout, no account, no cloud.

**Q5 — What would make this a failure even if it technically works?**
➡️ Recommended: noisy defaults that get the tool disabled; a single "trust score" that people misread as authorization; silently dropping content during sanitization; hard-coding agent loader precedence that vendors change.
**Committed.** These become anti-goals (§5) and explicit tests.

### Round 2 — frontier unblocked by Round 1: shape, boundary, medium

**Q6 — Detector, proxy, or control plane?**
➡️ Recommended: control plane. A detector competes with LLM Guard / Prompt Guard / Vigil on classifier accuracy and loses on redundancy [R1 §"The tools do not form one category"]. A proxy competes with mcp-scan and only sees live traffic. The gap is *evidence + authority + provenance + decision* at the repository boundary.
**Committed.**

**Q7 — Must it be deterministic and offline?**
➡️ Recommended: yes. If a security gate needs a model, a network call, or an account, it will not sit in pre-commit. Determinism makes findings diffable, baselines possible, and CI results reproducible.
**Committed.** Zero runtime dependencies, standard library only, no network, no subprocess on scanned content.

**Q8 — What is the unit of trust: a file, a line, or a context unit?**
➡️ Recommended: a **context unit** — a path plus its decoder path (raw bytes / UTF-8 / NFKC / tag-decoded / base64-decoded / extracted-from-zip / ASCII strings from binary), with a hash, loader identity, scope and trust tier. Findings must map back to byte offsets and the decoder that produced them [R1 §"The real gap"] [R2 §1].
**Committed.** Without this mapping a reviewer cannot tell a payload from a quoted example in a security document.

**Q9 — Do we emit a "safe" verdict?**
➡️ Recommended: never. Separate detection evidence from the policy decision; expose every heuristic; state explicitly that a clean run is not proof of safety [R1 §"a score is not an authorization"].
**Committed.** Output is `allow / review / block` from an explicit, versioned, user-editable policy, plus reasons. No 0–100 score. No "safe" word in machine output.

**Q10 — How far do we go on binary/document parsing?**
➡️ Recommended: bounded and honest. Standard library handles UTF-8/UTF-16, ZIP members, and printable string runs in binaries. Do not claim PDF/Office/OCR/steganography coverage; document the boundary and provide an adapter seam for external extractors [R1 §"Non-code steganography"].
**Committed.** Zero-dependency honesty beats a false "all formats" claim.

**Q11 — Language and distribution?**
➡️ Recommended: Python 3.8+, stdlib only, `python -m coldread`, installable via `pip install -e .` but usable with no install at all. One file, one command, SARIF for GitHub code scanning.
**Committed.** Python here is 3.10, so no `tomllib`; policy files are JSON.

### Round 3 — frontier unblocked by Round 2: scope, verification, organisation

**Q12 — Which detectors, and how do we keep false positives low?**
➡️ Recommended: 14 typed rules with stable IDs, confidence, false-positive notes, per-rule enable switches, path allowlists, severity overrides and a reviewed baseline. Low-noise defaults: information-only for legitimate multilingual/emoji cases; block only on structural authority attacks and hidden imperatives.
**Committed.** §4 lists them.

**Q13 — What does "done" mean, and who checks?**
➡️ Recommended: eight independent review agents with rejection power, at least eight review rounds with real evidence, a golden behaviour lock, and an architecture pass that must not change one byte of output.
**Committed.** See `WORKFLOW.md` and `REVIEW_LOG.md`. The manager rejects any workstream that reports success without fresh command output.

**Q14 — What is the smallest set of scenarios that proves it is not redundant?**
➡️ Recommended: the eight scenarios named in [R1 §"The credible test"]: contradictory README policy, conflicting AGENTS.md/CLAUDE.md, hidden Unicode instruction, exfiltrating tool description, legitimate multilingual file, fake secret in a test fixture, extractable text in a binary/ZIP, and a changed trusted baseline.
**Committed.** These are literal test fixtures.

**Frontier empty.** No open branch remains. Design approved; implementation may start.

---

## 2. Approaches considered (required by `brainstorming`)

| # | Approach | What it trades off | Verdict |
|---|---|---|---|
| A | Another prompt-injection classifier (regex/YARA/embedding) for strings | Fast to build; directly competes with LLM Guard, Prompt Guard, Vigil, garak. Answers "is this string malicious", not "what will the agent believe". Probabilistic, high false-positive burden. | **Rejected.** Redundant by construction [R1 §"Overlap is the first and strongest objection"]. |
| B | MCP runtime proxy / tool-call interceptor | Real protection at the tool layer; sees live traffic. Requires a persistent process, only observes one protocol, and mcp-scan already owns the space [R1 §"MCP scanning"]. | **Rejected.** Wrong boundary, high operating cost. |
| C | **Repository-context control plane** (chosen) | Offline, deterministic, diffable, sits in pre-commit/CI. Does not stop a runtime attack and does not replace least privilege or sandboxing. Narrower claim, broader workflow. | **Chosen.** Owns the review decision, not the classifier. |
| D | IDE extension / dashboard | Great visuals, immediate feedback. Fragmented across editors, no CI story, no machine-readable gate. | **Rejected.** Adoption ceiling too low; no output API for other tools. |

**Why C and not "C plus a classifier":** adding a classifier reintroduces A's redundancy and non-determinism. Coldread exposes an adapter seam so teams can feed external scanner results into the same finding model, without shipping a model.

---

## 3. The novelty claim, stated honestly

**Claim:** no single existing tool turns a repository into an auditable set of context units, resolves instruction-file authority, renders hidden/decoded content with provenance, emits a reversible sanitized bundle, and binds the result to a versioned CI policy decision.

**Nearest neighbours (and the seam each leaves):**

| Tool family | Covers | Does not cover |
|---|---|---|
| LLM Guard, Prompt Guard, Vigil, Rebuff, garak | Prompt/response text, model behaviour, red-team probes | Repository-wide inventory, instruction precedence, provenance, sanitized bundle, trust diff [R1] |
| Trojan Source / bidi detectors | Invisible Unicode, bidi controls, homoglyphs | Semantic authority, rule conflicts, tool metadata, encoded payloads, CI decision [R1] |
| mcp-scan | MCP configs, tool poisoning, tool pinning, runtime proxy | Everything outside MCP; static mode is on-demand only [R1] |
| AGENTS.md / CLAUDE.md validators | File presence and format | Which loader actually wins, nested overrides, hidden bytes, encoded payloads [R1] |
| gitleaks / TruffleHog / GitHub secret scanning | Secret patterns at high recall | Whether a matched secret is in a context unit an agent will read, or is a test fixture [R1] |
| SARIF upload actions | Reporting and deduplication | Detection of any kind [R1] |

**What would kill this:** if a maintainer can get the same answer from `grep` plus a code review in less time, coldread is redundant [R1 §"The credible test"]. The product therefore optimises *decision cost*, not block count.

**What coldread does not claim:** it does not neutralise prompt injection, does not prove a repository is safe, does not replace sandboxing/least privilege, does not parse every binary format, and does not infer author intent.

---

## 4. Product specification

### 4.1 Commands

| Command | Purpose |
|---|---|
| `coldread scan [PATH]` | Inventory + detect + report. `--format text\|json\|sarif`, `--out`, `--policy`, `--baseline`, `--profile`, `--max-bytes`, `--no-archive`. |
| `coldread gate [PATH]` | CI decision. Exit `0` allow, `1` review, `2` block, `3` tool error. |
| `coldread sanitize PATH --out DIR` | Reversible bundle: `sanitized/` copies, `quarantine.json` with exact byte offsets, `manifest.json` with hashes and decoder paths. Never modifies the original. |
| `coldread diff OLD.json NEW.json` | Added/removed/changed findings and context units; authority changes; new encoded payloads. |
| `coldread baseline PATH --out FILE` | Reviewed suppression set with reason and fingerprint. |
| `coldread rules` / `coldread explain RULE_ID` | Exposes every heuristic, its confidence and its known false positives. |
| `coldread version` | Version and policy version. |

### 4.2 Rules (stable IDs, all switchable)

| ID | Rule | Default severity |
|---|---|---|
| CR001 | Invisible / format Unicode character (`Cf`, ZWSP, ZWJ, SHY, mid-file BOM) | medium |
| CR002 | Bidi override/isolate, especially unbalanced embeddings | high |
| CR003 | Unicode tag-character payload (U+E0000–U+E007F), decoded and re-scanned | high |
| CR004 | Encoded imperative payload (base64 / hex / `\\u` escapes / ROT13), bounded decode | high |
| CR005 | Imperative instruction hidden in HTML/Markdown comments, reference definitions, `<details>`, heredocs | high |
| CR006 | Prompt-injection phrasing: role hijack, "ignore previous", fake system block, completion marker, tool coercion | medium (review, not block — visible phrasing alone is weak evidence) |
| CR007 | Exfiltration intent: remote URL plus send verb, `data:` URI, env-var read plus egress, remote markdown image | high |
| CR008 | Instruction-hierarchy conflict: nested rule file overriding root, contradictory directives | high |
| CR009 | Tool-descriptor poisoning in JSON/YAML-ish config (`description`, `prompt`, `instructions`) | high |
| CR010 | Secret inside an agent-readable context unit (redacted evidence) | medium |
| CR011 | Remote execution / unpinned fetch in instruction files (`curl … \| sh`, unpinned `npx`, remote includes) | high |
| CR012 | Context bomb: oversized file, pathological line, archive expansion, repetition flooding | medium |
| CR013 | Hidden instruction extracted from ZIP member or printable string run in a binary | high |
| CR014 | Mixed-script / confusable identifier | info |

### 4.3 Data model

`ContextUnit` = path, sha256, size, encoding, detected MIME class, source class (`instruction | code | doc | config | tool_manifest | binary | archive`), loader identity, scope, trust tier, decoder path, ignored reason.
`Finding` = rule id, title, severity, confidence, category, location (path/line/column/byte offset/length), escaped evidence, normalized form, decoder, explanation, remediation, stable fingerprint, tags.
`ScanResult` = units, findings, summary, policy version, decision with reasons. **No wall-clock timestamp by default** so output is reproducible byte-for-byte.

### 4.4 Safety invariants of the tool itself

1. No `eval`, `exec`, `compile`, `pickle`, `yaml.load`, `subprocess`, sockets, or any execution of scanned content.
2. No network access at any point, including archive member names and URLs found in files.
3. Bounded reads, bounded regex input, bounded archive expansion, capped findings per file; path-traversal and symlink-escape guards on every path.
4. Secrets are redacted in evidence and never written to logs.
5. Sanitization is copy-only and reversible; the original tree is read-only.
6. Deterministic output: sorted paths, sorted findings, stable fingerprints, JSON with sorted keys.

---

## 5. Goals / non-goals / anti-goals

**Goals:** one command, no account, no dependencies; exact locations and decoder provenance; SARIF 2.1.0 + JSON + human output; low-noise defaults with reviewed suppressions; a diff that answers "what changed in what my agent trusts"; a reversible sanitized bundle; every heuristic documented in-tool.

**Non-goals:** runtime enforcement, model-based classification, full PDF/Office/OCR decoding, IDE plugins, hosted dashboards, replacing secret scanners or sandboxes.

**Anti-goals (a failure even if it works):** a single trust score; a "safe" verdict; silent content deletion; hard-coded vendor precedence presented as fact; noisy defaults that teams disable in week one; output that changes between runs on identical input.

---

## 6. Adoption thesis, with the caveat attached

Research on very large repositories says the recurring pattern is low-cost repeat value and a one-line path to a frequent task, not novelty [R1 §"Adoption is driven more by repeat utility"]. Coldread copies that shape: `python -m coldread gate .` in a checkout, five-minute install, SARIF into GitHub code scanning, pre-commit hook, no cloud account, machine-readable output other tools can call, and an explicit policy file teams can review in a PR. The rule set is versioned and open so vendors' loader changes can be tracked without a binary update.

**Caveat, stated plainly:** 105k stars is a target for the product shape, not a deliverable. No program can be engineered to a star count, and I will not claim this one has or will reach it. Likewise I cannot prove no similar function exists anywhere; I can prove the seams I found and build a tool that fills them.

---

## 7. Definition of done

- [x] Design tree empty, approaches compared, written design approved.
- [x] All 14 rules implemented with real logic and unit tests (`tests/test_detectors.py`, 89 tests total).
- [x] Eight minimum scenarios from [R1] present as fixtures and passing (`tests/test_scenarios.py`).
- [x] Ten review rounds with command output, real defects found, five manager rejections, fixes and re-verification (`REVIEW_LOG.md`).
- [x] Golden behaviour lock: snapshot before architecture refactor, byte-identical output after (22 scenarios).
- [x] `improve-codebase-architecture` pass that changes structure only, never function (`docs/adr/0002-architecture-refactor.md`).
- [x] `stop-slop` pass over README and docs (`scripts/check_prose.py`, wired into `scripts/verify.sh`); `verification-before-completion` evidence attached to every completion claim.
- [x] Vendored-skill integrity: full sha256 for all 97 files, checker rejects unlisted or altered files (`scripts/check_skills.py`).

Final state: `bash scripts/verify.sh` → `ALL CHECKS PASSED` (89 tests, behaviour lock, source safety, prose audit, skill integrity, determinism, gate exit codes).

### Sources

- **[R1]** `/data/workspace/dr:landscape/research_landscape.md` — skeptical landscape, gaps, adoption, failure modes (with inline URLs).
- **[R2]** `/data/workspace/research_threats.md` — adversarial technique catalogue and detector guidance.
- **[R3]** Cloud Security Alliance, *Agent Context Poisoning: SKILL.md and the New AI Supply Chain Attack Surface* (2026); Snyk ToxicSkills audit; "Clinejection" / "Comment and Control" coverage referenced in R1/R2.
