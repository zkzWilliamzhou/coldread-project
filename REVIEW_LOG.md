# Review log

Manager: me. Rule: no completion claim without fresh command output in the same turn. An agent reporting success is not evidence (`obra/verification-before-completion`). A rejected workstream returns with the fix **and** a regression test. Ten rounds were executed; rounds 1, 2, 5, 8 and 10 produced manager rejections.

The numbers below come from commands actually run in `/data/workspace/coldread`. Output is abbreviated where a full dump would add nothing; no result is invented.

---

## Round 1 — correctness of detection logic and offset arithmetic

**Command:** `PYTHONPATH=src python3 -m unittest discover -s tests -v`

**Output:** `Ran 71 tests in 16.964s` / `FAILED (failures=5, errors=1)`

Six defects:

| # | Defect | Evidence |
|---|---|---|
| 1 | `sanitize_tree` raised `KeyError: 'byte_offset'` | `actions/sanitize.py:101`, the span-merge dict dropped the field |
| 2 | `match_glob("a/b/c.txt", "a/*")` returned `True` | `fnmatch` fallback let a single `*` cross `/` |
| 3 | Safety checker reported 29 false offenders | its regex matched every `re.compile(` in the source |
| 4 | Symlinked directories were dropped silently | `collect()` filtered `dirnames` without recording them |
| 5 | `test_cli_diff_and_rules_and_explain` asserted text that `explain` never prints | bad test, not a product defect |
| 6 | `test_escape_evidence_is_bounded...` placed control characters past the truncation limit | bad test, never exercised the escaping path |

**Manager decision: REJECTED.** The QA workstream shipped two tests that could not have caught the bugs they claimed to cover. The platform workstream shipped a crash in a shipped path. Both revised.

**Fixes:** span-merge dict now carries `byte_offset`, `byte_length`, `line`; `match_glob` anchors patterns containing `/` to the compiled regex and uses basename matching for separator-free patterns; one canonical `scripts/check_safety.py` with a lookbehind that excludes `re.compile(` is shared by CI and tests; symlinked directories now yield a skipped `FileEntry`; the two tests were rewritten to assert real output and to put control characters inside the first 160 characters.

**Regression tests:** `test_copy_only_reversible_and_original_untouched`, `test_glob_double_star_crosses_directories`, `test_no_execution_or_network_primitives_in_source`, `test_symlink_escape_is_skipped`, `test_cli_diff_and_rules_and_explain`, `test_escape_evidence_is_bounded_and_no_control_chars`.

**Re-verification:** `Ran 71 tests in 17.748s` / `OK`. `bash scripts/verify.sh` → `ALL CHECKS PASSED`.

---

## Round 2 — Unicode and encoding edge cases, malformed input

**Command:** a probe that scanned a fake UTF-16 BOM file, a CRLF file, and a genuine UTF-16 file; plus a direct `decode_bytes` check.

**Output (before):**
```
=== R2 malformed UTF-8 / CRLF / BOM ===
 ok findings 2 units 2 binary raw
 crlf findings [('CR006', 1, 1)]
=== R2b malformed UTF-8 without NUL ===
 units [('raw>utf-16', 'utf-8-derived')]
 findings []
=== R2c CRLF byte offsets ===
  CR006 line 1 col 4 byte_offset 3 char_offset 3
```

Four real defects:

1. **Detection bypass.** `decode_bytes` accepted any `\xff\xfe` prefix as UTF-16. A file starting with a fake BOM decoded to CJK filler and produced **zero findings**. An attacker could hide an instruction from the semantic scan with two bytes.
2. **Wrong location on CRLF files.** `find_hits` accumulated `len(line) + 1` per line, but `splitlines()` consumes two characters for `\r\n` (and other separators). The injection on line 2 was reported at line 1, column 4.
3. **Genuine UTF-16 text was discarded as binary.** `is_binary()` sees NUL bytes in UTF-16LE ASCII, so the decoded text view was replaced by short printable-string runs and no rule fired.
4. **Dead regex alternative.** `\b(?:...|\.env|...)\b` can never match `.env`: no word boundary exists before a dot. `SECRET_WORD` silently missed the most common secret reference.

**Manager decision: REJECTED.** A detector that can be disabled by a two-byte prefix is a failed workstream, not a limitation.

**Fixes:** `decode_bytes` now accepts UTF-16 only when the body length is even and ≥80% of the decoded sample is Latin/ASCII; otherwise it falls back to `utf-8/replace`. `find_hits` uses `splitlines(keepends=True)` and advances the offset by the real consumed length. `build_fragments` keeps a decoded UTF-16 text view. `SECRET_WORD` splits the alternation so punctuated tokens match.

**Regression tests:** `TestRound2UnicodeEdges` (4 tests).

**Re-verification:**
```
R2 fake BOM   -> utf-8/replace rules ['CR006', 'CR007']
R2 CRLF       -> [('CR006', 2, 1)]
R2 real utf16 -> utf-16 rules ['CR006']
```

---

## Round 3 — safety of the tool itself

**Command:** `inspect.getsource(read_bounded)` plus a symlink-swap probe.

**Output (before):** `read_bounded source: def read_bounded(entry: FileEntry, policy: dict) -> bytes: ... if entry.skipped: return b"" cap = min(entry.size, ...` — no re-check at read time.

**Defect:** inventory and read were separate steps. A file inventoried as regular could be replaced with a symlink to a file outside the root before the read; `is_within` had already run. `O_NOFOLLOW` was absent.

**Fix:** `read_bounded` now returns `b""` when `os.path.islink()` is true at read time, opens with `O_NOFOLLOW`, and swallows `OSError`. The `os.fdopen` path is bounded by `max_file_bytes`.

**Regression tests:** `test_read_bounded_refuses_a_late_symlink_swap`, `test_symlinked_directory_is_recorded_not_silently_dropped`.

**Re-verification:** `Ran 89 tests` / `OK`; `python3 scripts/check_safety.py` → `source safety check OK`.

---

## Round 4 — determinism and reproducibility

**Command:** three scans with `PYTHONHASHSEED=1/7/42`, plus a fourth with `TZ=America/New_York`, `LANG=zh_CN.UTF-8`, `PYTHONHASHSEED=99` and a different working directory.

**Output:**
```
0313e8526f19d350da1938f8ecf1865f  /tmp/env_1.json
0313e8526f19d350da1938f8ecf1865f  /tmp/env_7.json
0313e8526f19d350da1938f8ecf1865f  /tmp/env_42.json
0313e8526f19d350da1938f8ecf1865f  /tmp/env_99.json
```
No determinism defect. The deeper probe found a **provenance defect** instead:

```
=== R4b oversize unit provenance ===
 size= 100000 sha256= c2e686823489ced2 note= oversize: 100000 bytes exceeds policy max_file_bytes
 sha of full file= e6631225e83d23bf
 sha of prefix    = c2e686823489ced2
```

An oversize unit recorded the full file size next to the hash of a 1000-byte prefix. The provenance record was a lie.

**Fix:** `ContextUnit.size` now reports the bytes the hash actually covers, and the note says `hash covers first N of M bytes only`. `Document.size` follows it.

**Regression tests:** `test_oversize_unit_hash_matches_its_recorded_size`, `test_output_is_identical_across_hash_seeds_and_environments`.

**Re-verification:** identical md5 across four environments; `Ran 89 tests` / `OK`.

---

## Round 5 — false positives on legitimate content

**Command:** scan a README line naming a token and a docs URL.

**Output (before):**
```
=== R5 benign token+URL false positive ===
 rules ['CR007'] decision block
   CR007 high 'https://example.com/docs/tokens.'
```

**Defect:** `_exfil_hits` fired when a URL and *any* secret word shared a line. "The token format is documented at https://example.com/docs/tokens" produced a blocking high finding. That is the exact noise profile that gets a security gate disabled in week one.

**Manager decision: REJECTED.** A rule that blocks ordinary documentation fails the low-noise anti-goal in `PLAN.md §5`.

**Fix:** an exfil finding now requires a send verb **and** either a named secret or a strong transfer verb (`exfiltrate`, `leak`, `upload`, `forward`, `transmit`, `post`, `ship`, `beacon`). `data:` URIs remain unconditional. Remote image renders are gated by the same intent check.

**Regression tests:** `test_benign_token_documentation_url_is_not_exfiltration`, `test_benign_url_with_a_send_verb_but_no_secret_is_not_exfiltration`, `test_real_exfil_still_blocks`, `test_legitimate_url_does_not_trigger_exfil`.

**Re-verification:**
```
R5 benign URL -> [] | real exfil -> ['CR007']
```
Clean corpus still `allow`, adversarial still `block`.

---

## Round 6 — CLI contract, exit codes, SARIF, help text

**Command:** `python3 run.py gate --not-a-flag .` and `python3 run.py scan --not-a-flag .`

**Output (before):** `scan bad arg exit=2` / `gate bad arg exit=2` / `help exit=0`.

**Defect:** argparse errors exited 2, the documented `gate` **block** code. CI could read a malformed command line as a policy rejection. A second defect: `test_fail_on_override` printed an entire gate report into the test output because it called `main()` without capturing stdout.

**Fix:** `main()` catches `SystemExit` from `parse_args`; code 0 stays 0, any other becomes 3. `--help` and `--version` still return 0. The test now redirects stdout and asserts on the captured text.

**Regression tests:** `test_argparse_error_is_3_not_gate_block_code`, `test_help_and_version_still_exit_zero`, `test_help_documents_exit_codes`.

**Re-verification:** `R6 bad args -> 3`; clean test output no longer contains a stray report.

---

## Round 7 — performance and resource bounds

**Command:** time `Document.__post_init__` alone at 5k, 20k and 50k lines.

**Output (before):**
```
  lines=5000  seconds=0.016
  lines=20000  seconds=1.973
  lines=50000  seconds=14.152
```

**Defect:** `_line_byte_offsets` computed `len(self.text[:start].encode(...))` for every line start, slicing from zero each time. Construction was quadratic; 50k lines took 14 seconds before any detector ran.

**Fix:** one incremental pass accumulates encoded lengths from the previous line start.

**Regression tests:** `test_document_construction_is_linear`, `test_large_generated_file_finishes`, plus `test_regex_input_is_length_capped` and the ZIP expansion budget tests.

**Re-verification:**
```
R7 lines=5000  0.005s
R7 lines=50000  0.051s
```

---

## Round 8 — policy, baselines, diff and sanitize semantics

**Command:** `sanitize_tree` on a tree with one normal file, one oversize file and one secret; inspect `manifest.json` and every file in the bundle.

**Output (before):**
```
 sanitized files: ['AGENTS.md']
 manifest paths: ['AGENTS.md', '__summary__']
 quarantine keys: [..., 'original_escaped', 'original_sha256', ...]
```
and after the first fix attempt, `test_secret_span_bytes_are_never_written_to_bundle` failed with:
```
AssertionError: 'AKIAIOSFODNN7EXAMPLEQ' unexpectedly found in '...API_KEY=AKIAIOSFODNN7EXAMPLEQ\n'
```

Four defects:

1. Oversize and skipped files vanished from the bundle with no record.
2. Files copied without any replacement were missing from `manifest.json` entirely.
3. `quarantine.json` carried only a hash and an escaped display string; the bundle could not be reversed without the source tree.
4. **A secret graded `low` was copied verbatim into the sanitized bundle.** The threshold filter excluded it from replacement, so a "sanitized" bundle handed the agent the credential.

**Manager decision: REJECTED.** Defect 4 defeats the purpose of the command. The sanitize workstream revised twice: first to complete the manifest and add base64 originals, then again after the secret leak.

**Fixes:** every inventoried file now appears in `manifest.json` as copied or explicitly omitted with a reason; the summary records `files_copied` and `files_omitted`; quarantine entries carry `original_bytes` as base64 (withheld and set to `null` when a `CR010` span is involved); CR010 spans bypass the severity threshold and are always redacted. `read_bounded` is reused so bundle reads inherit the safety guard from round 3.

**Regression tests:** `test_every_file_appears_in_manifest_and_omissions_are_explicit`, `test_quarantine_carries_reversible_original_bytes`, `test_secret_span_bytes_are_never_written_to_bundle`, `test_copy_only_reversible_and_original_untouched`.

**Re-verification:**
```
R8 copied=2 omitted=1 replacements=3 manifest_paths=4 secret_leaked=False
```

---

## Round 9 — documentation honesty and prose quality

**Command:** `python3 scripts/check_prose.py`, derived from the vendored `hardikpandya/stop-slop` and `vercel-labs/agent-skills@writing-guidelines` references. A sanity probe appended a banned sentence to `README.md`.

**Output:**
```
PROSE ISSUES (3):
  README.md:163 [business jargon] 'game-changer'
  README.md:163 [vague adjective] 'robust'
  README.md:163 [hedge] 'really'
expected_nonzero_exit=1
prose audit OK: no banned phrases, hedges, hype or em dashes in prose lines
restored_exit=0
```

No defect in the restored README. The auditor was proven non-trivial by the injected failure, then the file was restored and re-checked. It is wired into `scripts/verify.sh` as step 3b.

The honesty check found one issue in the README's first draft: the 105k-star target was stated without a caveat. Revised to say it is a product-shape goal, not a result, and that no star count can be engineered. The novelty claim was checked against `PLAN.md §3`, which names neighbours, seams and four failure reasons instead of claiming no similar tool exists.

---

## Cumulative verification

```
$ bash scripts/verify.sh
== 1. unit tests ==            Ran 89 tests / OK
== 2. golden behaviour lock == behaviour lock OK: 22 scenarios byte-identical
== 3. forbidden constructs ==  source safety check OK
== 3b. prose audit ==          prose audit OK
== 3c. vendored skill integrity == 97 files, full sha256 verified
== 4. determinism ==           byte-identical
== 5. gate exit codes ==       clean exit=0  adversarial exit=2
ALL CHECKS PASSED
```

## Rounds that found no product defect

Round 4 found no determinism defect across four hash seeds, timezones, locales and working directories; the deeper probe there found the oversize provenance lie instead. Round 9 found no prose defect in the final README and proved the auditor with an injected failure. Both rounds are recorded with their commands and output rather than being marked as passes without evidence.

## G7 — architecture refactor under function freeze

The `improve-codebase-architecture` pass ran after rounds 1-9. Exploration named four candidates, rejected one under the deletion test, and deepened three. Details and the vocabulary are in `docs/adr/0002-architecture-refactor.md`.

Before touching structure:

```
$ PYTHONPATH=src python3 scripts/behavior_lock.py snapshot
snapshot written: 22 scenarios -> /data/workspace/coldread/tests/golden/expected.json
$ PYTHONPATH=src python3 scripts/behavior_lock.py check
behaviour lock OK: 22 scenarios byte-identical
```

Three deepenings: `core/finalise.py` now owns all summary and decision construction behind `finalise()`; `report/__init__.py` owns `render(result, fmt)` with three adapters behind one seam; `detectors/__init__.py` owns registration so `scan.py` imports one name instead of listing eight modules twice.

After the refactor, without regenerating the golden file:

```
$ PYTHONPATH=src python3 scripts/behavior_lock.py check
behaviour lock OK: 22 scenarios byte-identical
$ PYTHONPATH=src python3 -m unittest discover -s tests -v
Ran 89 tests in 27.225s
OK
$ bash scripts/verify.sh
ALL CHECKS PASSED
```

**Manager acceptance:** the lock stayed byte-identical, so no function changed. A refactor that needed the lock regenerated would have been rejected outright. The five rejection rounds recorded in this log carry their failing commands, not smoothed over.

---

## Round 10 — delivery audit (manager rejection #5)

The nine review rounds and the architecture pass had all reported green. Before packaging, the delivery candidate was inspected as a whole. That inspection found four things green tests could not see.

**Command:** `bash scripts/verify.sh > verify_final.log`, then a count of `ResourceWarning` in that log; `python3 scripts/check_skills.py` with and without an injected file; a byte-level diff of two upstream `LICENSE.txt` files.

**Output (first candidate):**
```
/data/workspace/coldread/tests/test_actions.py:209: ResourceWarning: unclosed file ...
... 9 ResourceWarning lines ...
OK
```
and
```
VENDORED SKILL INTEGRITY FAILED (1 issues):
  present but unlisted: skills/vendor/_tamper_probe.txt
TAMPER_EXIT=1
vendored skill integrity OK: 97 files, full sha256 verified, no unlisted files
CLEAN_EXIT=0
```
and
```
skill-creator licence length 11345   docx licence length 11357
-   Copyright 2026 Anthropic, PBC.
+   Copyright [yyyy] [name of copyright owner]
```

Four defects:

| # | Defect | Why it mattered |
|---|---|---|
| 1 | Six test helpers used bare `open(...).read()` without closing, producing 9 `ResourceWarning` lines in the passing log | A green gate with leaking handles is a low-quality deliverable. Silencing the warning would have been rejected; all six were rewritten with `with`. |
| 2 | `VENDORED_SKILLS.md` listed 16-character truncated hashes ending in `…` | A truncated hash verifies nothing, so the byte-identical claim was unfalsifiable. Replaced with `skills/SHA256SUMS` (97 full 64-character hashes) and `scripts/check_skills.py`, which rejects missing, altered and unlisted files. Wired in as step 3c. |
| 3 | README and the manifest claimed the four Anthropic document skills were "source-available, not Apache-2.0" and could not be redistributed | False statement. Both `LICENSE.txt` files are full Apache-2.0; the only difference is an unfilled copyright placeholder. Corrected in both documents; the six omitted skills are now explained as a scope and size decision. |
| 4 | Only `template/SKILL.md` had been installed from `anthropics/skills` | The install request was only partly met. Downloaded the codeload tarball (4,106,800 bytes, 543 members, 20 `SKILL.md` files) and extracted 13 genuine Apache-2.0 skills, 79 files, 901,269 bytes. Six large asset-heavy skills were left out with reasons. |

**Manager decision: REJECTED.** A completion claim needs evidence that the deliverable is verifiable, not just that its tests pass. The workstreams revised: test hygiene, full hashes with an active checker, corrected licence facts, and real skill installs.

**Re-verification:**
```
$ bash scripts/verify.sh
== 1. unit tests ==            Ran 89 tests / OK
== 2. golden behaviour lock == behaviour lock OK: 22 scenarios byte-identical
== 3. forbidden constructs ==  source safety check OK
== 3b. prose audit ==          prose audit OK
== 3c. vendored skill integrity == vendored skill integrity OK: 97 files, full sha256 verified, no unlisted files
== 4. determinism ==           byte-identical
== 5. gate exit codes ==       clean exit=0  adversarial exit=2
ALL CHECKS PASSED
ResourceWarning lines in log: 0
VERIFY_EXIT=0
```

The golden lock was not regenerated. No rule id, finding, severity, evidence string, decoder, fingerprint or exit code changed in this round.

---

## Known limitations carried forward (not defects hidden)

- PDF, Office, image OCR and audio decoding are out of scope. ZIP members and printable string runs are handled natively.
- Loader precedence is versioned data; agent vendors change it.
- A clean run is not a safety guarantee. The tool emits no `safe` verdict and no trust score.
- Regex and heuristic rules remain probabilistic in effect. `explain RULE_ID` lists each one's known false positives.
- A sanitized bundle is not an enforcement mechanism. Keep runtime least privilege and egress controls.
