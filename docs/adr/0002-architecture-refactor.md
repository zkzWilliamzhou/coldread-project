# ADR 0002 — G7 architecture deepening (function frozen)

Date: 2026-11-11. Status: accepted. Uses the `improve-codebase-architecture` and `codebase-design` vocabulary: **module, interface, depth, seam, adapter, leverage, locality**.

## Candidates found in exploration

1. **`core/scan.py` mixed three jobs.** It collected files, ran detectors, and computed every count, summary field and the policy decision. Locality was poor: a bug about what a result *means* sat inside a loop concerned with reading bytes. **Strong recommendation.**
2. **Report adapters had no seam owner.** `cli.py` imported `human`, `jsonout` and `sarif` by name and branched on the format string. Three implementations existed, so the seam was real but nobody owned it. **Strong recommendation.**
3. **Detector registration was split across two files.** `scan.py` carried two `# noqa: F401` import lines whose only purpose was registration. Adding a rule meant editing the detector package *and* the scan loop. **Worth exploring.**
4. `core/registry.py` carries the emitter, the context, the registry and fingerprinting. **Speculative.** Splitting it would move code without deepening an interface; rejected under the deletion test.

## What changed

| Before | After | Locality / leverage |
|---|---|---|
| 35 lines of counting and decision logic inside `scan_tree` | `core/finalise.py` exposes `finalise(result, policy, bytes_read, skipped, truncated)` | One call buys the whole summary and decision. All "what does this result mean" behaviour sits in one module. |
| `cli.py` imports three adapters and branches on format | `report/__init__.py` exposes `render(result, fmt)` with a `RENDERERS` registry | Three adapters behind one interface; `--format` choices come from `FORMATS`. Adding a format touches one file. |
| `scan.py` lists eight detector modules twice | `detectors/__init__.py` imports them once; `scan.py` imports only `hierarchy` | Adding a rule touches one line. Execution order still comes from `@register(order=...)`, not import order. |

The **deletion test** passes for all three: deleting `finalise` would scatter counting back into the scan loop; deleting the report seam would reintroduce three imports and a branch; deleting the detector package import would leave rules unregistered. Each concentrates complexity rather than moving it.

## Function freeze

`behaviour_lock.py snapshot` was taken **before** the refactor (22 scenarios: every fixture individually plus the whole fixture tree). No rule id, severity, confidence, evidence string, decoder label, fingerprint, sort order, exit code, command name or output field changed. After the refactor:

```
$ python3 scripts/behavior_lock.py check
behaviour lock OK: 22 scenarios byte-identical
$ python3 -m unittest discover -s tests -v
Ran 89 tests in 27.225s / OK
$ bash scripts/verify.sh
ALL CHECKS PASSED
```

The golden file was **not** regenerated. Regenerating it during a refactor is a rejected move, not a fix.

## Consequences

- `cli.py` no longer knows how any format is produced.
- `scan.py` is a pipeline: collect → decode → detect → finalise.
- Any future change to a summary field, a decision reason or a finding's evidence breaks the lock and must be justified as a behaviour change, not smuggled in as architecture work.
