# Contributing

Run `bash scripts/verify.sh` before you send a change. It runs the unit tests, the golden behaviour lock, a source safety check, a prose audit, a determinism check and both gate exit codes. All six must pass.

## Adding a rule

1. Add `CRxxx` to `RULES` in `src/coldread/core/model.py` with a title, severity, confidence, category, explanation, remediation and known false positives.
2. Put the detector in `src/coldread/detectors/`, decorated with `@register("name", order=N)`. Emit only through `ctx.emit()` in `core/registry.py` so provenance, escaping, fingerprints and suppression stay uniform.
3. Add one line to `src/coldread/detectors/__init__.py`.
4. Write three tests: one positive fixture, one clean fixture, one false-positive fixture that must stay quiet. Put fixtures under `tests/fixtures/`.
5. Expect `behavior_lock.py check` to fail. That is correct: adding a rule changes behaviour. Take a new snapshot with `behavior_lock.py snapshot` and say why in the PR. Never regenerate the golden file during an architecture refactor.

## Adding a report format

Add an adapter with `render(result)` and one line to `RENDERERS` in `src/coldread/report/__init__.py`. No CLI change is needed.

## Rules for reviewers

- A finding is evidence. Do not add a trust score or a `safe` verdict.
- Do not execute, fetch or import scanned content. `scripts/check_safety.py` enforces the primitives.
- Secrets stay redacted, including in `quarantine.json`.
- Sanitization stays copy-only and reversible.
- Keep default output deterministic: no timestamps, no absolute paths, sorted collections.
- State limitations in the README when coverage does not grow. Do not claim support for PDF, Office, images or OCR unless a decoder ships.

See `docs/adr/0001-core-decisions.md` for the four decisions that are not open for re-litigation, and `REVIEW_LOG.md` for the review rounds that shaped the code.
