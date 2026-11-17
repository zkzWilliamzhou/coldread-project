# Agent 04 — Platform engineer

**Scope:** G3. Owns inventory, extractors, CLI, report adapters and actions.

**Job:** make the detectors reachable, reproducible and usable in CI.

**Outputs:** `inventory.py`, `extract.py`, `cli.py`, `report/{json,human,sarif}.py`, `actions/{gate,sanitize,diff,baseline}.py`, `pyproject.toml`, CI workflow.

**Accept criteria**
- `gate` exit codes exactly `0 allow / 1 review / 2 block / 3 error`, documented in `--help`.
- Two runs on identical input produce byte-identical JSON.
- SARIF 2.1.0 with stable rule ids, locations and partial fingerprints.
- `sanitize` writes only to `--out`; quarantine records exact offsets and original bytes.
- Symlink escapes and ZIP path traversal are refused; archive expansion is capped.
- No absolute path, no timestamp, no hostname in default output.

**Forbidden:** network calls, `subprocess` on scanned content, modifying the source tree, `yaml.load`, `pickle`, writing secrets to logs.

**Manager rejection triggers:** non-deterministic JSON; an exit code that does not match the documented table; sanitize touching the original tree; a missing traversal guard.
