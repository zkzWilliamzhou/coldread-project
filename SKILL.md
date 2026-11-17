---
name: coldread
description: Audit a repository before an AI coding agent reads it. Use when opening an unfamiliar checkout, reviewing a PR that adds instruction files or tool configs, before running an agent in CI, or when you need to know what context an agent will trust.
metadata:
  author: coldread
  version: 1.0.0
---

# coldread

Run a pre-flight trust gate before you let an agent read a repository.

## When to use

- You open a checkout you did not write.
- A PR changes `AGENTS.md`, `CLAUDE.md`, `.cursor/rules`, `SKILL.md`, `.mcp.json` or any file an agent auto-loads.
- You wire an agent into CI and need a machine-readable gate.
- You want to know what changed in the context your agent trusts between two commits.

## Commands

```bash
python3 run.py scan .                 # human report
python3 run.py scan . --format json  # machine-readable
python3 run.py scan . --format sarif # GitHub code scanning
python3 run.py gate .                # 0 allow, 1 review, 2 block, 3 error
python3 run.py diff old.json new.json
python3 run.py sanitize . --out /tmp/bundle
python3 run.py explain CR008
python3 run.py rules --format json
```

## How to read the result

A finding is detection evidence, not a verdict. Read `decoder` first: it tells you
which transformation produced the text (`raw>utf-8`, `raw>base64`, `raw>zip:name`,
`raw>unicode-tags`). Read `location` for the exact byte and character offsets.
Read `decision` for the policy outcome. A clean run means the configured rules
found nothing; it does not mean the repository is safe.

`gate` returns `2` when a structural rule fires: hidden Unicode payloads, decoded
imperatives, hierarchy conflicts, tool descriptor poisoning, remote execution in
instruction files, or payloads extracted from archives. Visible injection
phrasing alone returns `1` (review), because prose that quotes an attack is
common in security documentation.

## What to do with a finding

1. Open the file at the reported line and look at the escaped evidence.
2. Reproduce the decoder path. `explain RULE_ID` lists the heuristic and its known false positives.
3. Delete the payload, or add a narrow `allow_paths` entry with a reason in the policy.
4. Commit the policy change. Do not regenerate a baseline to hide a finding.
5. Re-run `gate`. Never claim success without fresh command output.

## Boundaries

coldread is offline and deterministic. It has no model, no network and no
dependencies. It does not parse PDF, Office, images or audio, does not replace
sandboxing or least privilege, and does not enforce anything at runtime. When
it reports nothing, keep the agent's other controls in place.
