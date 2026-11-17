# Vendored skills

Pulled from GitHub on 2026-11-11 so the workflow reproduces offline. Every file under `skills/vendor/` is a byte-identical extraction from an upstream repository tarball. Full 64-character sha256 values live in [`SHA256SUMS`](SHA256SUMS) in standard `sha256sum -c` format.

```
sha256sum -c skills/SHA256SUMS
python3 scripts/check_skills.py     # also rejects unlisted files
bash scripts/verify.sh              # runs the check as step 3c
```

`git clone` was unavailable in this environment; the codeload tarball endpoint was used instead. The tarball archives are not redistributed here, only the extracted files.

## Sources

| Repository | What is installed |
|---|---|
| `anthropics/skills` | 13 skills plus the official `template/SKILL.md`; 79 files added in the delivery audit |
| `mattpocock/skills` | `grilling`, `grill-me`, `improve-codebase-architecture`, `codebase-design`, `tdd` |
| `obra/superpowers` | `brainstorming`, `writing-plans`, `test-driven-development`, `verification-before-completion`, `requesting-code-review`, `systematic-debugging` |
| `vercel-labs/skills` | `find-skills` |
| `vercel-labs/agent-skills` | `writing-guidelines` |
| `hardikpandya/stop-slop` | `SKILL.md` and all three `references/*.md` |

The Anthropic tarball was `https://codeload.github.com/anthropics/skills/tar.gz/refs/heads/main` (4,106,800 bytes, 543 members, 20 `SKILL.md` files including the template).

## Licence facts (corrected during the delivery audit)

Every installed skill directory under `anthropics/skills` ships an `LICENSE.txt` containing the full Apache License 2.0 text. The `mattpocock`, `obra`, `vercel-labs` and `stop-slop` repositories are MIT.

An earlier version of this file claimed the four Anthropic document skills (`docx`, `pdf`, `pptx`, `xlsx`) were "source-available, not Apache-2.0" and therefore could not be redistributed. That claim was wrong and was corrected with a direct file comparison:

```
skill-creator licence length 11345   docx licence length 11357
-   Copyright 2026 Anthropic, PBC.
+   Copyright [yyyy] [name of copyright owner]
```

The only difference is an unfilled copyright placeholder in the Apache template. There is no additional restriction. Those four skills, plus `canvas-design` and `claude-api`, were left out of this distribution because they carry 1.1 MB to 5.5 MB of document, font and API reference assets unrelated to an offline Python CLI. That is a scope decision, not a licence claim. The other two large skills are also Apache-2.0.

The `anthropics__skill-template` entry comes from `template/SKILL.md`, which has no directory-level `LICENSE.txt`; the repository root licence applies.

## Applied in this build

- `brainstorming`, `grilling`, `grill-me`, `discernment-nudge` -> `PLAN.md §1` self-grilling.
- `improve-codebase-architecture`, `codebase-design` -> G7 architecture pass and `GLOSSARY.md`.
- `test-driven-development`, `requesting-code-review`, `systematic-debugging`, `webapp-testing` -> G2/G6 discipline.
- `verification-before-completion` -> evidence rule in `WORKFLOW.md`.
- `stop-slop`, `writing-guidelines`, `internal-comms`, `brand-guidelines` -> README and docs prose audit.
- `skill-creator`, `skill-template` -> format of `coldread/SKILL.md`.
- `mcp-builder` -> reference for CR009 tool-descriptor poisoning.
- `find-skills` -> installer reference only; not applicable to a Python CLI.

## Installed but not applied

`academy-guide`, `algorithmic-art`, `frontend-design`, `slack-gif-creator`, `theme-factory`, `web-artifacts-builder` and the remaining Anthropic skills are vendored for reproducibility. They are not part of the coldread build pipeline. Adding a skill to this project means recording a full hash in `SHA256SUMS`; `scripts/check_skills.py` rejects files that appear without one.
