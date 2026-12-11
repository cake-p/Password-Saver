# Handoff
## Goal
Rewrite repository agent guidance and establish the requested architecture and technical-notes documents.

## Progress
- Rewrote `AGENTS.md` with verified project facts, commands, implementation rules, security restrictions, review expectations, and CI/lint TODOs.
- Added concise `CLAUDE.md`, `docs/ARCHITECTURE.md`, and `docs/TECH_NOTES.md`.
- Inspected repository structure, Python source and tests, PyInstaller spec, README, and available config/workflow locations. No linter, dependency manifest, or CI workflow is configured.
- Reviewed all requested documents for accuracy and consistency.
- Syntax check passed: `python -m compileall -q PasswordSaver.py src tests`.
- Tests passed: `python -m unittest discover -s tests -v` (23 tests).

## Next steps
- Configure and verify a linter and push/pull-request CI for lint, tests, and build before enabling pipeline-only deployment. This remains a documented TODO; no tooling or workflow was invented.

## Key decisions
- Preserve Windows-only CLI details, vault and backup formats, atomic-write requirements, AES-GCM defaults, and legacy migration safeguards.
- Do not invent a lint tool, command, CI workflow, or deployment process. Record missing tooling as TODO until configured and verified.
- Keep this file because it is an explicitly requested project deliverable; the normal handoff lifecycle says to remove transient handoffs when their task is complete.
