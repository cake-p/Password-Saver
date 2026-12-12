# Handoff

Delete this file when the next steps are done.

## Goal
Run lint, tests, and build in CI on every push and pull request, and allow deployment only
through that pipeline.

## Progress
- Agent docs were rewritten on 2026-12-12.
- All High and Medium audit items are addressed. `à` in new passwords is rejected rather
  than supported.
- Syntax check and tests passed on Linux with stand-ins for `msvcrt` and `pycryptodome`.
- Nothing was run or built on Windows.

## Next steps
1. Run the tests on Windows. Check the second-window refusal, password entry with Esc, and
   switching between password and key.
2. Agree on a linter with the user and add its configuration.
3. Add a dependency manifest.
4. Add a CI workflow on a Windows runner: lint, syntax check, tests, build. The README links to
   GitHub, so confirm GitHub Actions as the CI service.
5. Replace the lint and CI TODOs in `AGENTS.md`, and update `docs/ARCHITECTURE.md`.

## Key decisions
- Do not invent a lint command or deployment process.
- Do not publish releases until the pipeline passes.
