# Claude Code Instructions
- Read `HANDOFF.md` at session start if it exists. Remove it when its task is complete.
- Read `docs/ARCHITECTURE.md` before each task. Update it when project structure changes; create it if absent.
- Follow `AGENTS.md` for project facts, verified commands, implementation and security rules. Keep agent instructions and code comments in English.
- Make small, focused changes. Add or update `unittest` coverage for new behavior and fixes; use temporary directories and preserve user data.
- Before finishing, review task coverage, edge cases, bugs, and security. Record out-of-scope improvements, legacy behavior, and vulnerabilities in `docs/TECH_NOTES.md`; immediately report critical vulnerabilities.
- Run the verified syntax check and tests in `AGENTS.md`. Build when build behavior changes. Do not invent lint commands: lint and CI are TODOs until configured and verified.
- Never bypass checks or commit secrets. Deploy only through CI after lint, tests, and build pass on every push and pull request.
