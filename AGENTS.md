# AGENTS.md
## Project and code map
- Password Saver is a Windows console application that stores records in a local encrypted vault.
- Read `docs/ARCHITECTURE.md` before each task. Update it whenever project structure changes; create it if absent.
- `PasswordSaver.py` starts the app; `src/main.py` loads the vault and runs the menu; `src/lib.py` implements record, backup, key-file, and password-generation operations; `src/AESCipher.py` handles vault encryption; `tests/` contains `unittest` tests; `PasswordSaver.spec` configures PyInstaller.
- Read `HANDOFF.md` at session start if it exists. On a context-limit warning or when work may not fit, write a handoff with the goal, progress, next steps, and key decisions. Remove it once the task is complete.

## Development and verified commands
- Work from the repository root. The application targets Windows and uses `msvcrt`; its CLI does not run on Unix.
- Python dependencies: `pycryptodome` and PyInstaller. Install with `python -m pip install pycryptodome pyinstaller`.
- Syntax check: `python -m compileall -q PasswordSaver.py src tests`.
- Tests: `python -m unittest discover -s tests -v`.
- Run the app on Windows: `python PasswordSaver.py`.
- Build: `python -m PyInstaller PasswordSaver.spec`.
- No linter, dependency manifest, or CI workflow is present. TODO: add and verify a lint command and CI workflow that runs lint, tests, and build on every push and pull request. Deploy only through that pipeline after all checks pass. Never bypass checks or commit secrets.

## Implementation rules
- Write readable code with descriptive names and consistent style; comments must explain why, not restate what code does. Write code comments and agent instructions in English.
- Give each module, class, and function one responsibility. Keep components loosely coupled and avoid speculative abstractions.
- Make the smallest necessary change and preserve the Windows console interface. Add or update focused `unittest` tests for new logic, behavior changes, and fixes; use temporary directories and never delete user data.
- When changing JSON structure, update loading in `src/main.py` and saving in `src/lib.py`.
- Do not rename `data`, `data.key`, or `data.last.backup` formats without a requirement and migration path. Preserve backup naming (`data.<timestamp>.backup`) and create `data.last.backup` on exit. Save vaults atomically using a temporary file and replacement.
- Before completion, review changes for task coverage, bugs, edge cases, and security issues. Log out-of-scope improvements, legacy code, and vulnerabilities in `docs/TECH_NOTES.md`; report critical vulnerabilities immediately. Create the notes file if absent.

## Cryptography and secrets
- New vaults use AES-GCM with the `PSV2` marker, unique salts and nonces, and PBKDF2-SHA256. Do not use fixed salts/nonces or replace authenticated encryption with a weaker mode.
- Do not change `AESCipher.KDF_ITERATIONS` without justification. Preserve legacy AES-CBC migration while backward compatibility is required; any format change needs compatibility and migration tests.
- `data.key`, when present, takes precedence over password input. Protect it; never log or put passwords, keys, or decrypted vault contents in logs or test fixtures.
- Do not expose a user's password in decryption errors or console messages.
- Run syntax checks and tests before completion. Run the build when changes affect build behavior; run lint once a verified lint tool is configured. Manually verify interface changes in a Windows console.
- CI deployment and lint are not currently verifiable because their configuration/tooling is absent; track this as a TODO rather than inventing commands.
