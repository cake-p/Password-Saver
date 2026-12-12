# AGENTS.md

Password Saver is a Windows console app that keeps passwords in a locally encrypted vault.
Stack: Python, `pycryptodome`, `unittest`, PyInstaller. Console messages are in Russian.

## Start of every task
- If `HANDOFF.md` exists, read it first.
- Read `docs/ARCHITECTURE.md` (code map). Create it if absent.

## Commands
Run from the repository root.

| Purpose | Command |
| --- | --- |
| Install dependencies | `python -m pip install pycryptodome pyinstaller` |
| Syntax check | `python -m compileall -q PasswordSaver.py src tests` |
| Test | `python -m unittest discover -s tests -v` |
| Run | `python PasswordSaver.py` |
| Build `dist/PasswordSaver.exe` | `python -m PyInstaller PasswordSaver.spec` |
| Lint | TODO: no linter configured |

- Test and run on Windows. The app imports `msvcrt` and uses Windows ACL APIs.
- The app reads and writes vault files in the current directory. For manual checks, run
  `python <repo-path>\PasswordSaver.py` from an empty temporary directory.
- Do not invent commands. Mark anything unverified as TODO.

## Code
- Use descriptive names and match the surrounding style.
- Comment why, not what. Write code comments and agent instructions in English.
- Keep console messages in Russian.
- Give each module, class, and function one responsibility.
- Keep new persistence and record logic out of functions that do terminal I/O.
- Keep components loosely coupled so features need minimal edits to existing code.
- Add no abstraction without a current use.
- Make the smallest change that completes the task. Preserve the console interface.
- Update `docs/ARCHITECTURE.md` when the structure changes.

## Data and compatibility
- Change the JSON structure only together with loading (`src/main.py`) and saving (`src/lib.py`).
- Do not rename or reformat `data`, `data.key`, `data.key.new`, `data.key.old`,
  `data.integrity`, `data.last.backup`, or `data.<timestamp>[-<n>].backup` without a
  requirement and a migration path.
- Write vaults and keys atomically: temporary file, `fsync`, `replace`.
- Restrict the key file with `secure_key_file` before writing key bytes into it.
- Copy `data` to `data.last.backup` before the first change of each run.
- Change the vault secret only through `lib.commit_secret`.
- Acquire the `data.lock` instance lock before reading or writing vault files.
- Never create a vault while `data.key`, `data.key.old`, or `data.last.backup` exists
  without `data`.
- Never delete user data. Never overwrite a real vault, key, or backup during tests or checks.

## Cryptography and secrets
- Encrypt new vaults with AES-GCM (`PSV2` marker), a random salt and nonce per write, and
  PBKDF2-SHA256. Never use fixed salts or nonces, or weaker modes.
- Do not change `AESCipher.KDF_ITERATIONS` without justification. `PSV2` does not store the
  count, so a change makes existing vaults unreadable without a new format and migration.
- Keep legacy AES-CBC migration while backward compatibility is required:
  - require explicit confirmation, with a stronger warning when `data.integrity` is absent;
  - do not migrate when a present `data.integrity` fails verification.
- Add compatibility and migration tests for any format change.
- `data.key`, when present, takes precedence over password input. Protect it.
- Never put passwords, keys, or decrypted vault content in logs, error messages, or status
  messages. Add no new screen that displays a password.
- Use only dummy secrets in tests and fixtures, never real ones.
- Never commit secrets, including `data*` files and `.data*.tmp` leftovers.

## Tests
- Add or update `unittest` tests in `tests/` for new logic, behavior changes, and bug fixes.
- Use temporary directories or mocks for all file access.
- Mock `getch`, `getwch`, `getpass`, and `system` when testing console code.

## Before reporting completion
1. Run the syntax check and tests, plus lint once configured. Run the build if build
   behavior changed.
2. Check interface changes manually in a Windows console.
3. Review the diff against the task. Look for bugs, edge cases, and security issues.
4. Log out-of-scope improvements, legacy code, and vulnerabilities in `docs/TECH_NOTES.md`
   (create it if absent). Report critical vulnerabilities to the user immediately.
5. State which checks you could not run and why.
6. Delete `HANDOFF.md` if its task is done.

## Context limit
On a context-limit warning, or if the next step may not fit, stop and write `HANDOFF.md`
with the goal, progress, next steps, and key decisions.

## CI and deployment
- TODO: no CI workflow exists. It must run lint, tests, and build on every push and pull
  request, on a Windows runner.
- Deploy only through that pipeline after all checks pass. Until it exists, do not publish
  releases or upload binaries.
- Never bypass checks.
