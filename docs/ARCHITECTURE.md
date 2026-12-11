# Architecture
## Project map
- `PasswordSaver.py` is the entry point and delegates to `src.main`.
- `src/main.py` selects a password or key, loads and validates vault JSON, manages legacy migration, and runs the Windows console menu.
- `src/lib.py` implements key-file ACLs and atomic writes, vault and backup operations, password creation and management, pagination, and masked input.
- `src/AESCipher.py` implements PBKDF2-SHA256 key derivation, AES-GCM `PSV2` encryption, and legacy AES-CBC decryption/migration with integrity-sidecar verification or explicit unauthenticated opt-in.
- `src/__init__.py` marks the application package; `src/favicon.ico` is the executable icon.
- `tests/` contains `unittest` coverage for encryption, backups, pagination, settings, input, key permissions, and main error handling.
- `PasswordSaver.spec` configures the PyInstaller console executable. `README.md` documents user features, vault files, builds, and tests.

## Runtime and data flow
1. `PasswordSaver.py` invokes `main()` from `src/main.py`.
2. The app uses `data.key` when present; otherwise it prompts for a password. New passwordless vaults create a protected key file.
3. `src/main.py` reads encrypted `data`, uses `AESCipher` to decrypt and validates the decoded entry structure.
4. `src/lib.py` handles menu actions and persists the JSON vault using encryption and atomic temporary-file replacement. Manual backups use `data.<timestamp>.backup`; exit copies the prior vault to `data.last.backup`.
5. New vaults use AES-GCM with random salt and nonce. Legacy AES-CBC migration requires explicit confirmation. When `data.integrity` is absent, the user must explicitly accept that CBC cannot authenticate the vault before the app attempts decryption; a present sidecar is still verified before migration.

## Development tooling
- Python application for Windows; `msvcrt` makes the interactive CLI Windows-specific.
- Dependency installation: `python -m pip install pycryptodome pyinstaller`.
- Syntax: `python -m compileall -q PasswordSaver.py src tests`.
- Tests: `python -m unittest discover -s tests -v`.
- Build: `python -m PyInstaller PasswordSaver.spec`.
- No dependency manifest, configured linter, or CI workflow is present. Lint and push/pull-request CI remain TODOs; do not claim deployment checks until a pipeline is configured and verified.
