# AGENTS.md

## Project purpose

Password Saver is a Windows desktop console application for storing login and password records in the local encrypted `data` file.

Main files:

- `PasswordSaver.py` — application entry point.
- `src/main.py` — vault loading and main menu.
- `src/lib.py` — password-record operations, backups, and password generation.
- `src/AESCipher.py` — encryption and decryption of vault contents.
- `tests/` — unittest tests.
- `PasswordSaver.spec` — PyInstaller build configuration.

## Development environment

- The project targets Windows and uses the `msvcrt` module, so the main CLI code cannot run in Unix environments.
- Python must have `pycryptodome` and PyInstaller installed.
- Run commands from the repository root.

## Commands

Install build dependencies:

```powershell
python -m pip install pycryptodome pyinstaller
```

Check syntax:

```powershell
python -m compileall -q PasswordSaver.py src tests
```

Run tests:

```powershell
python -m unittest discover -s tests -v
```

Run the application:

```powershell
python PasswordSaver.py
```

Build the executable:

```powershell
python -m PyInstaller PasswordSaver.spec
```

## Working with the code

- Make only necessary and localized changes.
- Preserve compatibility with the Windows console interface.
- Follow the existing project style without large-scale refactoring.
- Do not rename the `data`, `data.key`, or `data.last.backup` file formats without a clear requirement and migration path.
- Do not change the encrypted vault format without backward compatibility and migration tests.
- When changing the JSON structure, update loading in `src/main.py` and saving operations in `src/lib.py`.

## Cryptography

- New vaults use AES-GCM with the `PSV2` marker, unique salts and nonces, and PBKDF2-SHA256.
- Do not replace AES-GCM with a weaker mode or unauthenticated encryption.
- Do not lower or change `AESCipher.KDF_ITERATIONS` without justification.
- Never use fixed salts or nonces.
- Never write passwords, keys, or decrypted data to log files or test fixtures.
- Preserve migration support for the legacy AES-CBC format while backward compatibility is required.
- When decryption fails, do not display the user's password in console messages or exceptions.

## Data files

- `data` contains the encrypted vault.
- `data.key` contains an automatically generated key and takes precedence over password input when present.
- `data.last.backup` is created on exit and contains the previous data copy.
- Backup files are named `data.<timestamp>.backup`.
- Save vaults atomically: write to a temporary file first, then replace `data`.
- Do not delete user data in tests; use temporary directories and clean only files created by the tests.

## Testing

- Add focused unittest tests alongside the existing tests in `tests/`.
- For cryptography changes, test successful decryption, tampered data, and legacy-file migration.
- For interface changes, manually verify the affected scenario in a Windows console.
- Before completing work, run:

```powershell
python -m compileall -q PasswordSaver.py src tests
python -m unittest discover -s tests -v
```
