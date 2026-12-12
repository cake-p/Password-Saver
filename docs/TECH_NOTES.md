# Technical notes

Open issues found outside the scope of a task. Remove an entry when it is fixed.

Audit of 2026-12-12: items marked [R] were reproduced on Linux with stand-ins for `msvcrt`,
`pycryptodome`, and the Windows ACL call. None were run on Windows.

## Low
- `à` cannot be used in a new password, and arrow keys reject the entry: `getwch` reports
  both as `\xe0`. Full support needs `ReadConsoleInputW` and testing on Windows.
- A master password created before this fix with `à` is stored without it and the next
  character. Login parsing is unchanged, so typing it the same way still works.
- A crash while backups are re-encrypted leaves the rest on the old password or key.
  After a switch from key to password, those backups cannot be opened.
- Legacy CBC backups are not re-encrypted after a password or key change.
- Startup errors other than the newer ones close the window before they can be read.
- Earlier releases do not check `data.lock`, and folder sync between machines bypasses it.
- `getpass` stores control characters such as Ctrl+C and Tab in passwords [R].
- Most `data_save` and `create_data` callers do not catch `OSError`.
- About 1000 show/hide toggles raise `RecursionError` in `passwd_show` [R].
- An out-of-range `date` passes validation and crashes the entry screen [R].
- `SYMBOL_PASSWORD_CHARACTERS` contains `,` twice, which doubles its probability [R].
- `passwd_change_login` reports that the name was changed.
- The app title says v1.3, but the Russian section of `README.md` links release v1.4.

## Legacy code and format limits
- `src/lib.py` mixes terminal I/O with persistence and record logic.
- The entry screen offers date editing but labels it as not working.
- `AESCipher.create_legacy_integrity` is called only by tests; the app never creates
  `data.integrity`.
- `PSV2` does not store the PBKDF2 iteration count.
- Legacy CBC cannot prove authenticity. `data.integrity` detects only later changes. The legacy original
  stays in `data.last.backup` only until a later run changes the vault.

## Tests and tooling
- Tests do not execute entry generation, adding, editing, deletion, the entry screen,
  the migration prompt, or the real ACL code.
- Outside Windows, test modules that import `msvcrt` through `src` fail.
- No linter, dependency manifest, or CI workflow exists. Dependency versions are not pinned.

## Not checked
- PyInstaller build and the released executable.
- `data.lock` locking with the real `msvcrt.locking`.
- Password entry, Esc, and key renaming in a real Windows console.
- Behavior on Windows, including key-file ACLs on FAT32 or exFAT drives.
- Known vulnerabilities in dependencies.
