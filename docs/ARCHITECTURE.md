# Architecture

Code map. Commands and rules are in `../AGENTS.md`.

## Files

| Path | Responsibility |
| --- | --- |
| `PasswordSaver.py` | Entry point; calls `src.main.main()` |
| `src/main.py` | Startup, secret selection, vault loading and validation, main menu |
| `src/lib.py` | Key file, persistence, secret changes, record actions, console screens and input |
| `src/AESCipher.py` | Encryption, decryption, legacy CBC support |
| `src/instance_lock.py` | Single-instance lock on `data.lock` |
| `src/backups.py` | Automatic backup and re-encrypting backups |
| `src/atomic_write.py` | Replace a file in one step |
| `src/__init__.py` | Marks the package |
| `src/favicon.ico` | Executable icon |
| `PasswordSaver.spec` | PyInstaller console build; bundles `src/` |
| `README.md` | User documentation in English and Russian |

## Where to change

| Area | Symbols |
| --- | --- |
| Startup and main menu | `main.main` |
| Instance lock | `instance_lock.acquire_instance_lock`, `main._lock_vault_directory` |
| Missing-vault guard | `main._refuse_to_replace_recoverable_vault` |
| Vault load and entry validation | `main._load_vault`, `main._normalize_vault_entries` |
| Legacy migration prompt | `main._confirm_legacy_migration` |
| Vault save | `lib.data_save` |
| Key file and its Windows ACL | `lib.write_key`, `lib.read_key`, `lib.secure_key_file` |
| New vault, password or key change | `lib.create_data`, `lib.passwd_settings` |
| Secret change and recovery | `lib.commit_secret`, `lib.resume_secret_change`, `lib.discard_unused_keys` |
| Automatic backup | `backups.keep_previous_vault` (called by `lib.data_save`) |
| Backups after a secret change | `backups.reencrypt_backups` |
| Login secret | `main._existing_vault_cipher` |
| Manual backup | `lib.passwd_backup` |
| Create entry | `lib.passwd_generate`, `lib.passwd_add` |
| List and view entries | `lib.passwd_list`, `lib.has_next_page`, `lib.passwd_show` |
| Edit, reorder, delete | `lib.passwd_change_name`, `lib.passwd_change_login`, `lib.passwd_change_passwd`, `lib.passwd_first_in_list`, `lib.passwd_delete` |
| Masked input | `lib.getpass` |
| Cipher | `AESCipher.encrypt`, `AESCipher.decrypt`, `AESCipher.create_legacy_integrity`, `LegacyIntegrityError` |

## Runtime flow

1. `main` locks `data.lock` until exit. A second instance in the same directory quits.
2. If `data` exists, `resume_secret_change` adopts a key left by an interrupted change. Then
   `main` takes the secret from `data.key`, or prompts for a password without a key file.
3. If `data` is absent but `data.key`, `data.key.old`, or `data.last.backup` exists, `main`
   quits without creating a vault.
4. Otherwise `create_data` asks for a password (at least 8 characters). An empty password
   generates a random 512-byte key in a protected `data.key`.
5. `_load_vault` reads `data` and `data.integrity`, decrypts, and validates entries. A legacy
   vault needs explicit confirmation first, with a stronger warning without `data.integrity`.
   A present `data.integrity` is verified before decryption.
6. `discard_unused_keys` removes leftover keys. A legacy vault is re-saved as `PSV2`, then
   `data.integrity` is removed.
7. Menu actions change the in-memory list and persist it with `data_save`. The first save of
   a run copies the previous `data` to `data.last.backup`.

## Secret change

`commit_secret` keeps a usable key on disk at every step:

- New key: write `data.key.new`, save the vault, rename it to `data.key`.
- New password: rename `data.key` to `data.key.old`, save the vault, delete `data.key.old`.

`OSError` rolls the change back. After a crash, the next start finishes or undoes it.
`passwd_settings` then re-encrypts readable `PSV2` backups with the new secret.

## Formats

**Vault JSON:** `{"version": 2, "data": [entry, ...]}`. The loader also accepts a bare list.

| Entry field | Type | Default when missing |
| --- | --- | --- |
| `name` | string | required |
| `passwd` | string | required |
| `login` | string or `false` | `false` |
| `date` | integer Unix time | `0` |

**Encrypted files**

- `PSV2` vault: `PSV2`, random salt (16 bytes), random nonce (12), ciphertext, GCM tag (16).
  The key is PBKDF2-SHA256, 600000 iterations, 32 bytes.
- Legacy vault: IV (16), AES-CBC ciphertext. The key is SHA-256 of the secret.
- `data.integrity`: `PSI1`, salt (16), HMAC-SHA256 (32) over the legacy vault.

**Backups:** `data.<timestamp>.backup`, with a `-<n>` suffix on name collision. A new backup
is decrypted once to verify it and removed if that fails.

## Tests

| File | Covers |
| --- | --- |
| `tests/test_aes_cipher.py` | GCM, tamper and truncation rejection, legacy CBC |
| `tests/test_backup.py` | Manual backup naming and failed verification |
| `tests/test_backups.py` | Automatic backup and re-encryption |
| `tests/test_getpass.py` | Unicode input, backspace, cancel, unreadable input |
| `tests/test_instance_lock.py` | Lock refusal and reuse |
| `tests/test_key_permissions.py` | Key writing, reading, and ACL |
| `tests/test_main.py` | Legacy confirmation, load errors, startup guards |
| `tests/test_pagination.py` | List paging |
| `tests/test_secret_change.py` | Recovery from an interrupted secret change |
| `tests/test_settings.py` | Password or key change, confirmation, rollback |
