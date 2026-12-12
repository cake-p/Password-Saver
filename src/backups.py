"""Automatic vault backup, and backups that stay readable after a secret change."""
import re
from os import listdir
from os.path import abspath, exists

from src.AESCipher import AESCipher
from src.atomic_write import write_atomically


BACKUP_NAME = re.compile(r'data\.(last|\d+(-\d+)?)\.backup')

# Vaults already copied during this run, so a later save keeps that first copy.
_kept_vaults = set()


def keep_previous_vault():
    """Copy `data` to data.last.backup before its first change in this run."""
    vault = abspath('data')
    if vault in _kept_vaults or not exists(vault):
        return
    with open(vault, 'rb') as vault_file:
        contents = vault_file.read()
    write_atomically(contents, 'data.last.backup')
    _kept_vaults.add(vault)


def reencrypt_backups(old_crypto, new_crypto):
    """Move readable backups to the new secret and return (updated, skipped).

    Legacy CBC backups are skipped: saving them again would present
    unauthenticated data as authenticated.
    """
    updated = skipped = 0
    for name in sorted(listdir('.')):
        if not BACKUP_NAME.fullmatch(name):
            continue
        try:
            with open(name, 'rb') as backup_file:
                contents = backup_file.read()
            if not contents.startswith(AESCipher.FORMAT_MARKER):
                skipped += 1
                continue
            write_atomically(new_crypto.encrypt(old_crypto.decrypt(contents)), name)
            updated += 1
        except (OSError, ValueError):
            skipped += 1
    return updated, skipped
