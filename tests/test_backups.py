import os
import tempfile
import unittest

from src import lib
from src.AESCipher import AESCipher
from src.backups import reencrypt_backups


def read(path):
    with open(path, 'rb') as source:
        return source.read()


def write(path, contents):
    with open(path, 'wb') as target:
        target.write(contents)


class TemporaryVaultTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(directory.name)


class PreviousVaultTests(TemporaryVaultTest):
    def test_first_change_keeps_the_vault_as_it_was(self):
        write('data', b'before this run')
        cipher = AESCipher(b'test password')

        lib.data_save(cipher, [])
        lib.data_save(cipher, [])

        self.assertEqual(read('data.last.backup'), b'before this run')

    def test_new_vault_and_manual_backup_keep_nothing(self):
        cipher = AESCipher(b'test password')

        lib.data_save(cipher, [])
        lib.data_save(cipher, [], 'data.1.backup')

        self.assertFalse(os.path.exists('data.last.backup'))


class ReencryptBackupTests(TemporaryVaultTest):
    def test_only_backups_readable_with_the_old_secret_are_moved(self):
        old, new = AESCipher(b'old secret'), AESCipher(b'new secret')
        readable = ('data.last.backup', 'data.100.backup', 'data.100-1.backup')
        for name in readable:
            write(name, old.encrypt('contents'))
        untouched = {
            'data.200.backup': AESCipher(b'other secret').encrypt('contents'),
            'data.300.backup': b'legacy bytes',
            'notes.backup': old.encrypt('contents'),
        }
        for name, contents in untouched.items():
            write(name, contents)

        self.assertEqual(reencrypt_backups(old, new), (3, 2))

        for name in readable:
            self.assertEqual(new.decrypt(read(name)), 'contents')
        for name, contents in untouched.items():
            self.assertEqual(read(name), contents)


if __name__ == '__main__':
    unittest.main()
