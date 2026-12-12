import os
import tempfile
import unittest
from os import replace
from unittest.mock import patch

from src import lib, main
from src.AESCipher import AESCipher


class Crash(BaseException):
    """Stops the program without running any OSError rollback."""


def read(path):
    with open(path, 'rb') as source:
        return source.read()


def crash_before_key_promotion(source, destination):
    if destination == 'data.key':
        raise Crash
    replace(source, destination)


@patch('src.lib.secure_key_file')
class InterruptedSecretChangeTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(directory.name)

    def _create_key_vault(self):
        with patch('src.lib.secure_key_file'):
            lib.write_key(b'old key')
            lib.data_save(AESCipher(b'old key'), [])

    def _interrupt(self, target, side_effect, new_key):
        crypto = AESCipher(new_key or b'new password')
        with patch(target, side_effect=side_effect), self.assertRaises(Crash):
            lib.commit_secret(crypto, [], new_key)
        lib.resume_secret_change()

    def test_new_key_is_dropped_if_the_vault_was_not_saved(self, _secure):
        self._create_key_vault()

        self._interrupt('src.lib.data_save', Crash, b'new key')
        lib.discard_unused_keys()

        self.assertEqual(read('data.key'), b'old key')
        self.assertFalse(os.path.exists('data.key.new'))

    def test_new_key_is_adopted_if_the_vault_was_saved(self, _secure):
        self._create_key_vault()

        self._interrupt('src.lib.replace', crash_before_key_promotion, b'new key')

        self.assertEqual(read('data.key'), b'new key')
        self.assertFalse(os.path.exists('data.key.new'))

    def test_old_key_returns_if_the_password_was_not_saved(self, _secure):
        self._create_key_vault()

        self._interrupt('src.lib.data_save', Crash, None)

        self.assertEqual(read('data.key'), b'old key')

    def test_old_key_is_dropped_if_the_password_was_saved(self, _secure):
        self._create_key_vault()

        self._interrupt('src.lib.remove', Crash, None)
        lib.discard_unused_keys()

        self.assertFalse(os.path.exists('data.key'))
        self.assertFalse(os.path.exists('data.key.old'))
        self.assertEqual(AESCipher(b'new password').decrypt(read('data'))[0], '{')

    @patch('src.main.system')
    @patch('src.main.getch', return_value=b'0')
    @patch('src.main.acquire_instance_lock', return_value=0)
    def test_startup_finishes_an_interrupted_change(
            self, _lock, _getch, _system, _secure):
        self._create_key_vault()
        with patch('src.lib.replace', side_effect=crash_before_key_promotion), \
                self.assertRaises(Crash):
            lib.commit_secret(AESCipher(b'new key'), [], b'new key')

        with patch('builtins.print'), self.assertRaises(SystemExit):
            main.main()

        self.assertEqual(read('data.key'), b'new key')
        self.assertFalse(os.path.exists('data.key.new'))


if __name__ == '__main__':
    unittest.main()
