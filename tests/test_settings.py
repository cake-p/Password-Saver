import os
import tempfile
import unittest
from unittest.mock import patch

from src import lib


class PasswordSettingsTests(unittest.TestCase):
    @patch('src.lib.system')
    @patch('src.lib.getch', side_effect=[b'1', b'x'])
    @patch('src.lib.create_data')
    @patch('src.lib.reencrypt_backups', return_value=(0, 0))
    def test_password_change_returns_new_cipher(
            self, reencrypt, create_data, _getch, _system):
        current_crypto = object()
        new_crypto = object()
        create_data.return_value = new_crypto

        result = lib.passwd_settings(current_crypto, [])

        self.assertIs(result, new_crypto)
        create_data.assert_called_once_with([])
        reencrypt.assert_called_once_with(current_crypto, new_crypto)

    @patch('src.lib.system')
    @patch('src.lib.getch', return_value=b'0')
    def test_leaving_settings_keeps_current_cipher(self, _getch, _system):
        current_crypto = object()

        result = lib.passwd_settings(current_crypto, [])

        self.assertIs(result, current_crypto)

    @patch('src.lib.secure_key_file')
    @patch('src.lib.remove', side_effect=OSError('cannot remove key'))
    @patch('src.lib.getpass', side_effect=['new password', 'new password'])
    @patch('src.lib.system')
    def test_failed_key_removal_restores_previous_vault(
            self, _system, _getpass, _remove, _secure_key_file):
        with tempfile.TemporaryDirectory() as directory:
            current_directory = os.getcwd()
            os.chdir(directory)
            try:
                data = [{'name': 'example', 'login': False, 'passwd': 'secret'}]
                lib.data_save(lib.AESCipher(b'old key'), data)
                lib.write_key(b'old key')
                with open('data', 'rb') as data_file:
                    old_data = data_file.read()

                with self.assertRaises(OSError):
                    lib.create_data(data)

                with open('data', 'rb') as data_file:
                    self.assertEqual(data_file.read(), old_data)
                with open('data.key', 'rb') as key_file:
                    self.assertEqual(key_file.read(), b'old key')
            finally:
                os.chdir(current_directory)

    @patch('src.lib.secure_key_file')
    @patch('src.lib.data_save', side_effect=OSError('cannot save vault'))
    @patch('src.lib.get_random_bytes', return_value=b'new generated key')
    @patch('src.lib.getpass', return_value='')
    @patch('src.lib.system')
    def test_failed_vault_save_keeps_previous_key(
            self, _system, _getpass, _get_random_bytes, _data_save,
            _secure_key_file):
        with tempfile.TemporaryDirectory() as directory:
            current_directory = os.getcwd()
            os.chdir(directory)
            try:
                data = [{'name': 'example', 'login': False, 'passwd': 'secret'}]
                with open('data', 'wb') as data_file:
                    data_file.write(b'previous vault')
                lib.write_key(b'old key')

                with self.assertRaises(OSError):
                    lib.create_data(data)

                with open('data', 'rb') as data_file:
                    self.assertEqual(data_file.read(), b'previous vault')
                with open('data.key', 'rb') as key_file:
                    self.assertEqual(key_file.read(), b'old key')
            finally:
                os.chdir(current_directory)

    @patch('src.lib.secure_key_file')
    @patch('src.lib.write_key', side_effect=OSError('cannot write key'))
    @patch('src.lib.get_random_bytes', return_value=b'new generated key')
    @patch('src.lib.getpass', return_value='')
    @patch('src.lib.system')
    def test_failed_key_write_restores_previous_vault(
            self, _system, _getpass, _get_random_bytes, _write_key,
            _secure_key_file):
        with tempfile.TemporaryDirectory() as directory:
            current_directory = os.getcwd()
            os.chdir(directory)
            try:
                data = [{'name': 'example', 'login': False, 'passwd': 'secret'}]
                lib.data_save(lib.AESCipher(b'old key'), data)
                with open('data.key', 'wb') as key_file:
                    key_file.write(b'old key')
                with open('data', 'rb') as data_file:
                    old_data = data_file.read()

                with self.assertRaises(OSError):
                    lib.create_data(data)

                with open('data', 'rb') as data_file:
                    self.assertEqual(data_file.read(), old_data)
                with open('data.key', 'rb') as key_file:
                    self.assertEqual(key_file.read(), b'old key')
            finally:
                os.chdir(current_directory)


@patch('src.lib.secure_key_file')
@patch('src.lib.system')
class NewSecretPromptTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(directory.name)
        lib.data_save(lib.AESCipher(b'old password'), [])
        with open('data', 'rb') as data_file:
            self.old_vault = data_file.read()

    def _assert_vault_unchanged(self):
        with open('data', 'rb') as data_file:
            self.assertEqual(data_file.read(), self.old_vault)
        self.assertFalse(os.path.exists('data.key'))

    @patch('builtins.input', return_value='')
    @patch('src.lib.getpass', return_value='')
    def test_removing_the_password_needs_confirmation(
            self, _getpass, _input, _system, _secure):
        self.assertFalse(lib.create_data([]))

        self._assert_vault_unchanged()

    @patch('builtins.input', return_value='да')
    @patch('src.lib.getpass', return_value='')
    def test_confirmed_removal_creates_a_key(
            self, _getpass, _input, _system, _secure):
        self.assertTrue(lib.create_data([]))

        self.assertTrue(os.path.exists('data.key'))

    @patch('src.lib.getpass', return_value=None)
    def test_cancel_changes_nothing(self, _getpass, _system, _secure):
        self.assertFalse(lib.create_data([]))

        self._assert_vault_unchanged()

    @patch('src.lib.getpass', side_effect=['1234567', '12345678', '12345678'])
    def test_short_password_is_asked_again(self, getpass, _system, _secure):
        crypto = lib.create_data([])

        self.assertEqual(crypto.key, b'12345678')
        self.assertEqual(getpass.call_count, 3)

    @patch('src.lib.getch', side_effect=[b'1', b'x'])
    @patch('src.lib.getpass', return_value='new password')
    def test_password_change_keeps_backups_readable(
            self, _getpass, _getch, _system, _secure):
        old = lib.AESCipher(b'old password')
        lib.data_save(old, [], 'data.1.backup')

        new = lib.passwd_settings(old, [])

        for name in ('data.1.backup', 'data.last.backup'):
            with open(name, 'rb') as backup_file:
                self.assertTrue(new.decrypt(backup_file.read()))

    @patch('builtins.input', return_value='name')
    @patch('src.lib.getpass', return_value=None)
    def test_cancelled_entry_is_not_added(
            self, _getpass, _input, _system, _secure):
        data = []

        self.assertFalse(lib.passwd_add(None, data))

        self.assertEqual(data, [])


if __name__ == '__main__':
    unittest.main()
