import os
import tempfile
import unittest
from unittest.mock import patch

from src import lib


class PasswordSettingsTests(unittest.TestCase):
    @patch('src.lib.system')
    @patch('src.lib.getch', side_effect=[b'1', b'x'])
    @patch('src.lib.create_data')
    def test_password_change_returns_new_cipher(self, create_data, _getch, _system):
        current_crypto = object()
        new_crypto = object()
        create_data.return_value = new_crypto

        result = lib.passwd_settings(current_crypto, [])

        self.assertIs(result, new_crypto)
        create_data.assert_called_once_with([])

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


if __name__ == '__main__':
    unittest.main()
