import io
import unittest
from contextlib import redirect_stdout
from unittest.mock import Mock, patch

from src import main


class MainFileReadErrorTests(unittest.TestCase):
    @patch('src.main._confirm_legacy_migration', return_value=True)
    @patch('src.main.exists', return_value=False)
    @patch('builtins.open')
    def test_sidecarless_legacy_vault_requires_confirmation_and_opt_in(
            self, open_file, _exists, confirm):
        open_file.return_value.__enter__.return_value.read.return_value = (
            b'legacy encrypted bytes'
        )
        crypto = Mock()
        crypto.decrypt.return_value = '[]'
        crypto.legacy_data = True
        entries, migrate = main._load_vault(crypto)

        self.assertEqual(entries, [])
        self.assertTrue(migrate)
        confirm.assert_called_once_with(False)
        crypto.decrypt.assert_called_once_with(
            b'legacy encrypted bytes', None,
            allow_unauthenticated_legacy=True,
        )

    @patch('src.main._confirm_legacy_migration', return_value=False)
    @patch('src.main.exists', return_value=False)
    @patch('builtins.open')
    def test_sidecarless_legacy_vault_is_not_decrypted_without_confirmation(
            self, open_file, _exists, confirm):
        open_file.return_value.__enter__.return_value.read.return_value = (
            b'legacy encrypted bytes'
        )
        crypto = Mock()

        with self.assertRaises(SystemExit):
            main._load_vault(crypto)

        confirm.assert_called_once_with(False)
        crypto.decrypt.assert_not_called()

    @patch('src.main.system')
    @patch('src.main.exists', side_effect=[True, True])
    @patch('src.main.lib.read_key', side_effect=OSError('access denied'))
    def test_key_read_error_is_reported_and_exits(self, _read_key, _exists, _system):
        output = io.StringIO()
        with redirect_stdout(output):
            with self.assertRaises(SystemExit):
                main.main()

        self.assertIn('Не удалось прочитать файл data.key', output.getvalue())

    @patch('builtins.open')
    @patch('src.main.AESCipher', return_value=object())
    @patch('src.main.lib.getpass', return_value='password')
    @patch('src.main.system')
    @patch('src.main.exists', side_effect=[True, False])
    def test_data_read_error_is_reported_and_exits(
            self, _exists, _system, _getpass, _cipher, open_file):
        open_file.return_value.__enter__.return_value.read.side_effect = (
            OSError('access denied')
        )
        output = io.StringIO()

        with redirect_stdout(output):
            with self.assertRaises(SystemExit):
                main.main()

        self.assertIn('Не удалось прочитать файл data', output.getvalue())


    @patch('builtins.open')
    @patch('src.main.lib.read_key', return_value=b'test key')
    @patch('src.main.system')
    @patch('src.main.exists', side_effect=[True, True, False])
    def test_truncated_encrypted_vault_exits_with_safe_error(
            self, _exists, _system, _read_key, open_file):
        open_file.return_value.__enter__.return_value.read.return_value = (
            b'PSV2' + b'\x00' * 10
        )
        output = io.StringIO()

        with redirect_stdout(output):
            with self.assertRaises(SystemExit):
                main.main()

        self.assertIn('повреждённые данные хранилища', output.getvalue())

if __name__ == '__main__':
    unittest.main()
