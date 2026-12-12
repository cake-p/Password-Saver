import io
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest.mock import Mock, patch

from src import main


class MainFileReadErrorTests(unittest.TestCase):
    def setUp(self):
        # main() must not create a real data.lock in the repository during tests.
        patcher = patch('src.main.acquire_instance_lock', return_value=0)
        patcher.start()
        self.addCleanup(patcher.stop)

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


@patch('src.main.system')
@patch('src.main.getch')
@patch('src.main.lib.create_data', return_value=False)
@patch('src.main.acquire_instance_lock', return_value=0)
class StartupSafetyTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(directory.name)

    def _run_until_exit(self):
        output = io.StringIO()
        with redirect_stdout(output), self.assertRaises(SystemExit):
            main.main()
        return output.getvalue()

    def test_missing_vault_with_recovery_file_is_not_replaced(
            self, _lock, create_data, getch, _system):
        for name in ('data.key', 'data.key.old', 'data.last.backup'):
            with self.subTest(name=name):
                with open(name, 'wb') as recovery_file:
                    recovery_file.write(b'keep me')

                output = self._run_until_exit()

                create_data.assert_not_called()
                getch.assert_called()
                self.assertIn(name, output)
                with open(name, 'rb') as recovery_file:
                    self.assertEqual(recovery_file.read(), b'keep me')
                os.remove(name)

    def test_empty_login_password_is_reported(
            self, _lock, _create_data, getch, _system):
        with open('data', 'wb') as data_file:
            data_file.write(b'PSV2 vault')

        with patch('src.main.lib.getpass', return_value=''):
            output = self._run_until_exit()

        self.assertIn('не может быть пустым', output)
        getch.assert_called_once_with()

    def test_empty_key_file_is_reported(
            self, _lock, _create_data, getch, _system):
        open('data', 'wb').close()
        open('data.key', 'wb').close()

        with patch('src.lib.secure_key_file'):
            output = self._run_until_exit()

        self.assertIn('data.key пуст', output)
        getch.assert_called_once_with()

    def test_empty_directory_still_creates_a_vault(
            self, _lock, create_data, _getch, _system):
        self._run_until_exit()

        create_data.assert_called_once_with()

    def test_second_instance_exits_before_touching_the_vault(
            self, lock, create_data, getch, _system):
        lock.return_value = None

        output = self._run_until_exit()

        self.assertIn('уже запущена', output)
        create_data.assert_not_called()
        getch.assert_called_once_with()

    def test_unwritable_lock_file_is_reported(
            self, lock, create_data, getch, _system):
        lock.side_effect = OSError('access denied')

        output = self._run_until_exit()

        self.assertIn('data.lock', output)
        create_data.assert_not_called()
        getch.assert_called_once_with()


if __name__ == '__main__':
    unittest.main()
