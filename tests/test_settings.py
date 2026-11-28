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


if __name__ == '__main__':
    unittest.main()
