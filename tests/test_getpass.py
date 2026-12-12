import unittest
from unittest.mock import patch

from src import lib


class GetpassTests(unittest.TestCase):
    @patch('src.lib.getwch', side_effect=['П', 'я', '№', '\r'])
    def test_reads_cyrillic_and_unicode_symbols(self, _getwch):
        self.assertEqual(lib.getpass(), 'Пя№')

    @patch('src.lib.getwch', side_effect=[
        'я', '\ud83d', '\udd12', '\x08', '№', '\r'
    ])
    def test_backspace_removes_unicode_codepoint(self, _getwch):
        self.assertEqual(lib.getpass(), 'я№')

    @patch('src.lib.getwch', side_effect=['a', '\x1b'])
    def test_escape_cancels_a_new_password(self, _getwch):
        self.assertIsNone(lib.getpass(new_password=True))

    @patch('src.lib.getch')
    @patch('src.lib.getwch', side_effect=['v', '\xe0', 'b', '\r'])
    def test_new_password_with_unreadable_input_is_rejected(self, _getwch, getch):
        self.assertIsNone(lib.getpass(new_password=True))
        getch.assert_called_once_with()

    @patch('src.lib.getwch', side_effect=['a', '\xe0', 'H', '\x1b', 'b', '\r'])
    def test_login_input_is_parsed_as_before(self, _getwch):
        self.assertEqual(lib.getpass(), 'ab')

    @patch('src.lib.getwch', side_effect=['a', '\x00', ';', 'b', '\r'])
    def test_function_keys_are_ignored_in_a_new_password(self, _getwch):
        self.assertEqual(lib.getpass(new_password=True), 'ab')


if __name__ == '__main__':
    unittest.main()
