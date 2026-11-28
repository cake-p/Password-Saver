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


if __name__ == '__main__':
    unittest.main()
