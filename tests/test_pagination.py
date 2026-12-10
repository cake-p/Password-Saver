import unittest
from unittest.mock import call, patch
from src import lib
from src.lib import has_next_page
class PaginationTests(unittest.TestCase):
    def test_next_page_exists_only_when_entries_remain(self):
        cases = [
            (0, 0, False),
            (7, 0, False),
            (8, 0, True),
            (14, 1, False),
            (15, 1, True),
            (21, 2, False),
            (22, 2, True),
        ]
        for entry_count, page, expected in cases:
            with self.subTest(entry_count=entry_count, page=page):
                self.assertEqual(has_next_page([None] * entry_count, page), expected)

    @patch('src.lib.system')
    @patch('src.lib.passwd_show')
    @patch('src.lib.getch', side_effect=[b'9', b'1'])
    def test_page_navigation_selects_the_first_entry_on_next_page(
            self, _getch, show_entry, _system):
        data = [{'name': 'entry {}'.format(index)} for index in range(8)]

        lib.passwd_list(None, data)

        show_entry.assert_called_once_with(None, data, 7)

if __name__ == '__main__':
    unittest.main()
