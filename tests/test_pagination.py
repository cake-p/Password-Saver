import unittest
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

if __name__ == '__main__':
    unittest.main()
