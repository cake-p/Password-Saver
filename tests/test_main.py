import io
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

from src import main


class MainFileReadErrorTests(unittest.TestCase):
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


if __name__ == '__main__':
    unittest.main()
