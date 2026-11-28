import os
import re
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from src import lib


class KeyFilePermissionTests(unittest.TestCase):
    @patch('src.lib.secure_key_file')
    def test_write_key_secures_empty_temporary_file_before_writing(self, secure):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, 'data.key')

            def verify_empty_file_before_write(temp_path):
                with open(temp_path, 'rb') as key_file:
                    self.assertEqual(key_file.read(), b'')

            secure.side_effect = verify_empty_file_before_write
            lib.write_key(b'new key', path)

            with open(path, 'rb') as key_file:
                self.assertEqual(key_file.read(), b'new key')
            secure.assert_called_once()

    @patch('src.lib.secure_key_file')
    def test_read_key_applies_permissions(self, secure):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, 'data.key')
            with open(path, 'wb') as key_file:
                key_file.write(b'existing key')

            self.assertEqual(lib.read_key(path), b'existing key')

            secure.assert_called_once_with(path)

    @unittest.skipUnless(os.name == 'nt', 'Windows ACL test')
    def test_secure_key_file_removes_inherited_permissions(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, 'data.key')
            with open(path, 'wb') as key_file:
                key_file.write(b'test')

            lib.secure_key_file(path)
            result = subprocess.run(
                ['icacls', path], check=True, capture_output=True, text=True
            )

            self.assertNotIn('(I)', result.stdout)
            self.assertEqual(len(re.findall(r'\(F\)', result.stdout)), 1)


if __name__ == '__main__':
    unittest.main()
