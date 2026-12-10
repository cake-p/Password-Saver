import os
import tempfile
import unittest
from unittest.mock import patch
from src import lib
class BackupVerificationTests(unittest.TestCase):
    @patch('src.lib.getch')
    @patch('src.lib.system')
    @patch('src.lib.open', create=True)
    @patch('src.lib.data_save')
    @patch('src.lib.exists', side_effect=[True, True, False, True])
    @patch('src.lib.time', return_value=1234567890)
    def test_existing_backup_names_get_unique_suffixes(
            self, _time, _exists, data_save, open_file, _system, _getch):
        open_file.return_value.__enter__.return_value.read.return_value = b''
        cipher = type('Cipher', (), {'decrypt': lambda _self, _data: ''})()
        lib.passwd_backup(cipher, [])

        self.assertEqual(data_save.call_args[0][2], 'data.1234567890-2.backup')

    @patch('src.lib.getch')
    @patch('src.lib.system')
    @patch('src.lib.time', return_value=1234567890)
    def test_failed_verification_removes_new_backup(self, _time, _system, _getch):
        class InvalidCipher:
            def encrypt(self, _plaintext):
                return b'invalid encrypted data'

            def decrypt(self, _ciphertext):
                raise ValueError('verification failed')

        with tempfile.TemporaryDirectory() as directory:
            current_directory = os.getcwd()
            os.chdir(directory)
            try:
                lib.passwd_backup(InvalidCipher(), [])
                self.assertEqual(os.listdir(directory), [])
            finally:
                os.chdir(current_directory)

if __name__ == '__main__':
    unittest.main()
