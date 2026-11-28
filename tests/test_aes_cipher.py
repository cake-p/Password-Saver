import unittest
from hashlib import sha256
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad
from src.AESCipher import AESCipher
class AESCipherTests(unittest.TestCase):
    def test_authenticated_round_trip_and_tamper_rejection(self):
        cipher = AESCipher(b'test password')
        encrypted = cipher.encrypt('secret')
        self.assertEqual(cipher.decrypt(encrypted), 'secret')
        tampered = bytearray(encrypted)
        tampered[-1] ^= 1
        with self.assertRaises(ValueError):
            cipher.decrypt(bytes(tampered))

    def test_legacy_cbc_data_can_be_decrypted_for_migration(self):
        key = b'legacy password'
        iv = get_random_bytes(AES.block_size)
        legacy_cipher = AES.new(sha256(key).digest(), AES.MODE_CBC, iv)
        encrypted = iv + legacy_cipher.encrypt(pad(b'legacy secret', AES.block_size))
        cipher = AESCipher(key)
        self.assertEqual(cipher.decrypt(encrypted), 'legacy secret')
        self.assertTrue(cipher.legacy_data)

if __name__ == '__main__':
    unittest.main()
