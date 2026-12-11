import unittest
from hashlib import sha256
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad
from src.AESCipher import AESCipher, LegacyIntegrityError
class AESCipherTests(unittest.TestCase):
    def test_authenticated_round_trip_and_tamper_rejection(self):
        cipher = AESCipher(b'test password')
        encrypted = cipher.encrypt('secret')
        self.assertEqual(cipher.decrypt(encrypted), 'secret')
        tampered = bytearray(encrypted)
        tampered[-1] ^= 1
        with self.assertRaises(ValueError):
            cipher.decrypt(bytes(tampered))

    def test_truncated_gcm_container_is_rejected_cleanly(self):
        cipher = AESCipher(b'test password')
        truncated = AESCipher.FORMAT_MARKER + b'\x00' * 10
        with self.assertRaisesRegex(ValueError, 'Invalid encrypted data'):
            cipher.decrypt(truncated)

    def test_legacy_cbc_data_can_be_decrypted_for_migration(self):
        key = b'legacy password'
        iv = get_random_bytes(AES.block_size)
        legacy_cipher = AES.new(sha256(key).digest(), AES.MODE_CBC, iv)
        encrypted = iv + legacy_cipher.encrypt(pad(b'legacy secret', AES.block_size))
        cipher = AESCipher(key)
        sidecar = cipher.create_legacy_integrity(encrypted)
        self.assertEqual(cipher.decrypt(encrypted, sidecar), 'legacy secret')
        self.assertTrue(cipher.legacy_data)
        self.assertTrue(cipher.legacy_authenticated)

    def test_legacy_cbc_without_sidecar_is_rejected(self):
        key = b'legacy password'
        iv = get_random_bytes(AES.block_size)
        legacy_cipher = AES.new(sha256(key).digest(), AES.MODE_CBC, iv)
        encrypted = iv + legacy_cipher.encrypt(pad(b'legacy secret', AES.block_size))
        cipher = AESCipher(key)
        with self.assertRaises(LegacyIntegrityError):
            cipher.decrypt(encrypted)
        self.assertFalse(cipher.legacy_data)
        self.assertFalse(cipher.legacy_authenticated)

    def test_legacy_cbc_without_sidecar_requires_explicit_opt_in(self):
        key = b'legacy password'
        iv = get_random_bytes(AES.block_size)
        legacy_cipher = AES.new(sha256(key).digest(), AES.MODE_CBC, iv)
        encrypted = iv + legacy_cipher.encrypt(pad(b'legacy secret', AES.block_size))
        cipher = AESCipher(key)

        self.assertEqual(
            cipher.decrypt(encrypted, allow_unauthenticated_legacy=True),
            'legacy secret',
        )
        self.assertTrue(cipher.legacy_data)
        self.assertFalse(cipher.legacy_authenticated)

    def test_authenticated_legacy_cbc_can_be_migrated(self):
        key = b'legacy password'
        iv = get_random_bytes(AES.block_size)
        legacy_cipher = AES.new(sha256(key).digest(), AES.MODE_CBC, iv)
        encrypted = iv + legacy_cipher.encrypt(pad(b'legacy secret', AES.block_size))
        cipher = AESCipher(key)
        sidecar = cipher.create_legacy_integrity(encrypted)
        self.assertEqual(cipher.decrypt(encrypted, sidecar), 'legacy secret')
        self.assertTrue(cipher.legacy_data)
        self.assertTrue(cipher.legacy_authenticated)

        migrated = cipher.encrypt('legacy secret')
        self.assertTrue(migrated.startswith(AESCipher.FORMAT_MARKER))
        self.assertEqual(cipher.decrypt(migrated), 'legacy secret')

    def test_legacy_cbc_tampering_is_rejected(self):
        key = b'legacy password'
        iv = get_random_bytes(AES.block_size)
        legacy_cipher = AES.new(sha256(key).digest(), AES.MODE_CBC, iv)
        encrypted = iv + legacy_cipher.encrypt(pad(b'legacy secret', AES.block_size))
        sidecar = AESCipher(key).create_legacy_integrity(encrypted)
        tampered = bytearray(encrypted)
        tampered[-16] ^= 1
        with self.assertRaises(ValueError):
            AESCipher(key).decrypt(bytes(tampered), sidecar)

if __name__ == '__main__':
    unittest.main()
