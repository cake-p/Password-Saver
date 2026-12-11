from hashlib import pbkdf2_hmac, sha256
from hmac import compare_digest, new as hmac_new

from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import unpad


class LegacyIntegrityError(ValueError):
    pass


class AESCipher:
    FORMAT_MARKER = b'PSV2'
    KDF_ITERATIONS = 600000
    SALT_SIZE = 16
    NONCE_SIZE = 12
    LEGACY_INTEGRITY_MARKER = b'PSI1'
    INTEGRITY_SIZE = 32

    def __init__(self, key):
        if isinstance(key, str):
            key = key.encode('utf-8')
        if not isinstance(key, (bytes, bytearray)):
            raise TypeError('Encryption key must be bytes or str')
        key = bytes(key)
        if not key:
            raise ValueError('Encryption key must not be empty')
        self.key = key
        self.legacy_data = False
        self.legacy_authenticated = False

    def _derive_key(self, salt):
        return pbkdf2_hmac('sha256', self.key, salt, self.KDF_ITERATIONS, dklen=32)

    def encrypt(self, data):
        if not isinstance(data, str):
            raise TypeError('Encrypted data must be text')
        salt = get_random_bytes(self.SALT_SIZE)
        nonce = get_random_bytes(self.NONCE_SIZE)
        cipher = AES.new(self._derive_key(salt), AES.MODE_GCM, nonce=nonce)
        ciphertext, tag = cipher.encrypt_and_digest(data.encode('utf-8'))
        self.legacy_data = False
        return self.FORMAT_MARKER + salt + nonce + ciphertext + tag

    def create_legacy_integrity(self, data):
        """Create a detached integrity value for a legacy CBC file.

        A value created from an already-tampered legacy file cannot establish
        its original authenticity; it only protects it against later changes.
        """
        salt = get_random_bytes(self.SALT_SIZE)
        integrity_key = self._derive_key(salt)
        tag = hmac_new(integrity_key, b'PasswordSaver legacy CBC' + data,
                       'sha256').digest()
        return self.LEGACY_INTEGRITY_MARKER + salt + tag
    def decrypt(self, data, legacy_integrity=None,
                allow_unauthenticated_legacy=False):
        self.legacy_authenticated = False
        self.legacy_data = False
        if data.startswith(self.FORMAT_MARKER):
            minimum_size = (len(self.FORMAT_MARKER) + self.SALT_SIZE +
                            self.NONCE_SIZE + AES.block_size)
            if len(data) < minimum_size:
                raise ValueError('Invalid encrypted data')
            start = len(self.FORMAT_MARKER)
            salt = data[start:start + self.SALT_SIZE]
            nonce_start = start + self.SALT_SIZE
            nonce = data[nonce_start:nonce_start + self.NONCE_SIZE]
            ciphertext = data[nonce_start + self.NONCE_SIZE:-AES.block_size]
            tag = data[-AES.block_size:]
            if len(salt) != self.SALT_SIZE or len(nonce) != self.NONCE_SIZE:
                raise ValueError('Invalid encrypted data')
            cipher = AES.new(self._derive_key(salt), AES.MODE_GCM, nonce=nonce)
            plaintext = cipher.decrypt_and_verify(ciphertext, tag)
            self.legacy_data = False
            return plaintext.decode('utf-8')

        if legacy_integrity is None:
            if not allow_unauthenticated_legacy:
                raise LegacyIntegrityError(
                    'Legacy CBC data requires explicit unauthenticated access'
                )
        else:
            expected_size = (len(self.LEGACY_INTEGRITY_MARKER) +
                             self.SALT_SIZE + self.INTEGRITY_SIZE)
            if (len(legacy_integrity) != expected_size or
                    not legacy_integrity.startswith(self.LEGACY_INTEGRITY_MARKER)):
                raise LegacyIntegrityError('Invalid legacy integrity data')
            start = len(self.LEGACY_INTEGRITY_MARKER)
            salt = legacy_integrity[start:start + self.SALT_SIZE]
            tag = legacy_integrity[start + self.SALT_SIZE:]
            integrity_key = self._derive_key(salt)
            expected_tag = hmac_new(
                integrity_key, b'PasswordSaver legacy CBC' + data, 'sha256'
            ).digest()
            if not compare_digest(tag, expected_tag):
                raise LegacyIntegrityError('Legacy integrity check failed')
            self.legacy_authenticated = True
        iv = data[:AES.block_size]
        cipher = AES.new(sha256(self.key).digest(), AES.MODE_CBC, iv)
        plaintext = unpad(cipher.decrypt(data[AES.block_size:]), AES.block_size)
        self.legacy_data = True
        return plaintext.decode('utf-8')
