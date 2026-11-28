from hashlib import pbkdf2_hmac, sha256

from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import unpad


class AESCipher:
    FORMAT_MARKER = b'PSV2'
    KDF_ITERATIONS = 600000
    SALT_SIZE = 16
    NONCE_SIZE = 12
    def __init__(self, key):
        self.key = key
        self.legacy_data = False
    def _derive_key(self, salt):
        return pbkdf2_hmac('sha256', self.key, salt, self.KDF_ITERATIONS, dklen=32)

    def encrypt(self, data):
        salt = get_random_bytes(self.SALT_SIZE)
        nonce = get_random_bytes(self.NONCE_SIZE)
        cipher = AES.new(self._derive_key(salt), AES.MODE_GCM, nonce=nonce)
        ciphertext, tag = cipher.encrypt_and_digest(data.encode('utf-8'))
        self.legacy_data = False
        return self.FORMAT_MARKER + salt + nonce + ciphertext + tag
    def decrypt(self, data):
        if data.startswith(self.FORMAT_MARKER):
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

        # Legacy files used SHA-256(key) with unauthenticated AES-CBC.
        iv = data[:AES.block_size]
        cipher = AES.new(sha256(self.key).digest(), AES.MODE_CBC, iv)
        plaintext = unpad(cipher.decrypt(data[AES.block_size:]), AES.block_size)
        self.legacy_data = True
        return plaintext.decode('utf-8')
