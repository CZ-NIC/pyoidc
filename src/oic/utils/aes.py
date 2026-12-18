#!/usr/bin/env python
import os
from base64 import b64decode, b64encode
from collections.abc import Callable
from typing import Final

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESSIV

try:
    from cryptography.hazmat.decrepit.ciphers.modes import CFB8
except ImportError:  # pragma: no cover - cryptography before the decrepit modes module
    from cryptography.hazmat.primitives.ciphers.modes import CFB8  # type: ignore[attr-defined,no-redef,unused-ignore]

from oic.utils import tobytes

__author__ = "rolandh"

# "cfb" is CFB with 8-bit segments, the default of the pycryptodomex AES.MODE_CFB used before.
# "ecb" has always been mapped to CFB, it is kept that way so existing ciphertexts still decrypt.
POSTFIX_MODE: Final[dict[str, Callable[[bytes], modes.ModeWithInitializationVector]]] = {
    "cbc": modes.CBC,
    "cfb": CFB8,
    "ecb": CFB8,
}

BLOCK_SIZE: Final = 16

# Value of pycryptodomex AES.MODE_SIV, the only mode AEAD supports.
MODE_SIV: Final = 10


class AESError(Exception):
    pass


def build_cipher(
    key: bytes | str, iv: bytes | None, alg: str = "aes_128_cbc"
) -> tuple[Cipher[modes.ModeWithInitializationVector], bytes]:
    """Create cipher.

    :param key: encryption key
    :param iv: init vector, a random one is created if empty
    :param alg: cipher algorithm
    :return: A tuple of a `cryptography` Cipher instance and the init vector
    """
    _, bits, cmode = alg.split("_")

    if not iv:
        iv = os.urandom(BLOCK_SIZE)
    elif len(iv) != BLOCK_SIZE:
        raise AESError(f"IV must have the AES block size of {BLOCK_SIZE}")

    if bits not in ["128", "192", "256"]:
        raise AESError("Unsupported key length")
    if len(key) != int(bits) >> 3:
        raise AESError("Wrong Key length")

    try:
        mode = POSTFIX_MODE[cmode]
    except KeyError:
        raise AESError("Unsupported chaining mode") from None
    return Cipher(algorithms.AES(tobytes(key)), mode(tobytes(iv))), iv


def encrypt(
    key: bytes | str,
    msg: bytes | str,
    iv: bytes | None = None,
    alg: str = "aes_128_cbc",
    padding: str = "PKCS#7",
    b64enc: bool = True,
    block_size: int = BLOCK_SIZE,
) -> bytes:
    """Encrypt message.

    :param key: The encryption key
    :param msg: Message to be encrypted, a str is encoded as UTF-8
    :param iv: init vector, a random one is created if empty
    :param alg: cipher algorithm
    :param padding: Which padding that should be used
    :param b64enc: Whether the result should be base64encoded
    :param block_size: If PKCS#7 padding which block size to use
    :return: The init vector followed by the encrypted message
    """
    if padding == "PKCS#7":
        _block_size = block_size
    elif padding == "PKCS#5":
        _block_size = 8
    else:
        _block_size = 0

    data = tobytes(msg)
    if _block_size:
        plen = _block_size - (len(data) % _block_size)
        data += bytes([plen]) * plen

    cipher, iv = build_cipher(tobytes(key), iv, alg)
    encryptor = cipher.encryptor()
    cmsg = iv + encryptor.update(data) + encryptor.finalize()
    if b64enc:
        return b64encode(cmsg)
    else:
        return cmsg


def decrypt(
    key: bytes | str,
    msg: bytes | str,
    iv: bytes | None = None,
    padding: str = "PKCS#7",
    b64dec: bool = True,
) -> str:
    """Decrypt the message.

    :param key: The encryption key
    :param msg: Message to be decrypted, base64 encoded if `b64dec` is set
    :param iv: init vector
    :param padding: Which padding was used
    :param b64dec: Whether the message is base64encoded
    :return: The decrypted message
    """
    if b64dec:
        data = b64decode(msg)
    else:
        data = tobytes(msg)

    cipher, iv = build_cipher(key, iv)
    decryptor = cipher.decryptor()
    res = (decryptor.update(data) + decryptor.finalize())[BLOCK_SIZE:]
    if padding in ["PKCS#5", "PKCS#7"]:
        res = res[: -res[-1]]
    return res.decode("utf-8")


class AEAD:
    """Authenticated Encryption with Associated Data Wrapper.

    This does encryption and integrity check in one
    operation, so you do not need to combine HMAC + encryption
    yourself.

    It uses AES-SIV (RFC 5297); the init vector is used as the last
    associated data component, as in pycryptodomex, so the output
    is compatible with earlier versions.

    :param key: The key to use for encryption.
    :param iv: The initialization vector.
    :param mode: Must be `MODE_SIV`, other modes are not supported.

    Your key and initialization vectors should be created from random bytes
    of sufficient length. You need one of:

        - 256-bit key, 128-bit IV to use AES-128
        - 384-bit key, 192-bit IV to use AES-192
        - 512-bit key, 256-bit IV to use AES-256

    """

    def __init__(self, key: bytes, iv: bytes, mode: int = MODE_SIV) -> None:
        assert isinstance(key, bytes)  # nosec
        assert isinstance(iv, bytes)  # nosec
        if mode != MODE_SIV:
            raise AESError("Only the SIV mode is supported")
        self.key = key
        self.mode = mode
        self.iv = iv
        self.kernel = AESSIV(self.key)
        self._associated_data: list[bytes] = []

    def add_associated_data(self, data: bytes | str) -> None:
        """Add data to include in the MAC.

        This data is protected by the MAC but not encrypted.

        :param data: data to add in the MAC calculation, a str is encoded as UTF-8
        """
        if isinstance(data, str):
            data = data.encode("utf-8")
        self._associated_data.append(data)

    def _aad(self) -> list[bytes]:
        return [*self._associated_data, self.iv]

    def encrypt_and_tag(self, cleardata: bytes) -> tuple[bytes, bytes]:
        """Encrypt the given data.

        Encrypts the given data and returns the encrypted
        data and the MAC to later verify and decrypt the data.

        :param cleardata: data to encrypt
        :returns: 2-tuple of encrypted data and MAC
        """
        assert isinstance(cleardata, bytes)  # nosec
        out = self.kernel.encrypt(cleardata, self._aad())
        return out[BLOCK_SIZE:], out[:BLOCK_SIZE]

    def decrypt_and_verify(self, cipherdata: bytes, tag: bytes) -> bytes:
        """Decrypt and verify.

        Checks the integrity against the tag and decrypts the
        data. Any associated data used during encryption
        needs to be added before calling this too.

        :param cipherdata: The encrypted data
        :param tag: The MAC tag
        :raises AESError: if the verification fails
        :return: The decrypted data
        """
        assert isinstance(cipherdata, bytes)  # nosec
        assert isinstance(tag, bytes)  # nosec
        if len(tag) != BLOCK_SIZE:
            raise AESError("Failed to verify data")
        try:
            return self.kernel.decrypt(tag + cipherdata, self._aad())
        except (InvalidTag, ValueError):
            raise AESError("Failed to verify data") from None
