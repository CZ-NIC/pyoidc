import os

import pytest

from oic.utils.aes import AEAD, AESError, decrypt, encrypt


def test_encrypt_decrypt():
    key_ = b"1234523451234545"  # 16 byte key
    # Iff padded the message doesn't have to be multiple of 16 in length
    msg_ = "ToBeOrNotTobe W.S."
    iv_ = os.urandom(16)
    encrypted_msg = encrypt(key_, msg_, iv_)
    txt = decrypt(key_, encrypted_msg, iv_)
    assert txt == msg_

    encrypted_msg = encrypt(key_, msg_, None)
    txt = decrypt(key_, encrypted_msg, None)
    assert txt == msg_


@pytest.fixture
def aead_key():
    return os.urandom(32)


@pytest.fixture
def aead_iv():
    return os.urandom(16)


@pytest.fixture
def cleartext():
    return b"secret sauce"


def test_AEAD_good(aead_key, aead_iv, cleartext):
    extra = ["some", "extra", "data"]
    k = AEAD(aead_key, aead_iv)
    for d in extra:
        k.add_associated_data(d)
    ciphertext, tag = k.encrypt_and_tag(cleartext)

    # get a fresh AEAD object
    c = AEAD(aead_key, aead_iv)
    for d in extra:
        c.add_associated_data(d)
    cleartext2 = c.decrypt_and_verify(ciphertext, tag)
    assert cleartext2 == cleartext


def test_AEAD_bad_aad(aead_key, aead_iv, cleartext):
    extra = ["some", "extra", "data"]
    k = AEAD(aead_key, aead_iv)
    for d in extra:
        k.add_associated_data(d)
    ciphertext, tag = k.encrypt_and_tag(cleartext)

    # get a fresh AEAD object
    c = AEAD(aead_key, aead_iv)
    # skip one aad item, MAC is wrong now
    for d in extra[:1]:
        c.add_associated_data(d)

    with pytest.raises(AESError):
        c.decrypt_and_verify(ciphertext, tag)


# Vectors created with pycryptodomex, which was used before cryptography.
SIV_KEY = bytes(range(32))
SIV_IV = bytes(range(100, 116))
SIV_CIPHERTEXT = bytes.fromhex("3daf68a610f474dd5d92")
SIV_TAG = bytes.fromhex("8bc6302d84d7b8588dfec37efa9fac05")


def test_AEAD_compatible_with_pycryptodomex():
    k = AEAD(SIV_KEY, SIV_IV)
    k.add_associated_data(b"1734500000")
    assert k.encrypt_and_tag(b"user=alice") == (SIV_CIPHERTEXT, SIV_TAG)

    c = AEAD(SIV_KEY, SIV_IV)
    c.add_associated_data(b"1734500000")
    assert c.decrypt_and_verify(SIV_CIPHERTEXT, SIV_TAG) == b"user=alice"


def test_AEAD_empty_cleartext(aead_key, aead_iv):
    ciphertext, tag = AEAD(aead_key, aead_iv).encrypt_and_tag(b"")
    assert ciphertext == b""
    assert AEAD(aead_key, aead_iv).decrypt_and_verify(ciphertext, tag) == b""


@pytest.mark.parametrize("tag", [b"", b"short", SIV_TAG + b"x"])
def test_AEAD_bad_tag_length(tag):
    with pytest.raises(AESError):
        AEAD(SIV_KEY, SIV_IV).decrypt_and_verify(SIV_CIPHERTEXT, tag)


def test_AEAD_unsupported_mode(aead_key, aead_iv):
    with pytest.raises(AESError):
        AEAD(aead_key, aead_iv, mode=11)  # pycryptodomex AES.MODE_GCM


@pytest.mark.parametrize(
    "alg,expected",
    [
        ("aes_128_cbc", "ed80968652c10b0f0447e7639a83773913409999aacfcf14c4f63cf3fa2eb6b1"),
        ("aes_128_cfb", "ea30621a9c005346666dfec5e7cbe2b583014611d188e36d3179c4ce5f94c710"),
    ],
)
def test_encrypt_compatible_with_pycryptodomex(alg, expected):
    iv = bytes(range(16))
    encrypted = encrypt(b"1234523451234545", "ToBeOrNotTobe W.S.", iv, alg=alg, b64enc=False)
    assert encrypted == iv + bytes.fromhex(expected)


def test_encrypt_decrypt_non_ascii():
    key_ = b"1234523451234545"
    msg_ = "Grüße, Jürgen"  # more bytes than characters
    assert decrypt(key_, encrypt(key_, msg_)) == msg_


def test_encrypt_unsupported_mode():
    with pytest.raises(AESError):
        encrypt(b"1234523451234545", "msg", alg="aes_128_xyz")
