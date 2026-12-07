import os

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from oic.jose import BadSignature, Key, KeyNotFound, UnsupportedAlgorithm, encrypt, key_from_jwk, key_from_pem
from oic.utils.jwt import JWT
from oic.utils.keystore import KeyStore

__author__ = "roland"


BASE_PATH = os.path.abspath(os.path.join(os.path.dirname(__file__), "data/keys"))

issuer = "https://fedop.example.org"


def _with(key: Key, **members: str) -> Key:
    return key_from_jwk({**key.to_dict(private=True), **members})


def _ec_key() -> Key:
    native = ec.generate_private_key(ec.SECP256R1())
    return key_from_pem(
        native.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
    )


def _rsa_key() -> Key:
    with open(os.path.join(BASE_PATH, "cert.key"), "rb") as f:
        return key_from_pem(f.read())


def _keyjar() -> KeyStore:
    keyjar = KeyStore()
    keyjar.add_keys(
        "",
        [
            _with(_rsa_key(), use="sig", kid="rsa-sig"),
            _with(_rsa_key(), use="enc", kid="rsa-enc"),
            _with(_ec_key(), use="sig", kid="ec-sig"),
            _with(_ec_key(), use="enc", kid="ec-enc"),
        ],
    )
    return keyjar


def _eq(l1, l2):
    return set(l1) == set(l2)


def test_jwt_pack():
    _jwt = JWT(_keyjar(), lifetime=3600, iss=issuer).pack()

    assert _jwt
    assert len(_jwt.split(".")) == 3


def test_jwt_pack_and_unpack():
    srv = JWT(_keyjar(), iss=issuer)
    _jwt = srv.pack(sub="sub")

    info = srv.unpack(_jwt)

    assert _eq(info.keys(), ["jti", "iat", "exp", "iss", "sub", "kid"])
    assert info["kid"] == "rsa-sig"


def test_jwt_pack_with_kid():
    srv = JWT(_keyjar(), iss=issuer, sign_alg="ES256")
    _jwt = srv.pack(kid="ec-sig", sub="sub")

    assert srv.unpack(_jwt)["kid"] == "ec-sig"


def test_jwt_pack_unknown_kid():
    with pytest.raises(KeyNotFound):
        JWT(_keyjar(), iss=issuer).pack(kid="unknown")


def test_jwt_encrypted_round_trip():
    srv = JWT(_keyjar(), iss=issuer, encrypt=True)
    _jwt = srv.pack(sub="sub")

    assert len(_jwt.split(".")) == 5
    assert srv.unpack(_jwt)["sub"] == "sub"


def test_jwt_rsa1_5_rejected_by_default():
    with pytest.raises(UnsupportedAlgorithm):
        JWT(_keyjar(), iss=issuer, encrypt=True, enc_alg="RSA1_5").pack(sub="sub")


@pytest.mark.filterwarnings("ignore::UserWarning")
def test_jwt_rsa1_5_decrypt_rejected_by_default():
    _jwt = JWT(_keyjar(), iss=issuer, encrypt=True, enc_alg="RSA1_5", allow_rsa1_5=True).pack(sub="sub")

    with pytest.raises(UnsupportedAlgorithm):
        JWT(_keyjar(), iss=issuer).unpack(_jwt)


@pytest.mark.filterwarnings("ignore::UserWarning")
def test_jwt_rsa1_5_round_trip_with_opt_in():
    srv = JWT(_keyjar(), iss=issuer, encrypt=True, enc_alg="RSA1_5", allow_rsa1_5=True)
    _jwt = srv.pack(sub="sub")

    assert len(_jwt.split(".")) == 5
    assert srv.unpack(_jwt)["sub"] == "sub"


@pytest.mark.filterwarnings("ignore::UserWarning")
def test_jwt_none_rejected_by_default():
    _jwt = JWT(_keyjar(), iss=issuer, sign_alg="none").pack(sub="sub")

    with pytest.raises(UnsupportedAlgorithm):
        JWT(_keyjar(), iss=issuer).unpack(_jwt)


@pytest.mark.filterwarnings("ignore::UserWarning")
def test_jwt_none_accepted_with_opt_in():
    _jwt = JWT(_keyjar(), iss=issuer, sign_alg="none").pack(sub="sub")

    assert JWT(_keyjar(), iss=issuer, allow_none=True).unpack(_jwt)["sub"] == "sub"


def test_jwt_allow_none_still_verifies_signed():
    srv = JWT(_keyjar(), iss=issuer, allow_none=True)
    _jwt = srv.pack(sub="sub")
    header, payload, signature = _jwt.split(".")
    tampered = ".".join([header, payload, ("B" if signature[0] == "A" else "A") + signature[1:]])

    assert srv.unpack(_jwt)["sub"] == "sub"
    with pytest.raises(BadSignature):
        srv.unpack(tampered)


def test_jwt_unpack_other_issuer():
    sender = JWT(_keyjar(), iss="https://other.example.org")
    _jwt = sender.pack(sub="sub")
    receiver_keyjar = KeyStore()
    receiver_keyjar.add_jwks("https://other.example.org", sender.keyjar.export_jwks(""))

    assert JWT(receiver_keyjar, iss=issuer).unpack(_jwt)["sub"] == "sub"


def test_jwt_encrypt_without_encryption_key():
    keyjar = KeyStore()
    keyjar.add_keys("", [_with(_rsa_key(), use="sig", kid="rsa-sig")])

    with pytest.raises(KeyNotFound):
        JWT(keyjar, iss=issuer, encrypt=True).pack(sub="sub")


def test_jwt_unpack_nested_jwe():
    keyjar = _keyjar()
    enc_key = keyjar.keys("", kid="rsa-enc")[0]
    inner = encrypt(b"not a jwt", enc_key, "RSA-OAEP", "A128CBC-HS256")
    token = encrypt(inner.encode(), enc_key, "RSA-OAEP", "A128CBC-HS256")

    with pytest.raises(KeyError, match="Not a signed JWT"):
        JWT(keyjar, iss=issuer).unpack(token)


def test_jwt_unpack_not_a_jwt():
    with pytest.raises(KeyError):
        JWT(_keyjar(), iss=issuer).unpack("not a jwt")


class TestJWT:
    """Tests for JWT."""

    def test_unpack_verify_key(self):
        srv = JWT(_keyjar(), iss=issuer)
        _jwt = srv.pack(sub="sub")
        # Only the public verification key is known to the receiver
        keyjar = KeyStore()
        keyjar.add_keys("", [key_from_jwk({**_rsa_key().to_dict(), "kid": "rsa-sig"})])
        info = JWT(keyjar, iss=issuer).unpack(_jwt)
        assert info["sub"] == "sub"
