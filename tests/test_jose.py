import base64
import hashlib
import hmac
import json
import re
import warnings
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa, x25519
from cryptography.hazmat.primitives.keywrap import InvalidUnwrap, aes_key_unwrap
from joserfc.jwa import DeflateZipModel

from oic.jose import (
    ALLOWED_ENCRYPTION_ALGS,
    ALLOWED_ENCRYPTION_ENCS,
    ALLOWED_SIGNING_ALGS,
    BadSignature,
    DecryptionError,
    ExpiredToken,
    InvalidClaim,
    JoseError,
    Key,
    KeyFormatError,
    KeyNotFound,
    UnsupportedAlgorithm,
    UnsupportedKeyType,
    _backend,
    _jwe_registry,
    _registry,
    create_jwt,
    decrypt,
    encrypt,
    key_from_jwk,
    key_from_native,
    key_from_pem,
    key_from_secret,
    keys_from_jwks,
    keys_to_jwks,
    left_hash,
    peek,
    select_key,
    sign,
    verify,
    verify_jwt,
)

BASE_PATH = Path(__file__).parent
PAYLOAD = b'{"iss":"joe","exp":1300819380}'
CURVES = {"P-256": ec.SECP256R1(), "P-384": ec.SECP384R1(), "P-521": ec.SECP521R1()}


def _native_rsa() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _pem(native: Any, private: bool = True) -> bytes:
    if private:
        return native.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
    return native.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)


def _with(key: Key, **members: Any) -> Key:
    return key_from_jwk({**key.to_dict(private=True), **members})


def _public(key: Key) -> Key:
    return key if key.kty == "oct" else key_from_jwk(key.to_dict())


def _header(token: str) -> dict[str, Any]:
    segment = token.split(".")[0]
    return json.loads(base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4)))


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


NATIVE_KEYS: dict[str, Any] = {
    "RSA": _native_rsa(),
    **{crv: ec.generate_private_key(curve) for crv, curve in CURVES.items()},
    "Ed25519": ed25519.Ed25519PrivateKey.generate(),
    "Ed448": ed448.Ed448PrivateKey.generate(),
}
KEYS = {name: key_from_pem(_pem(native)) for name, native in NATIVE_KEYS.items()}
KEYS["oct"] = key_from_secret(b"0123456789abcdef" * 4)
OTHER_KEYS = {
    "RSA": key_from_pem(_pem(_native_rsa())),
    **{crv: key_from_pem(_pem(ec.generate_private_key(curve))) for crv, curve in CURVES.items()},
    "Ed25519": key_from_pem(_pem(ed25519.Ed25519PrivateKey.generate())),
    "Ed448": key_from_pem(_pem(ed448.Ed448PrivateKey.generate())),
    "oct": key_from_secret(b"fedcba9876543210" * 4),
}
ALG_KEYS = {
    "HS": "oct",
    "RS": "RSA",
    "PS": "RSA",
    "ES256": "P-256",
    "ES384": "P-384",
    "ES512": "P-521",
    "EdDSA": "Ed25519",
}


def _key_name(alg: str) -> str:
    return ALG_KEYS.get(alg, ALG_KEYS.get(alg[:2], ""))


def _unsigned() -> str:
    with pytest.warns(UserWarning, match='"none"'):
        return sign(PAYLOAD, None, "none", allow_none=True)


@pytest.mark.parametrize("alg", ALLOWED_SIGNING_ALGS)
def test_round_trip(alg):
    key = _with(KEYS[_key_name(alg)], kid="k1")
    token = sign(PAYLOAD, key, alg)
    assert _header(token) == {"alg": alg, "kid": "k1"}
    assert verify(token, [_public(key)]) == PAYLOAD


def test_sign_without_kid_has_no_kid_header():
    token = sign(PAYLOAD, KEYS["RSA"], "RS256")
    assert _header(token) == {"alg": "RS256"}


@pytest.mark.parametrize("alg", ["HS256", "RS256", "PS256", "ES256", "EdDSA"])
def test_tampered_payload(alg):
    key = KEYS[_key_name(alg)]
    header, _, signature = sign(PAYLOAD, key, alg).split(".")
    with pytest.raises(BadSignature):
        verify(".".join([header, _b64(b'{"iss":"eve"}'), signature]), [key])


@pytest.mark.parametrize("alg", ["HS256", "RS256", "PS256", "ES256", "EdDSA"])
def test_tampered_signature(alg):
    key = KEYS[_key_name(alg)]
    token = sign(PAYLOAD, key, alg)
    header, payload, signature = token.split(".")
    tampered = ("B" if signature[0] == "A" else "A") + signature[1:]
    with pytest.raises(BadSignature):
        verify(".".join([header, payload, tampered]), [key])


@pytest.mark.parametrize("alg", ALLOWED_SIGNING_ALGS)
def test_wrong_key(alg):
    token = sign(PAYLOAD, KEYS[_key_name(alg)], alg)
    with pytest.raises(BadSignature):
        verify(token, [_public(OTHER_KEYS[_key_name(alg)])])


@pytest.mark.parametrize(
    "token",
    ["abc", "eyJhbGciOiJIUzI1NiJ9.e30", "!!!.e30.c2ln", "eyJhbGciOiJIUzI1NiJ9.!!!.c2ln", _b64(b"[1]") + ".e30.c2ln"],
)
def test_malformed(token):
    with pytest.raises(JoseError) as exc:
        verify(token, [KEYS["oct"]])
    assert exc.type is JoseError


@pytest.mark.parametrize("alg", ["ES256K", "HS1"])
def test_sign_not_allow_listed(alg):
    with pytest.raises(UnsupportedAlgorithm):
        sign(PAYLOAD, KEYS["P-256"], alg)


@pytest.mark.parametrize("alg", ["ES256K", "HS1"])
def test_verify_header_alg_not_allow_listed(alg):
    token = ".".join([_b64(json.dumps({"alg": alg}).encode()), _b64(PAYLOAD), _b64(b"signature")])
    with pytest.raises(UnsupportedAlgorithm):
        verify(token, [KEYS["oct"]])


@pytest.mark.parametrize("algs", [["ES256K"], ["none"], [], ["HS256", "HS1"]])
def test_verify_expected_algs_not_allow_listed(algs):
    token = sign(PAYLOAD, KEYS["oct"], "HS256")
    with pytest.raises(UnsupportedAlgorithm):
        verify(token, [KEYS["oct"]], algs=algs)


def test_verify_expected_alg_mismatch():
    token = sign(PAYLOAD, KEYS["oct"], "HS256")
    with pytest.raises(UnsupportedAlgorithm):
        verify(token, [KEYS["oct"]], algs=["RS256"])


def test_verify_expected_alg_match():
    token = sign(PAYLOAD, KEYS["oct"], "HS256")
    assert verify(token, [KEYS["oct"]], algs=["RS256", "HS256"]) == PAYLOAD


def test_sign_none_without_opt_in():
    with pytest.raises(UnsupportedAlgorithm):
        sign(PAYLOAD, None, "none")


def test_verify_none_without_opt_in():
    with pytest.raises(UnsupportedAlgorithm):
        verify(_unsigned(), [KEYS["RSA"]])


def test_none_opted_in():
    token = _unsigned()
    assert token.endswith(".")
    with pytest.warns(UserWarning, match='"none"'):
        assert verify(token, [], allow_none=True) == PAYLOAD


def test_sign_none_with_key():
    with pytest.raises(JoseError) as exc:
        sign(PAYLOAD, KEYS["oct"], "none", allow_none=True)
    assert exc.type is JoseError


def test_verify_none_with_signature():
    with pytest.raises(BadSignature), pytest.warns(UserWarning, match='"none"'):
        verify(_unsigned() + _b64(b"signature"), [], allow_none=True)


def test_verify_none_with_expected_alg():
    with pytest.raises(UnsupportedAlgorithm):
        verify(_unsigned(), [KEYS["RSA"]], algs=["RS256"], allow_none=True)


@pytest.mark.parametrize("alg", ["RS256", "none", "foo"])
def test_registry_rejects_unlisted_alg(alg):
    # sign() and verify() check the allow-list first; the registry is the backstop
    with pytest.raises(UnsupportedAlgorithm), _backend():
        _registry(["HS256"]).get_alg(alg)


@pytest.mark.parametrize("alg", ["RSA-OAEP-256", "RSA1_5", "A128GCM", "foo"])
def test_jwe_registry_rejects_unlisted_alg(alg):
    # encrypt() and decrypt() check the allow-lists first; the registry is the backstop
    with pytest.raises(UnsupportedAlgorithm), _backend():
        _jwe_registry(["RSA-OAEP"], ["A128GCM"]).get_alg(alg)


def test_sign_without_key():
    with pytest.raises(JoseError):
        sign(PAYLOAD, None, "HS256")


@pytest.mark.parametrize("key_name", ["Ed25519", "Ed448"])
def test_eddsa_round_trip(key_name):
    token = sign(PAYLOAD, KEYS[key_name], "EdDSA")
    assert verify(token, [_public(KEYS[key_name])]) == PAYLOAD


def test_eddsa_skips_x25519_key():
    token = sign(PAYLOAD, KEYS["Ed25519"], "EdDSA")
    with pytest.raises(KeyNotFound):
        verify(token, [key_from_pem(_pem(x25519.X25519PrivateKey.generate()))])


@pytest.mark.parametrize(
    "key",
    [
        KEYS["RSA"],
        KEYS["P-384"],
        _with(KEYS["P-256"], use="enc"),
        _with(KEYS["P-256"], alg="ES384"),
        _with(KEYS["P-256"], key_ops=["verify"]),
    ],
)
def test_sign_with_unsuitable_key(key):
    with pytest.raises(KeyNotFound):
        sign(PAYLOAD, key, "ES256")


def test_sign_with_key_ops():
    key = _with(KEYS["P-256"], key_ops=["sign", "verify"])
    assert verify(sign(PAYLOAD, key, "ES256"), [key]) == PAYLOAD


def test_sign_with_public_key():
    with pytest.raises(JoseError):
        sign(PAYLOAD, _public(KEYS["RSA"]), "RS256")


RSA_KID_KEYS = [
    _with(KEYS["RSA"], kid="a"),
    _with(OTHER_KEYS["RSA"], kid="b"),
    _with(key_from_pem(_pem(_native_rsa())), kid="c"),
]


def test_kid_selection():
    token = sign(PAYLOAD, RSA_KID_KEYS[1], "RS256")
    assert verify(token, [_public(key) for key in RSA_KID_KEYS]) == PAYLOAD


def test_kid_unknown():
    token = sign(PAYLOAD, RSA_KID_KEYS[1], "RS256")
    with pytest.raises(KeyNotFound):
        verify(token, [RSA_KID_KEYS[0], RSA_KID_KEYS[2]])


def test_kid_key_unsuitable():
    token = sign(PAYLOAD, RSA_KID_KEYS[1], "RS256")
    with pytest.raises(KeyNotFound):
        verify(token, [RSA_KID_KEYS[0], _with(RSA_KID_KEYS[1], use="enc"), RSA_KID_KEYS[2]])


def _unsuitable_p256_keys() -> list[Key]:
    return [
        _with(KEYS["P-256"], use="enc"),
        _with(KEYS["P-256"], alg="ES384"),
        KEYS["P-384"],
        KEYS["RSA"],
        KEYS["oct"],
    ]


def test_no_kid_skips_unsuitable_keys():
    token = sign(PAYLOAD, KEYS["P-256"], "ES256")
    assert verify(token, [*_unsuitable_p256_keys(), _with(KEYS["P-256"], use="sig", alg="ES256")]) == PAYLOAD


def test_no_kid_no_suitable_key():
    token = sign(PAYLOAD, KEYS["P-256"], "ES256")
    with pytest.raises(KeyNotFound):
        verify(token, _unsuitable_p256_keys())


def test_no_kid_skips_key_without_verify_op():
    token = sign(PAYLOAD, KEYS["P-256"], "ES256")
    keys = [
        _with(OTHER_KEYS["P-256"], key_ops=["sign"]),
        _with(OTHER_KEYS["P-256"], key_ops=[]),
        _public(KEYS["P-256"]),
    ]
    assert verify(token, keys) == PAYLOAD
    with pytest.raises(KeyNotFound):
        verify(token, keys[:2])


def test_no_kid_suitable_keys_fail():
    token = sign(PAYLOAD, KEYS["P-256"], "ES256")
    with pytest.raises(BadSignature):
        verify(token, [OTHER_KEYS["P-256"], _public(OTHER_KEYS["P-256"])])


def test_no_kid_tries_keys_in_turn():
    token = sign(PAYLOAD, KEYS["P-256"], "ES256")
    assert verify(token, [OTHER_KEYS["P-256"], _public(KEYS["P-256"])]) == PAYLOAD


def test_no_keys():
    token = sign(PAYLOAD, KEYS["oct"], "HS256")
    with pytest.raises(KeyNotFound):
        verify(token, [])


RFC7515_PAYLOAD = "eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ"
RFC7515_PAYLOAD_BYTES = b'{"iss":"joe",\r\n "exp":1300819380,\r\n "http://example.com/is_root":true}'
RFC_VECTORS = [
    pytest.param(
        {"kty": "oct", "k": "AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow"},
        "eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9." + RFC7515_PAYLOAD + ".dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
        RFC7515_PAYLOAD_BYTES,
        id="RFC7515-A.1-HS256",
    ),
    pytest.param(
        {
            "kty": "RSA",
            "e": "AQAB",
            "n": "ofgWCuLjybRlzo0tZWJjNiuSfb4p4fAkd_wWJcyQoTbji9k0l8W26mPddxHmfHQp-Vaw-4qPCJrcS2mJPMEzP1Pt0Bm4d4QlL-yRT-SF"
            "d2lZS-pCgNMsD1W_YpRPEwOWvG6b32690r2jZ47soMZo9wGzjb_7OMg0LOL-bSf63kpaSHSXndS5z5rexMdbBYUsLA9e-KXBdQOS-UTo7WT"
            "BEMa2R2CapHg665xsmtdVMTBQY4uDZlxvb3qCo5ZwKh9kG4LT6_I5IhlJH7aGhyxXFvUK-DWNmoudF8NAco9_h9iaGNj8q2ethFkMLs91kzk"
            "2PAcDTW9gb54h4FRWyuXpoQ",
        },
        "eyJhbGciOiJSUzI1NiJ9."
        + RFC7515_PAYLOAD
        + ".cC4hiUPoj9Eetdgtv3hF80EGrhuB__dzERat0XF9g2VtQgr9PJbu3XOiZj5RZmh7AAuHIm4Bh-0Qc_lF5YKt_O8W2Fp5jujGbds9uJdbF9C"
        "UAr7t1dnZcAcQjbKBYNX4BAynRFdiuB--f_nZLgrnbyTyWzO75vRK5h6xBArLIARNPvkSjtQBMHlb1L07Qe7K0GarZRmB_eSN9383LcOLn6_d"
        "O--xi12jzDwusC-eOkHWEsqtFZESc6BfI7noOPqvhJ1phCnvWh6IeYI2w9QOYEUipUTI8np6LbgGY9Fs98rqVt5AXLIhWkWywlVmtVrBp0igcN"
        "_IoypGlUPQGe77Rw",
        RFC7515_PAYLOAD_BYTES,
        id="RFC7515-A.2-RS256",
    ),
    pytest.param(
        {
            "kty": "EC",
            "crv": "P-256",
            "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
            "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0",
        },
        "eyJhbGciOiJFUzI1NiJ9."
        + RFC7515_PAYLOAD
        + ".DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q",
        RFC7515_PAYLOAD_BYTES,
        id="RFC7515-A.3-ES256",
    ),
    pytest.param(
        {"kty": "OKP", "crv": "Ed25519", "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"},
        "eyJhbGciOiJFZERTQSJ9.RXhhbXBsZSBvZiBFZDI1NTE5IHNpZ25pbmc."
        "hgyY0il_MGCjP0JzlnLWG1PPOt7-09PGcvMg3AIbQR6dWbhijcNR4ki4iylGjg5BhVsPt9g7sVvpAr_MuM0KAg",
        b"Example of Ed25519 signing",
        id="RFC8037-A.4-EdDSA",
    ),
]


@pytest.mark.parametrize("jwk,token,payload", RFC_VECTORS)
def test_rfc_vectors(jwk, token, payload):
    assert verify(token, [key_from_jwk(jwk)]) == payload


def test_thumbprint_rfc7638():
    key = key_from_jwk(
        {
            "kty": "RSA",
            "n": "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiF"
            "V4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0"
            "zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csF"
            "Cur-kEgU8awapJzKnqDKgw",
            "e": "AQAB",
            "alg": "RS256",
            "kid": "2011-04-29",
        }
    )
    assert key.thumbprint() == "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"


@pytest.mark.parametrize("key_name", ["RSA", "P-256", "Ed25519"])
def test_public_export(key_name):
    key = _public(KEYS[key_name])
    assert "d" not in key.to_dict(private=True)
    assert key.to_pem(private=True) == _pem(NATIVE_KEYS[key_name], private=False)


def test_oct_pem():
    with pytest.raises(KeyFormatError):
        key_from_secret(b"secret").to_pem()


BAD_INPUTS: list[Callable[[], object]] = [
    lambda: key_from_jwk({}),
    lambda: key_from_jwk({"kty": "foo"}),
    lambda: key_from_jwk({"kty": "RSA"}),
    lambda: key_from_jwk({"kty": "RSA", "n": "!!!", "e": "AQAB"}),
    lambda: key_from_jwk({"kty": "EC", "crv": "P-256", "x": "AA", "y": "AA"}),
    lambda: key_from_jwk({"kty": "EC", "crv": "foo", "x": "AA", "y": "AA"}),
    lambda: key_from_jwk({"kty": "oct", "k": ""}),
    lambda: key_from_jwk({"kty": "oct", "k": "c2VjcmV0", "use": "foo"}),
    lambda: key_from_pem(b"garbage"),
    lambda: key_from_pem(b"-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n"),
    lambda: key_from_pem((BASE_PATH / "data/keys/cert.pem").read_bytes()),
    lambda: key_from_pem(_pem(NATIVE_KEYS["RSA"]), password=b"password"),
    lambda: key_from_secret(b""),
    lambda: key_from_secret(_pem(NATIVE_KEYS["RSA"], private=False)),
    lambda: key_from_secret(b"\n  " + _pem(NATIVE_KEYS["RSA"], private=False)),
    lambda: key_from_secret(b"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA"),
    lambda: keys_from_jwks("not json"),
    lambda: keys_from_jwks("[]"),
    lambda: keys_from_jwks({"keys": "foo"}),
    lambda: keys_from_jwks({"keys": [{}]}),
    lambda: keys_from_jwks({"keys": [{"kty": "RSA"}]}),
    lambda: keys_from_jwks({"keys": [{"kty": "AKP", "alg": "ML-DSA-65", "pub": "AAAA"}, {"kty": "RSA"}]}),
    lambda: key_from_native(NATIVE_KEYS["RSA"].public_key()),
    lambda: key_from_native(object()),
    lambda: key_from_native(NATIVE_KEYS["RSA"], use="foo"),
    lambda: key_from_native(NATIVE_KEYS["RSA"], alg="foo"),
    lambda: key_from_native(NATIVE_KEYS["RSA"], alg="none"),
    lambda: key_from_native(NATIVE_KEYS["RSA"], alg="ES256"),
    lambda: key_from_native(NATIVE_KEYS["P-256"], alg="ES384"),
    lambda: key_from_native(NATIVE_KEYS["Ed25519"], alg="RS256"),
    lambda: key_from_native(NATIVE_KEYS["RSA"], use="enc", alg="RS256"),
    lambda: key_from_native(NATIVE_KEYS["RSA"], use="sig", alg="RSA-OAEP"),
    lambda: key_from_native(NATIVE_KEYS["RSA"], alg="ECDH-ES"),
    lambda: key_from_native(NATIVE_KEYS["Ed25519"], alg="ECDH-ES"),
    lambda: key_from_native(NATIVE_KEYS["RSA"], alg="A128KW"),
    lambda: key_from_native(NATIVE_KEYS["RSA"], alg="A128GCM"),
]


@pytest.mark.parametrize("load", BAD_INPUTS)
def test_bad_input(load):
    with pytest.raises(KeyFormatError):
        load()


def test_pem_unsupported_key_type(monkeypatch):
    # PEM types cryptography loads but joserfc cannot hold (DSA, DH) are all deprecated upstream
    monkeypatch.setattr("oic.jose._load_pem", lambda data, password: object())
    with pytest.raises(KeyFormatError, match="Unsupported key type"):
        key_from_pem(b"")


def test_custom_header():
    token = sign(PAYLOAD, KEYS["oct"], "HS256", headers={"foo": "bar", "alg": "none", "kid": "x"})
    assert _header(token) == {"foo": "bar", "alg": "HS256", "kid": "x"}
    assert verify(token, [_with(KEYS["oct"], kid="x")]) == PAYLOAD


def test_key_kid_overrides_header_kid():
    token = sign(PAYLOAD, _with(KEYS["oct"], kid="k1"), "HS256", headers={"kid": "x"})
    assert _header(token)["kid"] == "k1"


def test_key_empty_kid_overrides_header_kid():
    token = sign(PAYLOAD, _with(KEYS["oct"], kid=""), "HS256", headers={"kid": "x"})
    assert _header(token)["kid"] == ""


def test_large_token():
    key = key_from_pem((BASE_PATH / "data/keys/rsa8192.key").read_bytes())
    assert verify(sign(PAYLOAD, key, "RS256"), [key]) == PAYLOAD


def test_oversized_signature():
    header, payload, signature = sign(PAYLOAD, KEYS["oct"], "HS256").split(".")
    with pytest.raises(JoseError) as exc:
        verify(".".join([header, payload, signature + "A" * 8 * 1024]), [KEYS["oct"]])
    assert exc.type is JoseError


@pytest.mark.parametrize("size", [2420, 3309, 4627], ids=["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"])
def test_post_quantum_signature_size_accepted(size):
    # FIPS 204 signature sizes pass the size limit and reach signature verification
    header, payload, _ = sign(PAYLOAD, KEYS["oct"], "HS256").split(".")
    with pytest.raises(BadSignature):
        verify(".".join([header, payload, _b64(b"\0" * size)]), [KEYS["oct"]])


def test_oversized_header():
    token = sign(PAYLOAD, KEYS["oct"], "HS256", headers={"foo": "a" * 8 * 1024})
    with pytest.raises(JoseError) as exc:
        verify(token, [KEYS["oct"]])
    assert exc.type is JoseError


def test_oversized_payload():
    token = sign(b"a" * (1024 * 1024 + 1), KEYS["oct"], "HS256")
    with pytest.raises(JoseError) as exc:
        verify(token, [KEYS["oct"]])
    assert exc.type is JoseError


def test_payload_within_limits():
    payload = b"a" * 1024 * 1024
    assert verify(sign(payload, KEYS["oct"], "HS256"), [KEYS["oct"]]) == payload


def test_no_security_warnings():
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        short = key_from_secret(b"0123456789")
        assert verify(sign(PAYLOAD, short, "HS256"), [short]) == PAYLOAD
        for ed in (KEYS["Ed25519"], KEYS["Ed448"]):
            assert verify(sign(PAYLOAD, ed, "EdDSA"), [ed]) == PAYLOAD
        small = key_from_pem((BASE_PATH / "data/keys/rsa.key").read_bytes())
        assert verify(sign(PAYLOAD, small, "RS256"), [small]) == PAYLOAD


def test_none_still_warns():
    with pytest.warns(UserWarning, match='"none"'):
        token = sign(PAYLOAD, None, "none", allow_none=True)
    with pytest.warns(UserWarning, match='"none"'):
        verify(token, [], allow_none=True)


def test_key_properties():
    key = key_from_jwk(json.loads((BASE_PATH / "data/keys/jwk.json").read_text())["keys"][0])
    assert (key.kid, key.kty, key.use, key.alg) == ("abc", "RSA", "sig", "RS256")
    assert (KEYS["oct"].kid, KEYS["oct"].kty, KEYS["oct"].use, KEYS["oct"].alg) == (None, "oct", None, None)


def test_key_equality():
    rsa = KEYS["RSA"]
    assert rsa == key_from_jwk(rsa.to_dict(private=True))
    assert hash(rsa) == hash(key_from_jwk(rsa.to_dict(private=True)))
    assert rsa != _public(rsa)
    assert rsa != _with(rsa, kid="other")
    assert rsa != OTHER_KEYS["RSA"]
    assert key_from_secret(b"secret") == key_from_secret(b"secret")
    secret = key_from_secret(b"secret")
    assert secret != key_from_jwk(secret.to_dict(private=True))
    assert rsa != rsa.to_dict(private=True)


@pytest.mark.parametrize("key_name", ["RSA", "P-256", "P-384", "P-521", "Ed25519", "Ed448"])
@pytest.mark.parametrize("private", [True, False])
def test_pem_round_trip(key_name, private):
    pem = _pem(NATIVE_KEYS[key_name], private)
    key = key_from_pem(pem)
    assert key.to_pem(private) == pem
    assert ("d" in key.to_dict(private=True)) is private


def test_pem_with_password():
    pem = NATIVE_KEYS["P-256"].private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(b"password"),
    )
    assert key_from_pem(pem, password=b"password").to_dict(private=True) == KEYS["P-256"].to_dict(private=True)


@pytest.mark.parametrize(
    ("key_name", "private"),
    [(name, private) for name in ["RSA", "P-256", "P-384", "P-521", "Ed25519", "Ed448"] for private in (True, False)]
    + [("oct", True)],
)
def test_jwk_round_trip(key_name, private):
    exported = KEYS[key_name].to_dict(private)
    key = key_from_jwk(exported)
    assert key.to_dict(private) == exported
    assert key.thumbprint() == KEYS[key_name].thumbprint()
    assert ("d" in exported) is (private and key_name != "oct")


@pytest.mark.parametrize(
    ("names", "private"),
    [
        (["RSA", "P-256", "P-384", "P-521", "Ed25519", "Ed448", "oct"], True),
        (["RSA", "P-256", "P-384", "P-521", "Ed25519", "Ed448"], False),
    ],
)
def test_jwks_round_trip(names, private):
    keys = [_with(KEYS[name], kid=name) for name in names]
    jwks = keys_to_jwks(keys, private)
    assert keys_to_jwks(keys_from_jwks(json.dumps(jwks)), private) == jwks
    assert keys_to_jwks(keys_from_jwks(jwks), private) == jwks


def test_oct_private_export():
    exported = key_from_secret(b"s").to_dict(private=True)
    assert exported["kty"] == "oct"
    assert "k" in exported


@pytest.mark.parametrize("key_name", ["RSA", "P-256", "Ed25519"])
def test_asymmetric_public_export_has_no_private_members(key_name):
    exported = KEYS[key_name].to_dict()
    assert "d" not in exported
    assert "k" not in exported


def test_oct_public_export_rejected():
    with pytest.raises(KeyFormatError):
        key_from_secret(b"s").to_dict()


def test_jwks_public_export_with_oct_rejected():
    with pytest.raises(KeyFormatError):
        keys_to_jwks([KEYS["RSA"], KEYS["oct"]])


def test_jwks_private_export_mixed():
    jwks = keys_to_jwks([KEYS["RSA"], _public(KEYS["P-256"])], private=True)
    assert ["d" in key for key in jwks["keys"]] == [True, False]


def test_jwks_without_kid():
    jwks = {"keys": [_public(KEYS["RSA"]).to_dict(), _public(KEYS["P-256"]).to_dict()]}
    assert all("kid" not in key for key in jwks["keys"])
    exported = keys_to_jwks(keys_from_jwks(jwks))
    assert exported == jwks
    assert all("kid" not in key for key in exported["keys"])


def test_jwks_fixture():
    keys = keys_from_jwks((BASE_PATH / "jwks/jwks0.json").read_text())
    assert [key.kid for key in keys] == ["abc"]


def test_jwks_skips_unsupported_key_types():
    # RFC 7517, Section 5: keys of an unknown kty (here post-quantum AKP keys) must not hide the others
    keys = keys_from_jwks((BASE_PATH / "jwks/jwks_akp.json").read_text())
    assert [(key.kid, key.kty) for key in keys] == [("rsa", "RSA"), ("ec", "EC")]


def test_jwks_of_unsupported_key_types_only():
    assert keys_from_jwks({"keys": [{"kty": "AKP", "alg": "ML-DSA-65", "pub": "AAAA"}]}) == []


def test_key_from_jwk_unsupported_key_type():
    with pytest.raises(UnsupportedKeyType):
        key_from_jwk({"kty": "AKP", "alg": "ML-DSA-65", "pub": "AAAA"})
    assert issubclass(UnsupportedKeyType, KeyFormatError)


def test_only_jose_imports_joserfc():
    src = BASE_PATH.parent / "src" / "oic"
    importers = {
        path.relative_to(src).as_posix()
        for path in src.rglob("*.py")
        if re.search(r"^\s*(from|import)\s+joserfc\b", path.read_text(), re.MULTILINE)
    }
    assert importers == {"jose.py"}


PLAINTEXT = b"Live long and prosper."
KW_KEYS = {f"A{size}KW": key_from_secret(bytes(range(size // 8))) for size in (128, 192, 256)}
OTHER_KW_KEYS = {f"A{size}KW": key_from_secret(bytes(range(1, size // 8 + 1))) for size in (128, 192, 256)}
X25519_KEY = key_from_pem(_pem(x25519.X25519PrivateKey.generate()))


def _encryption_key(alg: str) -> Key:
    if alg.startswith("RSA"):
        return KEYS["RSA"]
    if alg.startswith("ECDH-ES"):
        return KEYS["P-256"]
    return KW_KEYS[alg]


def _flip(segment: str) -> str:
    return ("B" if segment[0] == "A" else "A") + segment[1:]


def _tampered(token: str, index: int) -> str:
    segments = token.split(".")
    segments[index] = _flip(segments[index])
    return ".".join(segments)


def _rsa1_5_token() -> str:
    with pytest.warns(UserWarning, match="RSA1_5"):
        return encrypt(PLAINTEXT, KEYS["RSA"], "RSA1_5", "A128CBC-HS256", allow_rsa1_5=True)


def _fake_jwe(alg: str, enc: str) -> str:
    return ".".join([_b64(json.dumps({"alg": alg, "enc": enc}).encode()), "", _b64(b"iv"), _b64(b"ct"), _b64(b"tag")])


@pytest.mark.parametrize("enc", ["A128CBC-HS256", "A256GCM"])
@pytest.mark.parametrize("alg", ALLOWED_ENCRYPTION_ALGS)
def test_jwe_round_trip(alg, enc):
    key = _with(_encryption_key(alg), kid="k1")
    token = encrypt(PLAINTEXT, _public(key), alg, enc)
    assert _header(token)["kid"] == "k1"
    assert decrypt(token, [key]) == PLAINTEXT


@pytest.mark.parametrize("enc", ALLOWED_ENCRYPTION_ENCS)
def test_jwe_round_trip_enc(enc):
    token = encrypt(PLAINTEXT, KEYS["RSA"], "RSA-OAEP", enc)
    assert _header(token) == {"alg": "RSA-OAEP", "enc": enc}
    assert decrypt(token, [KEYS["RSA"]]) == PLAINTEXT


@pytest.mark.parametrize("alg", ["ECDH-ES", "ECDH-ES+A128KW"])
@pytest.mark.parametrize("key", [KEYS["P-384"], KEYS["P-521"], X25519_KEY])
def test_jwe_round_trip_curves(alg, key):
    assert decrypt(encrypt(PLAINTEXT, _public(key), alg, "A128GCM"), [key]) == PLAINTEXT


@pytest.mark.parametrize("index", [1, 3, 4], ids=["encrypted_key", "ciphertext", "tag"])
@pytest.mark.parametrize("alg", ["RSA-OAEP", "A128KW"])
def test_jwe_tampered(alg, index):
    key = _encryption_key(alg)
    token = encrypt(PLAINTEXT, key, alg, "A128CBC-HS256")
    with pytest.raises(DecryptionError):
        decrypt(_tampered(token, index), [key])


@pytest.mark.parametrize("alg", ["RSA-OAEP", "A128KW", "ECDH-ES", "ECDH-ES+A128KW"])
def test_jwe_wrong_key(alg):
    other = {"RSA-OAEP": OTHER_KEYS["RSA"], "A128KW": OTHER_KW_KEYS["A128KW"]}.get(alg, OTHER_KEYS["P-256"])
    token = encrypt(PLAINTEXT, _encryption_key(alg), alg, "A128CBC-HS256")
    with pytest.raises(DecryptionError):
        decrypt(token, [other])


def _b64decode(segment: str) -> bytes:
    return base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))


@pytest.mark.parametrize(
    "key",
    [
        key_from_secret(b"some_secret"),
        key_from_secret(b"some_secret", use="enc"),
        key_from_jwk({"kty": "oct", "k": _b64(b"some_secret")}, from_secret=True),
    ],
    ids=["secret", "secret-use", "jwk-from-secret"],
)
@pytest.mark.parametrize("alg,length", [("A128KW", 16), ("A192KW", 24), ("A256KW", 32)])
def test_jwe_key_wrap_derives_key(key, alg, length):
    token = encrypt(PLAINTEXT, key, alg, "A128CBC-HS256")
    encrypted_key = _b64decode(token.split(".")[1])
    assert len(aes_key_unwrap(hashlib.sha256(b"some_secret").digest()[:length], encrypted_key)) == 32
    with pytest.raises(InvalidUnwrap):
        aes_key_unwrap(b"some_secret".ljust(length, b"\0"), encrypted_key)
    assert decrypt(token, [key]) == PLAINTEXT


@pytest.mark.parametrize("alg,length", [("A128KW", 16), ("A192KW", 24), ("A256KW", 32)])
def test_jwe_key_wrap_raw_jwk(alg, length):
    raw = bytes(range(1, length + 1))
    key = key_from_jwk({"kty": "oct", "k": _b64(raw)})
    token = encrypt(PLAINTEXT, key, alg, "A128CBC-HS256")
    assert len(aes_key_unwrap(raw, _b64decode(token.split(".")[1]))) == 32
    assert decrypt(token, [key]) == PLAINTEXT


def test_key_from_secret_use():
    key = key_from_secret(b"some_secret", use="enc")
    assert key.use == "enc"
    assert key.from_secret


def test_key_from_secret_invalid_use():
    with pytest.raises(KeyFormatError):
        key_from_secret(b"some_secret", use="foo")


def test_jwe_key_wrap_skips_wrong_length_key():
    key = key_from_jwk({"kty": "oct", "k": _b64(bytes(range(1, 17)))})
    token = encrypt(PLAINTEXT, key, "A128KW", "A128GCM")
    assert decrypt(token, [key_from_jwk({"kty": "oct", "k": _b64(bytes(range(1, 33)))}), key]) == PLAINTEXT


def test_key_from_secret_origin():
    assert key_from_secret(b"some_secret").from_secret
    assert not key_from_jwk({"kty": "oct", "k": _b64(b"some_secret")}).from_secret
    assert not key_from_jwk(KEYS["RSA"].to_dict(private=True), from_secret=True).from_secret


@pytest.mark.parametrize("size", [5, 16, 40])
@pytest.mark.parametrize("alg", ["A128KW", "A192KW", "A256KW"])
def test_jwe_key_wrap_round_trip_any_length(alg, size):
    key = key_from_secret(bytes(range(1, size + 1)))
    assert decrypt(encrypt(PLAINTEXT, key, alg, "A128GCM"), [key]) == PLAINTEXT


def test_jwe_key_wrap_wrong_secret():
    token = encrypt(PLAINTEXT, key_from_secret(b"some_secret"), "A128KW", "A128GCM")
    with pytest.raises(DecryptionError):
        decrypt(token, [key_from_secret(b"other_secret")])


def test_hs256_uses_raw_secret():
    token = sign(PAYLOAD, key_from_secret(b"some_secret"), "HS256")
    signing_input, signature = token.rsplit(".", 1)
    expected = hmac.new(b"some_secret", signing_input.encode(), hashlib.sha256).digest()
    assert _b64decode(signature) == expected
    assert verify(token, [key_from_secret(b"some_secret")]) == PAYLOAD


def _jwe_with_bad_ciphertext() -> str:
    segments = encrypt(PLAINTEXT, KEYS["RSA"], "RSA-OAEP", "A128GCM").split(".")
    segments[3] = "!!!"
    return ".".join(segments)


@pytest.mark.parametrize(
    "token", ["abc", "a.b.c.d", "!!!.a.b.c.d", _b64(b"[1]") + ".a.b.c.d", _jwe_with_bad_ciphertext()]
)
def test_jwe_malformed(token):
    with pytest.raises(JoseError) as exc:
        decrypt(token, [KEYS["RSA"]])
    assert exc.type is JoseError


@pytest.mark.parametrize(
    "alg,enc",
    [("dir", "A128GCM"), ("PBES2-HS256+A128KW", "A128GCM"), ("A128GCMKW", "A128GCM"), ("A128KW", "A128CBC")],
)
def test_jwe_not_allow_listed(alg, enc):
    with pytest.raises(UnsupportedAlgorithm):
        encrypt(PLAINTEXT, KW_KEYS["A128KW"], alg, enc)
    with pytest.raises(UnsupportedAlgorithm):
        decrypt(_fake_jwe(alg, enc), [KW_KEYS["A128KW"]])


@pytest.mark.parametrize("expected", [{"algs": []}, {"encs": []}, {"algs": ["RSA1_5"]}, {"encs": ["A128CBC"]}])
def test_jwe_expected_not_allow_listed(expected):
    token = encrypt(PLAINTEXT, KEYS["RSA"], "RSA-OAEP", "A128CBC-HS256")
    with pytest.raises(UnsupportedAlgorithm):
        decrypt(token, [KEYS["RSA"]], allow_rsa1_5=True, **expected)


@pytest.mark.parametrize("expected", [{"algs": ["ECDH-ES"]}, {"encs": ["A256GCM"]}])
def test_jwe_expected_mismatch(expected):
    token = encrypt(PLAINTEXT, KEYS["RSA"], "RSA-OAEP", "A128CBC-HS256")
    with pytest.raises(UnsupportedAlgorithm):
        decrypt(token, [KEYS["RSA"]], **expected)


def test_jwe_expected_match():
    token = encrypt(PLAINTEXT, KEYS["RSA"], "RSA-OAEP", "A128CBC-HS256")
    assert decrypt(token, [KEYS["RSA"]], algs=["A128KW", "RSA-OAEP"], encs=["A128CBC-HS256"]) == PLAINTEXT


def test_rsa1_5_encrypt_without_opt_in():
    with pytest.raises(UnsupportedAlgorithm):
        encrypt(PLAINTEXT, KEYS["RSA"], "RSA1_5", "A128CBC-HS256")


def test_rsa1_5_decrypt_without_opt_in():
    with pytest.raises(UnsupportedAlgorithm):
        decrypt(_rsa1_5_token(), [KEYS["RSA"]])


def test_rsa1_5_opted_in():
    token = _rsa1_5_token()
    with pytest.warns(UserWarning, match="RSA1_5"):
        assert decrypt(token, [KEYS["RSA"]], allow_rsa1_5=True) == PLAINTEXT


@pytest.mark.filterwarnings("ignore::UserWarning")
def test_rsa1_5_uniform_error():
    token = _rsa1_5_token()
    segments = token.split(".")
    cases = [
        (_tampered(token, 1), KEYS["RSA"]),
        (_tampered(token, 4), KEYS["RSA"]),
        (token, OTHER_KEYS["RSA"]),
        (".".join([*segments[:3], "!!!", segments[4]]), KEYS["RSA"]),
    ]
    errors = set()
    for case, key in cases:
        with pytest.raises(DecryptionError) as exc:
            decrypt(case, [key], allow_rsa1_5=True)
        errors.add((exc.type, str(exc.value)))
    assert len(errors) == 1


def test_rsa1_5_expected_alg():
    with pytest.raises(UnsupportedAlgorithm):
        decrypt(_rsa1_5_token(), [KEYS["RSA"]], algs=["RSA-OAEP"], allow_rsa1_5=True)


def test_rsa1_5_pinned_opted_in():
    token = _rsa1_5_token()
    with pytest.warns(UserWarning, match="RSA1_5"):
        assert decrypt(token, [KEYS["RSA"]], algs=["RSA1_5"], allow_rsa1_5=True) == PLAINTEXT


def test_rsa1_5_pinned_without_opt_in():
    with pytest.raises(UnsupportedAlgorithm):
        decrypt(_rsa1_5_token(), [KEYS["RSA"]], algs=["RSA1_5"])


def test_jwe_no_security_warnings():
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        for alg in ALLOWED_ENCRYPTION_ALGS:
            key = _encryption_key(alg)
            assert decrypt(encrypt(PLAINTEXT, key, alg, "A128GCM"), [key]) == PLAINTEXT


def test_jwe_kid_selection():
    token = encrypt(PLAINTEXT, _public(RSA_KID_KEYS[1]), "RSA-OAEP", "A128GCM")
    assert decrypt(token, RSA_KID_KEYS) == PLAINTEXT


def test_jwe_kid_unknown():
    token = encrypt(PLAINTEXT, RSA_KID_KEYS[1], "RSA-OAEP", "A128GCM")
    with pytest.raises(KeyNotFound):
        decrypt(token, [RSA_KID_KEYS[0], RSA_KID_KEYS[2]])


def test_jwe_kid_key_unsuitable():
    token = encrypt(PLAINTEXT, RSA_KID_KEYS[1], "RSA-OAEP", "A128GCM")
    with pytest.raises(KeyNotFound):
        decrypt(token, [RSA_KID_KEYS[0], _with(RSA_KID_KEYS[1], use="sig"), RSA_KID_KEYS[2]])


def _unsuitable_ecdh_keys() -> list[Key]:
    return [
        _with(KEYS["P-256"], use="sig"),
        _with(KEYS["P-256"], alg="ECDH-ES+A128KW"),
        _with(KEYS["P-256"], key_ops=["encrypt"]),
        _public(KEYS["P-256"]),
        KEYS["P-384"],
        KEYS["Ed25519"],
        KEYS["RSA"],
        KEYS["oct"],
    ]


def test_jwe_no_kid_skips_unsuitable_keys():
    token = encrypt(PLAINTEXT, KEYS["P-256"], "ECDH-ES", "A128GCM")
    keys = [*_unsuitable_ecdh_keys(), _with(KEYS["P-256"], use="enc", alg="ECDH-ES", key_ops=["deriveKey"])]
    assert decrypt(token, keys) == PLAINTEXT


def test_jwe_no_kid_no_suitable_key():
    token = encrypt(PLAINTEXT, KEYS["P-256"], "ECDH-ES", "A128GCM")
    with pytest.raises(KeyNotFound):
        decrypt(token, _unsuitable_ecdh_keys())


def test_jwe_no_kid_suitable_keys_fail():
    token = encrypt(PLAINTEXT, KEYS["P-256"], "ECDH-ES", "A128GCM")
    with pytest.raises(DecryptionError):
        decrypt(token, [OTHER_KEYS["P-256"], _with(OTHER_KEYS["P-256"], use="enc")])


def test_jwe_no_kid_skips_wrong_key():
    token = encrypt(PLAINTEXT, KW_KEYS["A128KW"], "A128KW", "A128GCM")
    assert decrypt(token, [key_from_secret(bytes(32)), KW_KEYS["A128KW"]]) == PLAINTEXT


def test_jwe_no_kid_tries_keys_in_turn():
    token = encrypt(PLAINTEXT, KEYS["RSA"], "RSA-OAEP", "A128GCM")
    assert decrypt(token, [OTHER_KEYS["RSA"], KEYS["RSA"]]) == PLAINTEXT


@pytest.mark.parametrize(
    "key",
    [
        _with(KEYS["RSA"], use="sig"),
        _with(KEYS["RSA"], alg="RSA-OAEP-256"),
        _with(KEYS["RSA"], key_ops=["decrypt"]),
        KEYS["P-256"],
        KEYS["Ed25519"],
    ],
)
def test_jwe_encrypt_with_unsuitable_key(key):
    with pytest.raises(KeyNotFound):
        encrypt(PLAINTEXT, key, "RSA-OAEP", "A128GCM")


@pytest.mark.parametrize(
    "key,alg",
    [
        (key_from_pem((BASE_PATH / "data/keys/rsa.key").read_bytes()), "RSA-OAEP"),
        (key_from_jwk({"kty": "oct", "k": _b64(bytes(range(1, 33)))}), "A128KW"),
    ],
    ids=["rsa", "raw-oct"],
)
def test_jwe_key_size(key, alg):
    with pytest.raises(JoseError):
        encrypt(PLAINTEXT, key, alg, "A128GCM")


def test_jwe_zip():
    token = encrypt(PLAINTEXT * 100, KEYS["RSA"], "RSA-OAEP", "A128GCM", headers={"zip": "DEF"})
    assert _header(token)["zip"] == "DEF"
    assert decrypt(token, [KEYS["RSA"]]) == PLAINTEXT * 100


def test_jwe_zip_over_inflate_limit():
    token = encrypt(b"a" * 300 * 1024, KEYS["RSA"], "RSA-OAEP", "A128GCM", headers={"zip": "DEF"})
    with pytest.raises(JoseError):
        decrypt(token, [KEYS["RSA"]])


@pytest.mark.parametrize("alg,error", [("RSA-OAEP", JoseError), ("RSA1_5", DecryptionError)])
@pytest.mark.filterwarnings("ignore::UserWarning")
def test_jwe_zip_invalid_deflate(monkeypatch, alg, error):
    monkeypatch.setattr(DeflateZipModel, "compress", lambda self, data: data)
    token = encrypt(b"\xff" * 16, KEYS["RSA"], alg, "A128GCM", headers={"zip": "DEF"}, allow_rsa1_5=True)
    with pytest.raises(error) as exc:
        decrypt(token, [KEYS["RSA"]], allow_rsa1_5=True)
    assert exc.type is error


def test_jwe_unknown_zip():
    with pytest.raises(UnsupportedAlgorithm):
        encrypt(PLAINTEXT, KEYS["RSA"], "RSA-OAEP", "A128GCM", headers={"zip": "GZIP"})


def test_jwe_nested_jwt():
    claims = {"iss": "x", "aud": "y"}
    token = encrypt(
        create_jwt(claims, KEYS["P-256"], "ES256").encode(),
        KEYS["RSA"],
        "RSA-OAEP",
        "A128CBC-HS256",
        headers={"cty": "JWT"},
    )
    assert _header(token)["cty"] == "JWT"
    assert verify_jwt(decrypt(token, [KEYS["RSA"]]).decode(), [KEYS["P-256"]]) == claims


RFC7516_A2_KEY = {
    "kty": "RSA",
    "n": "sXchDaQebHnPiGvyDOAT4saGEUetSyo9MKLOoWFsueri23bOdgWp4Dy1WlUzewbgBHod5pcM9H95GQRV3JDXboIRROSBigeC5yjU1hGzHHyXs"
    "s8UDprecbAYxknTcQkhslANGRUZmdTOQ5qTRsLAt6BTYuyvVRdhS8exSZEy_c4gs_7svlJJQ4H9_NxsiIoLwAEk7-Q3UXERGYw_75IDrGA84-lA_"
    "-Ct4eTlXHBIY2EaV7t7LjJaynVJCpkv4LKjTTAumiGUIuQhrNhZLuF_RJLqHpM2kgWFLU7-VTdL1VbC2tejvcI2BlMkEpk1BzBZI0KQB0GaDWFLN"
    "-aEAw3vRw",
    "e": "AQAB",
    "d": "VFCWOqXr8nvZNyaaJLXdnNPXZKRaWCjkU5Q2egQQpTBMwhprMzWzpR8Sxq1OPThh_J6MUD8Z35wky9b8eEO0pwNS8xlh1lOFRRBoNqDIKVOku"
    "0aZb-rynq8cxjDTLZQ6Fz7jSjR1Klop-YKaUHc9GsEofQqYruPhzSA-QgajZGPbE_0ZaVDJHfyd7UUBUKunFMScbflYAAOYJqVIVwaYR5zWEEceUj"
    "NnTNo_CVSj-VvXLO5VZfCUAVLgW4dpf1SrtZjSt34YLsRarSb127reG_DUwg9Ch-KyvjT1SkHgUWRVGcyly7uvVGRSDwsXypdrNinPA4jlhoNdizK"
    "2zF2CWQ",
    "p": "9gY2w6I6S6L0juEKsbeDAwpd9WMfgqFoeA9vEyEUuk4kLwBKcoe1x4HG68ik918hdDSE9vDQSccA3xXHOAFOPJ8R9EeIAbTi1VwBYnbTp87X-"
    "xcPWlEPkrdoUKW60tgs1aNd_Nnc9LEVVPMS390zbFxt8TN_biaBgelNgbC95sM",
    "q": "uKlCKvKv_ZJMVcdIs5vVSU_6cPtYI1ljWytExV_skstvRSNi9r66jdd9-yBhVfuG4shsp2j7rGnIio901RBeHo6TPKWVVykPu1iYhQXw1jIAB"
    "fw-MVsN-3bQ76WLdt2SDxsHs7q7zPyUyHXmps7ycZ5c72wGkUwNOjYelmkiNS0",
    "dp": "w0kZbV63cVRvVX6yk3C8cMxo2qCM4Y8nsq1lmMSYhG4EcL6FWbX5h9yuvngs4iLEFk6eALoUS4vIWEwcL4txw9LsWH_zKI-hwoReoP77cOd"
    "SL4AVcraHawlkpyd2TWjE5evgbhWtOxnZee3cXJBkAi64Ik6jZxbvk-RR3pEhnCs",
    "dq": "o_8V14SezckO6CNLKs_btPdFiO9_kC1DsuUTd2LAfIIVeMZ7jn1Gus_Ff7B7IVx3p5KuBGOVF8L-qifLb6nQnLysgHDh132NDioZkhH7mI7"
    "hPG-PYE_odApKdnqECHWw0J-F0JWnUd6D2B_1TvF9mXA2Qx-iGYn8OVV1Bsmp6qU",
    "qi": "eNho5yRBEBxhGBtQRww9QirZsB66TrfFReG_CcteI1aCneT0ELGhYlRlCtUkTRclIfuEPmNsNDPbLoLqqCVznFbvdB7x-Tl-m0l_eFTj2Ki"
    "qwGqE9PZB9nNTwMVvH3VRRSLWACvPnSiwP8N5Usy-WRXS-V7TbpxIhvepTfE0NNo",
}
RFC7516_A2_TOKEN = (
    "eyJhbGciOiJSU0ExXzUiLCJlbmMiOiJBMTI4Q0JDLUhTMjU2In0."
    "UGhIOguC7IuEvf_NPVaXsGMoLOmwvc1GyqlIKOK1nN94nHPoltGRhWhw7Zx0-kFm1NJn8LE9XShH59_i8J0PH5ZZyNfGy2xGdULU7sHNF6Gp2vPLg"
    "NZ__deLKxGHZ7PcHALUzoOegEI-8E66jX2E4zyJKx-YxzZIItRzC5hlRirb6Y5Cl_p-ko3YvkkysZIFNPccxRU7qve1WYPxqbb2Yw8kZqa2rMWI5ng"
    "8OtvzlV7elprCbuPhcCdZ6XDP0_F8rkXds2vE4X-ncOIM8hAYHHi29NX0mcKiRaD0-D-ljQTP-cFPgwCp6X-nZZd9OHBv-B3oWh2TbqmScqXMR4gp_A."
    "AxY8DCtDaGlsbGljb3RoZQ."
    "KDlTtXchhZTGufMYmOYGS4HffxPSUrfmqCHXaI9wOGY."
    "9hH0vgRfYgPnAHOd8stkvw"
)
RFC7516_A3_TOKEN = (
    "eyJhbGciOiJBMTI4S1ciLCJlbmMiOiJBMTI4Q0JDLUhTMjU2In0."
    "6KB707dM9YTIgHtLvtgWQ8mKwboJW3of9locizkDTHzBC2IlrT1oOQ."
    "AxY8DCtDaGlsbGljb3RoZQ."
    "KDlTtXchhZTGufMYmOYGS4HffxPSUrfmqCHXaI9wOGY."
    "U0m_YmjN04DJvceFICbCVQ"
)


def test_jwe_rfc7516_a2_rsa1_5():
    with pytest.warns(UserWarning, match="RSA1_5"):
        assert decrypt(RFC7516_A2_TOKEN, [key_from_jwk(RFC7516_A2_KEY)], allow_rsa1_5=True) == PLAINTEXT


def test_jwe_rfc7516_a3_a128kw():
    assert decrypt(RFC7516_A3_TOKEN, [key_from_jwk({"kty": "oct", "k": "GawgguFyGrWKav7AX4VKUg"})]) == PLAINTEXT


NOW = 1_700_000_000


def test_jwt_round_trip():
    claims = {"iss": "x", "exp": NOW + 60}
    token = create_jwt(claims, KEYS["RSA"], "RS256")
    assert _header(token) == {"alg": "RS256"}
    assert verify_jwt(token, [_public(KEYS["RSA"])], now=NOW) == claims


def test_jwt_headers():
    token = create_jwt({"iss": "x"}, KEYS["RSA"], "RS256", headers={"typ": "JWT"})
    assert _header(token) == {"alg": "RS256", "typ": "JWT"}


@pytest.mark.parametrize(
    "claim,offset,error", [("exp", -10, ExpiredToken), ("nbf", 10, InvalidClaim), ("iat", 10, InvalidClaim)]
)
def test_jwt_time_claims(claim, offset, error):
    claims = {"iss": "x", claim: NOW + offset}
    token = create_jwt(claims, KEYS["oct"], "HS256")
    with pytest.raises(error) as exc:
        verify_jwt(token, [KEYS["oct"]], now=NOW)
    assert exc.type is error
    assert verify_jwt(token, [KEYS["oct"]], leeway=30, now=NOW) == claims


def test_jwt_no_time_claims():
    assert verify_jwt(create_jwt({"iss": "x"}, KEYS["oct"], "HS256"), [KEYS["oct"]], now=NOW) == {"iss": "x"}


@pytest.mark.parametrize(
    "payload", [b"not json", b"[1]", b'{"exp":"soon"}', b'{"exp":NaN}', b'{"exp":Infinity}', b'{"nbf":-Infinity}']
)
def test_jwt_bad_claims(payload):
    with pytest.raises(InvalidClaim) as exc:
        verify_jwt(sign(payload, KEYS["oct"], "HS256"), [KEYS["oct"]])
    assert exc.type is InvalidClaim


@pytest.mark.parametrize("claims", [{"exp": float("nan")}, {"exp": float("inf")}, {"iss": object()}])
def test_create_jwt_bad_claims(claims):
    with pytest.raises(InvalidClaim):
        create_jwt(claims, KEYS["oct"], "HS256")


def test_jwt_bad_signature():
    token = create_jwt({"iss": "x"}, KEYS["oct"], "HS256")
    with pytest.raises(BadSignature):
        verify_jwt(token, [OTHER_KEYS["oct"]])


def test_jwt_none():
    with pytest.raises(UnsupportedAlgorithm):
        create_jwt({"iss": "x"}, None, "none")
    with pytest.warns(UserWarning, match='"none"'):
        token = create_jwt({"iss": "x"}, None, "none", allow_none=True)
    with pytest.raises(UnsupportedAlgorithm):
        verify_jwt(token, [])
    with pytest.warns(UserWarning, match='"none"'):
        assert verify_jwt(token, [], allow_none=True) == {"iss": "x"}


def test_jwe_custom_header():
    headers = {"foo": "bar", "alg": "dir", "enc": "A256GCM", "kid": "x"}
    token = encrypt(PLAINTEXT, KEYS["RSA"], "RSA-OAEP", "A128GCM", headers=headers)
    assert _header(token) == {"foo": "bar", "alg": "RSA-OAEP", "enc": "A128GCM", "kid": "x"}
    assert decrypt(token, [_with(KEYS["RSA"], kid="x")]) == PLAINTEXT


def test_jwe_key_kid_overrides_header_kid():
    token = encrypt(PLAINTEXT, _with(KEYS["RSA"], kid="k1"), "RSA-OAEP", "A128GCM", headers={"kid": "x"})
    assert _header(token)["kid"] == "k1"


def test_jwe_large_key():
    key = key_from_pem((BASE_PATH / "data/keys/rsa8192.key").read_bytes())
    assert decrypt(encrypt(PLAINTEXT, key, "RSA-OAEP", "A128GCM"), [key]) == PLAINTEXT


def test_jwe_plaintext_within_limits():
    plaintext = b"a" * 1024 * 1024
    assert decrypt(encrypt(plaintext, KEYS["RSA"], "RSA-OAEP", "A128GCM"), [KEYS["RSA"]]) == plaintext


def test_jwe_oversized_ciphertext():
    token = encrypt(b"a" * (1024 * 1024 + 1), KEYS["RSA"], "RSA-OAEP", "A128GCM")
    with pytest.raises(JoseError) as exc:
        decrypt(token, [KEYS["RSA"]])
    assert exc.type is JoseError


def test_jwe_oversized_encrypted_key():
    segments = encrypt(PLAINTEXT, KEYS["RSA"], "RSA-OAEP", "A128GCM").split(".")
    segments[1] = "A" * (2 * 1024 + 1)
    with pytest.raises(JoseError) as exc:
        decrypt(".".join(segments), [KEYS["RSA"]])
    assert exc.type is JoseError


def test_jwe_oversized_header():
    token = encrypt(PLAINTEXT, KEYS["RSA"], "RSA-OAEP", "A128GCM", headers={"foo": "a" * 8 * 1024})
    with pytest.raises(JoseError) as exc:
        decrypt(token, [KEYS["RSA"]])
    assert exc.type is JoseError


def test_peek_jws():
    token = sign(PAYLOAD, _with(KEYS["RSA"], kid="k1"), "RS256", headers={"typ": "JWT"})
    assert peek(token) == ({"typ": "JWT", "alg": "RS256", "kid": "k1"}, json.loads(PAYLOAD))


def test_peek_unverified():
    assert peek(_tampered(sign(PAYLOAD, KEYS["RSA"], "RS256"), 2))[1] == json.loads(PAYLOAD)


def test_peek_jwe():
    token = encrypt(PLAINTEXT, KEYS["RSA"], "RSA-OAEP", "A128GCM")
    assert peek(token) == ({"alg": "RSA-OAEP", "enc": "A128GCM"}, None)


@pytest.mark.parametrize(
    "token",
    [
        "",
        "not a token",
        '{"a": "b.c.d"}',
        "a.b",
        "a.b.c.d",
        ".".join([_b64(b"[]"), _b64(PAYLOAD), ""]),
        ".".join([_b64(b'{"typ": "JWT"}'), _b64(PAYLOAD), ""]),
        ".".join([_b64(b'{"alg": "RS256"}'), _b64(b"not json"), ""]),
        ".".join([_b64(b'{"alg": "RS256"}'), _b64(b"[1]"), ""]),
    ],
)
def test_peek_malformed(token):
    with pytest.raises(JoseError):
        peek(token)


@pytest.mark.parametrize(
    "value, alg, expected",
    [
        # OpenID Connect Core 1.0, appendix A.3 and A.4
        ("jHkWEdUXMU1BwAsC4vtUsZwnNvTIxEl0z9K3vx5KF0Y", "RS256", "77QmUPtjPfzWtF2AnpK9RQ"),
        ("Qcb0Orv1zh30vL1MPRsbm-diHiMwcLyZvn1arpZv-Jxf_11jnpEX3Tgfvk", "RS256", "LDktKdoQak3Pk0cnXxCltA"),
        (b"Qcb0Orv1zh30vL1MPRsbm-diHiMwcLyZvn1arpZv-Jxf_11jnpEX3Tgfvk", "HS256", "LDktKdoQak3Pk0cnXxCltA"),
    ],
)
def test_left_hash_vectors(value, alg, expected):
    assert left_hash(value, alg) == expected


@pytest.mark.parametrize(
    "alg, size",
    [("ES384", 24), ("PS512", 32), ("EdDSA", 32)],
)
def test_left_hash_size(alg, size):
    value = left_hash("code", alg)
    assert len(base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))) == size


@pytest.mark.parametrize("alg", ["none", "RSA-OAEP", "XX256"])
def test_left_hash_unsupported(alg):
    with pytest.raises(UnsupportedAlgorithm):
        left_hash("code", alg)


def test_select_key_sign():
    keys = [KEYS["P-256"], _public(KEYS["RSA"]), KEYS["RSA"]]
    assert select_key(keys, "RS256", "sign") is KEYS["RSA"]


def test_select_key_verify_public():
    public = _public(KEYS["RSA"])
    assert select_key([KEYS["oct"], public], "PS256", "verify") is public


def test_select_key_skips_enc_key_for_signing():
    assert select_key([_with(KEYS["RSA"], use="enc")], "RS256", "sign") is None


def test_select_key_encrypt_public():
    public = _public(KEYS["RSA"])
    assert select_key([_with(KEYS["RSA"], use="sig"), public], "RSA-OAEP", "encrypt") is public


def test_select_key_decrypt_needs_private():
    assert select_key([_public(KEYS["RSA"])], "RSA-OAEP", "decrypt") is None
    assert select_key([KEYS["RSA"]], "RSA-OAEP", "decrypt") is KEYS["RSA"]


def test_select_key_rsa1_5():
    assert select_key([KEYS["RSA"]], "RSA1_5", "encrypt") is KEYS["RSA"]


def test_select_key_curve():
    assert select_key([KEYS["P-256"], KEYS["P-384"]], "ES384", "sign") is KEYS["P-384"]


@pytest.mark.parametrize(
    "alg, operation",
    [("none", "sign"), ("RS256", "encrypt"), ("RSA-OAEP", "sign"), ("XX256", "verify"), ("RS256", "wrap")],
)
def test_select_key_no_match(alg, operation):
    assert select_key(list(KEYS.values()), alg, operation) is None


def _hs256_with_header(header: dict[str, Any], secret: bytes) -> str:
    """Build an HS256 JWS by hand, since `sign` refuses headers it does not understand."""

    def b64(data: bytes) -> str:
        return base64.urlsafe_b64encode(data).rstrip(b"=").decode()

    signing_input = b64(json.dumps(header).encode()) + "." + b64(b'{"a": 1}')
    return signing_input + "." + b64(hmac.new(secret, signing_input.encode(), hashlib.sha256).digest())


@pytest.mark.parametrize(
    "header",
    [{"alg": "HS256", "crit": ["x-unknown"], "x-unknown": 1}, {"alg": "HS256", "crit": ["x-missing"]}],
    ids=["unknown_extension", "missing_extension"],
)
def test_verify_crit_header_rejected(header):
    """RFC 7515 section 4.1.11: a critical extension the recipient does not understand fails verification."""
    secret = b"0123456789abcdef0123456789abcdef"
    assert verify(_hs256_with_header({"alg": "HS256"}, secret), [key_from_secret(secret)]) == b'{"a": 1}'
    with pytest.raises(JoseError):
        verify(_hs256_with_header(header, secret), [key_from_secret(secret)])


def _non_extractable(native):
    """Wrap `native` like an HSM key exposed through PKCS#11: usable, but its private half cannot be read."""
    base = next(
        kind
        for kind in (
            rsa.RSAPrivateKey,
            ec.EllipticCurvePrivateKey,
            ed25519.Ed25519PrivateKey,
            ed448.Ed448PrivateKey,
            x25519.X25519PrivateKey,
        )
        if isinstance(native, kind)
    )

    def refuse(*args, **kwargs):
        raise RuntimeError("private key material is not extractable")

    def delegate(name):
        if isinstance(getattr(base, name), property):
            return property(lambda self: getattr(native, name))
        if name in ("__copy__", "__deepcopy__"):
            return lambda self, *args: self
        return lambda self, *args, **kwargs: getattr(native, name)(*args, **kwargs)

    members = {name: refuse if name.startswith("private_") else delegate(name) for name in base.__abstractmethods__}
    return type("NonExtractable" + base.__name__, (base,), members)()


@pytest.mark.parametrize("alg", ["RS256", "PS256", "ES256", "ES512", "EdDSA"])
def test_native_non_extractable_round_trip(alg):
    key = key_from_native(_non_extractable(NATIVE_KEYS[_key_name(alg)]), kid="hsm-1")
    token = sign(PAYLOAD, key, alg)
    assert _header(token) == {"alg": alg, "kid": "hsm-1"}
    assert verify(token, [key_from_jwk({**KEYS[_key_name(alg)].to_dict(), "kid": "hsm-1"})]) == PAYLOAD
    assert verify(token, [key]) == PAYLOAD


def test_native_public_form():
    native = NATIVE_KEYS["P-256"]
    key = key_from_native(_non_extractable(native), kid="hsm-1", use="sig")
    public = KEYS["P-256"].to_dict()
    assert key.to_dict() == {**public, "kid": "hsm-1", "use": "sig"}
    assert keys_to_jwks([key]) == {"keys": [key.to_dict()]}
    assert key.to_pem() == _pem(native, private=False)
    assert key.thumbprint() == KEYS["P-256"].thumbprint()
    assert (key.kid, key.use, key.kty) == ("hsm-1", "sig", "EC")


@pytest.mark.parametrize("native", [_non_extractable(NATIVE_KEYS["RSA"]), NATIVE_KEYS["RSA"]])
def test_native_private_export(native):
    key = key_from_native(native)
    with pytest.raises(KeyFormatError, match="not exportable"):
        key.to_dict(private=True)
    with pytest.raises(KeyFormatError, match="not exportable"):
        key.to_pem(private=True)
    with pytest.raises(KeyFormatError, match="not exportable"):
        keys_to_jwks([key], private=True)


def test_native_use_enc_cannot_sign():
    with pytest.raises(KeyNotFound):
        sign(PAYLOAD, key_from_native(_non_extractable(NATIVE_KEYS["RSA"]), use="enc"), "RS256")


def test_native_alg_restricts_key():
    key = key_from_native(_non_extractable(NATIVE_KEYS["RSA"]), kid="hsm-1", alg="RS256")
    assert key.alg == "RS256"
    assert key.to_dict()["alg"] == "RS256"
    assert verify(sign(PAYLOAD, key, "RS256"), [key_from_jwk(key.to_dict())]) == PAYLOAD
    with pytest.raises(KeyNotFound):
        sign(PAYLOAD, key, "PS256")


@pytest.mark.parametrize(
    "native, alg",
    [
        (NATIVE_KEYS["RSA"], "RSA-OAEP"),
        (NATIVE_KEYS["RSA"], "RSA-OAEP-256"),
        (NATIVE_KEYS["P-256"], "ECDH-ES"),
        (NATIVE_KEYS["P-384"], "ECDH-ES+A256KW"),
        (x25519.X25519PrivateKey.generate(), "ECDH-ES+A128KW"),
    ],
)
def test_native_non_extractable_decrypt(native, alg):
    key = key_from_native(_non_extractable(native), kid="hsm-enc", use="enc", alg=alg)
    token = encrypt(PAYLOAD, key_from_jwk(key.to_dict()), alg, "A256GCM")
    assert decrypt(token, [key]) == PAYLOAD
    with pytest.raises(KeyNotFound):
        sign(PAYLOAD, key, "RS256" if key.kty == "RSA" else "ES256")
