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

from oic.jose import (
    ALLOWED_SIGNING_ALGS,
    BadSignature,
    JoseError,
    Key,
    KeyFormatError,
    KeyNotFound,
    UnsupportedAlgorithm,
    _backend,
    _registry,
    key_from_jwk,
    key_from_pem,
    key_from_secret,
    keys_from_jwks,
    keys_to_jwks,
    sign,
    verify,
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
    lambda: keys_from_jwks({"keys": [{"kty": "foo"}]}),
]


@pytest.mark.parametrize("load", BAD_INPUTS)
def test_bad_input(load):
    with pytest.raises(KeyFormatError):
        load()


def test_pem_unsupported_key_type(monkeypatch):
    # PEM types cryptography loads but joserfc cannot hold (DSA, DH) are all deprecated upstream
    monkeypatch.setattr("oic.jose._load_pem", lambda data, password: object())
    with pytest.raises(KeyFormatError, match="Unsupported PEM key type"):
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
        verify(".".join([header, payload, signature + "A" * 2048]), [KEYS["oct"]])
    assert exc.type is JoseError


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


def test_only_jose_imports_joserfc():
    src = BASE_PATH.parent / "src" / "oic"
    importers = {
        path.relative_to(src).as_posix()
        for path in src.rglob("*.py")
        if re.search(r"^\s*(from|import)\s+joserfc\b", path.read_text(), re.MULTILINE)
    }
    assert importers == {"jose.py"}


def _b64decode(segment: str) -> bytes:
    return base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))


def test_key_from_secret_use():
    key = key_from_secret(b"some_secret", use="enc")
    assert key.use == "enc"
    assert key.from_secret


def test_key_from_secret_invalid_use():
    with pytest.raises(KeyFormatError):
        key_from_secret(b"some_secret", use="foo")


def test_key_from_secret_origin():
    assert key_from_secret(b"some_secret").from_secret
    assert not key_from_jwk({"kty": "oct", "k": _b64(b"some_secret")}).from_secret
    assert not key_from_jwk(KEYS["RSA"].to_dict(private=True), from_secret=True).from_secret


def test_hs256_uses_raw_secret():
    token = sign(PAYLOAD, key_from_secret(b"some_secret"), "HS256")
    signing_input, signature = token.rsplit(".", 1)
    expected = hmac.new(b"some_secret", signing_input.encode(), hashlib.sha256).digest()
    assert _b64decode(signature) == expected
    assert verify(token, [key_from_secret(b"some_secret")]) == PAYLOAD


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
