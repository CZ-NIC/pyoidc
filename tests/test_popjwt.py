import json
import os

import pytest

from oic import jose
from oic.extension.popjwt import PJWT, PopJWT

__author__ = "roland"

with open(os.path.join(os.path.dirname(__file__), "data/keys/cert.key"), "rb") as _f:
    RSA_PRIVATE_KEY = _f.read()


def _eq(l1, l2):
    return set(l1) == set(l2)


def test_pop_jwk():
    jwt = {
        "iss": "https://server.example.com",
        "aud": "https://client.example.org",
        "exp": 1361398824,
        "cnf": {
            "jwk": {
                "kty": "EC",
                "use": "sig",
                "crv": "P-256",
                "x": "18wHLeIgW9wVN6VD1Txgpqy2LszYkMf6J8njVAibvhM",
                "y": "-V4dS4UaLMgP_4fY4j8ir7cl1TXlFdAgcx55o7TkcSA",
            }
        },
    }
    pjwt = PJWT(**jwt)

    s = pjwt.to_json()

    assert s

    de_pjwt = PJWT().from_json(s)
    assert _eq(de_pjwt.keys(), ["iss", "aud", "exp", "cnf"])
    assert list(de_pjwt["cnf"].keys()) == ["jwk"]
    assert _eq(de_pjwt["cnf"]["jwk"].keys(), ["kty", "use", "crv", "x", "y"])


RSA_KEY = jose.key_from_jwk({**jose.key_from_pem(RSA_PRIVATE_KEY).to_dict(private=True), "kid": "some-key-id"})
ENCRYPTION_KEYS = [RSA_KEY]


def _encrypt(jwk: dict[str, str]) -> str:
    return jose.encrypt(json.dumps(jwk).encode(), RSA_KEY, "RSA-OAEP", "A256CBC-HS512")


def test_pop_jwe():
    jwk = {
        "kty": "oct",
        "alg": "HS256",
        "k": "ZoRSOrFzN_FzUA5XKMYoVHyzff5oRJxl-IXRtztJ6uE",
    }

    _jwe = _encrypt(jwk)

    jwt = {
        "iss": "https://server.example.com",
        "aud": "https://client.example.org",
        "exp": 1361398824,
        "cnf": {"jwe": _jwe},
    }

    pjwt = PJWT(**jwt)

    s = pjwt.to_json()

    de_pjwt = PJWT().from_json(s)
    assert _eq(de_pjwt.keys(), ["iss", "aud", "exp", "cnf"])
    assert list(de_pjwt["cnf"].keys()) == ["jwe"]
    _jwe = de_pjwt["cnf"]["jwe"]
    msg = jose.decrypt(_jwe, ENCRYPTION_KEYS)
    assert msg

    assert json.loads(msg) == jwk


def test_pop_kid():
    jwt = {
        "iss": "https://server.example.com",
        "aud": "https://client.example.org",
        "exp": 1361398824,
        "cnf": {"kid": "dfd1aa97-6d8d-4575-a0fe-34b96de2bfad"},
    }

    pjwt = PJWT(**jwt)

    s = pjwt.to_json()

    assert s

    de_pjwt = PJWT().from_json(s)
    assert _eq(de_pjwt.keys(), ["iss", "aud", "exp", "cnf"])
    assert list(de_pjwt["cnf"].keys()) == ["kid"]
    assert de_pjwt["cnf"]["kid"] == jwt["cnf"]["kid"]  # type: ignore


def test_pop_jku():
    jwt = {
        "iss": "https://server.example.com",
        "sub": "17760704",
        "aud": "https://client.example.org",
        "exp": 1440804813,
        "cnf": {"jku": "https://keys.example.net/pop-keys.json", "kid": "2015-08-28"},
    }

    pjwt = PJWT(**jwt)

    s = pjwt.to_json()

    assert s

    de_pjwt = PJWT().from_json(s)
    assert _eq(de_pjwt.keys(), ["iss", "sub", "aud", "exp", "cnf"])
    assert _eq(de_pjwt["cnf"].keys(), ["jku", "kid"])
    assert de_pjwt["cnf"].to_dict() == jwt["cnf"]


def test_pjwt_with_jwk():
    pj = PopJWT("https://server.example.com", "https://client.example.org", sub="12345678")

    jwk = {
        "kty": "EC",
        "use": "sig",
        "crv": "P-256",
        "x": "18wHLeIgW9wVN6VD1Txgpqy2LszYkMf6J8njVAibvhM",
        "y": "-V4dS4UaLMgP_4fY4j8ir7cl1TXlFdAgcx55o7TkcSA",
    }

    pjwt = pj.pack_jwk(jwk)

    s = pjwt.to_json()

    assert s

    de_pjwt = PJWT().from_json(s)
    assert _eq(de_pjwt.keys(), ["iss", "aud", "exp", "cnf", "sub", "iat"])
    assert list(de_pjwt["cnf"].keys()) == ["jwk"]
    assert _eq(de_pjwt["cnf"]["jwk"].keys(), ["kty", "use", "crv", "x", "y"])


def test_pjwt_with_jwe():
    pj = PopJWT("https://server.example.com", "https://client.example.org", sub="12345678")

    jwk = {
        "kty": "oct",
        "alg": "HS256",
        "k": "ZoRSOrFzN_FzUA5XKMYoVHyzff5oRJxl-IXRtztJ6uE",
    }

    pjwt = pj.pack_jwe(jwe=_encrypt(jwk))

    s = pjwt.to_json()

    de_pjwt = PJWT().from_json(s)
    assert _eq(de_pjwt.keys(), ["iss", "aud", "exp", "cnf", "sub", "iat"])
    assert list(de_pjwt["cnf"].keys()) == ["jwe"]
    _jwe = de_pjwt["cnf"]["jwe"]
    msg = jose.decrypt(_jwe, ENCRYPTION_KEYS)
    assert msg

    assert json.loads(msg) == jwk


def test_pjwt_with_jwe_jwk():
    pj = PopJWT(
        "https://server.example.com",
        "https://client.example.org",
        sub="12345678",
        keys=ENCRYPTION_KEYS,
    )

    jwk = {
        "kty": "oct",
        "alg": "HS256",
        "k": "ZoRSOrFzN_FzUA5XKMYoVHyzff5oRJxl-IXRtztJ6uE",
    }

    pjwt = pj.pack_jwe(jwk=jwk, kid="some-key-id")

    s = pjwt.to_json()

    de_pjwt = PJWT().from_json(s)
    assert _eq(de_pjwt.keys(), ["iss", "aud", "exp", "cnf", "sub", "iat"])
    assert list(de_pjwt["cnf"].keys()) == ["jwe"]
    _jwe = de_pjwt["cnf"]["jwe"]
    assert jose.peek(_jwe)[0]["kid"] == "some-key-id"
    msg = jose.decrypt(_jwe, ENCRYPTION_KEYS)
    assert msg

    assert json.loads(msg) == jwk


def test_pjwt_with_jwe_jwk_unknown_kid():
    pj = PopJWT("https://server.example.com", "https://client.example.org", keys=ENCRYPTION_KEYS)

    with pytest.raises(jose.KeyNotFound):
        pj.pack_jwe(jwk={"kty": "oct", "k": "ZoRSOrFzN_FzUA5XKMYoVHyzff5oRJxl-IXRtztJ6uE"}, kid="unknown")


def test_pjwt_with_jwe_jwk_no_keys():
    pj = PopJWT("https://server.example.com", "https://client.example.org")

    with pytest.raises(jose.KeyNotFound):
        pj.pack_jwe(jwk={"kty": "oct", "k": "ZoRSOrFzN_FzUA5XKMYoVHyzff5oRJxl-IXRtztJ6uE"})


def test_pjwt_with_kid():
    pj = PopJWT("https://server.example.com", "https://client.example.org", sub="12345678")

    pjwt = pj.pack_kid("some-key-id")

    s = pjwt.to_json()

    assert s

    de_pjwt = PJWT().from_json(s)
    assert _eq(de_pjwt.keys(), ["iss", "aud", "exp", "cnf", "sub", "iat"])
    assert list(de_pjwt["cnf"].keys()) == ["kid"]
    assert de_pjwt["cnf"]["kid"] == "some-key-id"


def test_pjwt_unpack_jwk():
    pj = PopJWT("https://server.example.com", "https://client.example.org", sub="12345678")

    jwk = {
        "kty": "EC",
        "use": "sig",
        "crv": "P-256",
        "x": "18wHLeIgW9wVN6VD1Txgpqy2LszYkMf6J8njVAibvhM",
        "y": "-V4dS4UaLMgP_4fY4j8ir7cl1TXlFdAgcx55o7TkcSA",
    }

    pjwt = pj.pack_jwk(jwk)

    s = pjwt.to_json()

    _jwt = PopJWT().unpack(s)

    assert _eq(_jwt.keys(), ["iss", "aud", "exp", "cnf", "sub", "iat"])
    assert list(_jwt["cnf"].keys()) == ["jwk"]
    assert _eq(_jwt["cnf"]["jwk"].keys(), ["kty", "use", "crv", "x", "y"])


def test_pjwt_unpack_jwe():
    pj = PopJWT("https://server.example.com", "https://client.example.org", sub="12345678")

    jwk = {
        "kty": "oct",
        "alg": "HS256",
        "k": "ZoRSOrFzN_FzUA5XKMYoVHyzff5oRJxl-IXRtztJ6uE",
    }

    pjwt = pj.pack_jwe(jwe=_encrypt(jwk))

    s = pjwt.to_json()

    _jwt = PopJWT(keys=ENCRYPTION_KEYS).unpack(s)

    assert _eq(_jwt.keys(), ["iss", "aud", "exp", "cnf", "sub", "iat"])
    assert _eq(_jwt["cnf"].keys(), ["jwk", "jwe"])

    assert _jwt["cnf"]["jwk"] == jwk


def test_pjwt_unpack_jwe_without_keys():
    pjwt = PopJWT().pack_jwe(jwe=_encrypt({"kty": "oct", "k": "ZoRSOrFzN_FzUA5XKMYoVHyzff5oRJxl-IXRtztJ6uE"}))

    with pytest.raises(jose.KeyNotFound):
        PopJWT().unpack(pjwt.to_json())
