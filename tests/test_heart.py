import time
from typing import Any

import pytest

from oic import jose
from oic.extension.heart import HeartSoftwareStatement

EC_JWK = {
    "kty": "EC",
    "crv": "P-256",
    "x": "18wHLeIgW9wVN6VD1Txgpqy2LszYkMf6J8njVAibvhM",
    "y": "-V4dS4UaLMgP_4fY4j8ir7cl1TXlFdAgcx55o7TkcSA",
}


def _statement(jwks: dict[str, Any]) -> HeartSoftwareStatement:
    now = int(time.time())
    return HeartSoftwareStatement(
        redirect_uris=["https://client.example.org/cb"],
        grant_types="authorization_code",
        jwks_uri="https://client.example.org/jwks",
        jwks=jwks,
        client_name="client",
        client_uri="https://client.example.org",
        iss="https://client.example.org",
        sub="client",
        aud=["https://server.example.com"],
        exp=now + 3600,
        iat=now,
        jti="jti",
    )


def test_verify_valid_jwks():
    _statement({"keys": [EC_JWK]}).verify()


def test_verify_invalid_jwks():
    with pytest.raises(jose.KeyFormatError):
        _statement({"keys": [{"kty": "RSA", "n": "x"}]}).verify()


def test_verify_jwks_without_keys():
    with pytest.raises(SyntaxError):
        _statement({"foo": []}).verify()
