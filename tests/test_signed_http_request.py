# pylint: disable=missing-docstring
import copy
import json
import os
from collections import Counter
from typing import Any

import pytest

from oic import jose
from oic.extension.signed_http_req import SignedHttpRequest, ValidationError, get_hash_size, hash_value, serialize_dict

ALG = "HS256"
SIGN_KEY = jose.key_from_secret(b"a_key_that_is_long_enough_for_hs256")
RSA_KEY_PATH = os.path.join(os.path.dirname(__file__), "data/keys/cert.key")

DEFAULT_DATA: dict[str, Any] = {
    "key": SIGN_KEY,
    "method": "GET",
    "host": "host",
    "path": "/foo/bar",
    "query_params": {"k1": "v1", "k2": "v2"},
    "headers": {"h1": "d1", "h2": "d2"},
    "body": "my body",
}


def test_sign_empty_http_req():
    with pytest.raises(ValueError):
        SignedHttpRequest(SIGN_KEY).sign(ALG)


def test_serialize():
    data = {"key_1": "v1", "key_2": "v2", "key_3": "v3"}
    form = ".{}:{}"
    keys, serialized_data = serialize_dict(data, form)

    assert Counter(keys) == Counter(data.keys())

    data_parts = serialized_data.split(".")[1:]
    for index, part in enumerate(data_parts):
        key, value = part.split(":")

        assert key == keys[index]
        assert value == data[key]


@pytest.mark.parametrize("value,expected", [("RS256", 256), ("RS384", 384), ("RS512", 512)])
def test_get_hash_size(value, expected):
    assert get_hash_size(value) == expected


def test_hash_value():
    data = "some_test_string"
    with pytest.raises(ValueError):
        hash_value(123, data)
    assert hash_value(256, data)


def test_verify():
    timestamp = 12347456
    shr = SignedHttpRequest(SIGN_KEY)
    result = shr.sign(alg=ALG, time_stamp=12347456, **DEFAULT_DATA)
    signature = shr.verify(signature=result, **DEFAULT_DATA)

    assert signature["ts"] == timestamp


def test_verify_fail_wrong_key():
    shr = SignedHttpRequest(SIGN_KEY)
    result = shr.sign(alg=ALG, **DEFAULT_DATA)
    with pytest.raises(ValidationError):
        rshr = SignedHttpRequest(jose.key_from_secret(b"wrong_key_that_is_long_enough_hs256"))
        rshr.verify(signature=result, **DEFAULT_DATA)


@pytest.mark.parametrize(
    "param,value",
    [
        ("method", "FAIL"),
        ("host", "FAIL"),
        ("path", "FAIL"),
        ("query_params", {"k1": "v1", "k2": "FAIL"}),
        ("headers", {"h1": "d1", "h2": "FAIL"}),
        ("body", "FAIL"),
    ],
)
def test_verify_fail(param, value):
    shr = SignedHttpRequest(SIGN_KEY)
    result = shr.sign(alg=ALG, **DEFAULT_DATA)

    wrong_data = DEFAULT_DATA.copy()
    wrong_data[param] = value
    with pytest.raises(ValidationError):
        shr.verify(signature=result, **wrong_data)


@pytest.mark.parametrize("param", ["query_params", "headers"])
def test_verify_strict_with_too_many(param):
    shr = SignedHttpRequest(SIGN_KEY)
    result = shr.sign(alg=ALG, **DEFAULT_DATA)

    request_with_extra_params = copy.deepcopy(DEFAULT_DATA)
    request_with_extra_params[param]["foo"] = "bar"  # insert extra param
    with pytest.raises(ValidationError):
        shr.verify(
            signature=result,
            strict_query_params_verification=True,
            strict_headers_verification=True,
            **request_with_extra_params,
        )


@pytest.mark.parametrize("param", ["query_params", "headers"])
def test_verify_with_too_few(param):
    test_data = copy.deepcopy(DEFAULT_DATA)
    test_data[param]["foo"] = "bar"  # insert extra param
    shr = SignedHttpRequest(SIGN_KEY)
    result = shr.sign(alg=ALG, **test_data)

    with pytest.raises(ValidationError):
        shr.verify(signature=result, **DEFAULT_DATA)


@pytest.mark.parametrize("param", ["query_params", "headers"])
def test_verify_not_strict(param):
    shr = SignedHttpRequest(SIGN_KEY)
    result = shr.sign(alg=ALG, **DEFAULT_DATA)

    request_with_extra_params = copy.deepcopy(DEFAULT_DATA)
    request_with_extra_params[param]["foo"] = "bar"  # insert extra param
    shr.verify(
        signature=result,
        strict_query_params_verification=False,
        strict_headers_verification=False,
        **DEFAULT_DATA,
    )


def test_verify_fail_on_missing_body():
    shr = SignedHttpRequest(SIGN_KEY)
    result = shr.sign(alg=ALG, body="abcdef")
    with pytest.raises(ValidationError):
        shr.verify(signature=result)


def test_sign_specifies_jws_typ_pop():
    shr = SignedHttpRequest(SIGN_KEY)
    result = shr.sign(alg=ALG, body="abcdef")
    assert jose.peek(result)[0]["typ"] == "pop"


def test_verify_reject_jws_wo_typ_pop():
    method = "GET"

    signature_without_typ = jose.sign(json.dumps({"m": method}).encode(), SIGN_KEY, ALG)
    shr = SignedHttpRequest(SIGN_KEY)
    with pytest.raises(ValidationError) as exc:
        shr.verify(signature_without_typ, method=method)

    assert "typ" in str(exc.value)


def test_verify_rs256():
    with open(RSA_KEY_PATH, "rb") as f:
        key = jose.key_from_pem(f.read())
    shr = SignedHttpRequest(key)
    result = shr.sign(alg="RS256", time_stamp=12347456, **DEFAULT_DATA)

    assert shr.verify(signature=result, **DEFAULT_DATA)["ts"] == 12347456


def test_verify_rs256_with_public_key():
    with open(RSA_KEY_PATH, "rb") as f:
        key = jose.key_from_pem(f.read())
    result = SignedHttpRequest(key).sign(alg="RS256", **DEFAULT_DATA)
    public_key = jose.key_from_jwk(key.to_dict())

    assert SignedHttpRequest(public_key).verify(signature=result, **DEFAULT_DATA)


@pytest.mark.parametrize("signature", ["garbage", "a.b.c", "a.b.c.d.e"])
def test_verify_reject_not_jws(signature):
    with pytest.raises(ValidationError):
        SignedHttpRequest(SIGN_KEY).verify(signature, method="GET")


def test_verify_reject_jwe():
    with open(RSA_KEY_PATH, "rb") as f:
        key = jose.key_from_pem(f.read())
    token = jose.encrypt(json.dumps({"m": "GET"}).encode(), key, "RSA-OAEP", "A128CBC-HS256")

    with pytest.raises(ValidationError):
        SignedHttpRequest(key).verify(token, method="GET")
