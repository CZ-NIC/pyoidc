import json
from typing import Any
from urllib.parse import parse_qs, urlparse

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from oic import jose
from oic.extension.message import TokenIntrospectionResponse
from oic.extension.signed_http_req import SignedHttpRequest
from oic.oauth2 import compact
from oic.utils.jwt import JWT

__author__ = "roland"


def sign_http_args(method, url, headers, body=""):
    p = urlparse(url)

    kwargs = {"path": p.path, "host": p.netloc, "headers": headers, "method": method}

    if body:
        kwargs["body"] = body

    query_params = compact(parse_qs(p.query))
    kwargs["query_params"] = query_params
    return kwargs


class PoPCallBack:
    def __init__(self, key: jose.Key, alg: str) -> None:
        self.key = key
        self.alg = alg

    def __call__(self, method, url, **kwargs):
        try:
            body = kwargs["body"]
        except KeyError:
            body = None
        try:
            headers = kwargs["headers"]
        except KeyError:
            headers = {}

        _kwargs = sign_http_args(method, url, headers, body)
        shr = SignedHttpRequest(self.key)
        kwargs["Authorization"] = "pop {}".format(shr.sign(alg=self.alg, **_kwargs))
        return kwargs


MIN_RSA_KEY_SIZE = 2048


def _check_key_size(key_size: int) -> int:
    if key_size < MIN_RSA_KEY_SIZE:
        raise ValueError("RSA key size must be at least {} bits, got {}".format(MIN_RSA_KEY_SIZE, key_size))
    return key_size


class PoPClient:
    def __init__(self, key_size: int = MIN_RSA_KEY_SIZE, sign_alg="RS256"):
        self.key_size = _check_key_size(key_size)
        self.state2key: dict[str, jose.Key] = {}
        self.token2key: dict[str, jose.Key] = {}
        self.alg = sign_alg

    def update(self, msg, state, key_size: int | None = None):
        """Use to 'update' the AccessToken Request.

        :param msg:
        :param state: Used to map access token response to this request
        :param key_size: RSA key size in bits, at least 2048; defaults to the client's ``key_size``
        :return:
        """
        key_size = self.key_size if key_size is None else _check_key_size(key_size)

        native = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
        key = jose.key_from_pem(
            native.private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()
            )
        )
        self.state2key[state] = key
        msg["key"] = json.dumps(key.to_dict())
        return msg

    def handle_access_token_response(self, resp):
        """Map access token to a keypair.

        :param resp: AccessTokenResponse instance
        """
        self.token2key[resp["access_token"]] = self.state2key[resp["state"]]


class PoPAS:
    def __init__(self, me):
        self.thumbprint2key: dict[str, jose.Key] = {}
        self.keyjar = None
        self.me = me

    def store_key(self, key: dict[str, Any]) -> str:
        _key = jose.key_from_jwk(key)
        # Store key with thumbprint as key
        key_thumbprint = _key.thumbprint()
        self.thumbprint2key[key_thumbprint] = _key
        return key_thumbprint

    def create_access_token(self, key_thumbprint):
        # creating the access_token
        jwt_constructor = JWT(self.keyjar, iss=self.me)
        # Audience is myself
        return jwt_constructor.pack(kid="abc", cnf={"kid": key_thumbprint}, aud=self.me)

    def token_introspection(self, token):
        jwt_constructor = JWT(self.keyjar, iss=self.me)
        res = jwt_constructor.unpack(token)

        tir = TokenIntrospectionResponse(active=True)
        key = self.thumbprint2key[res["cnf"]["kid"]]
        tir["key"] = json.dumps(key.to_dict(private=key.kty == "oct"))

        return tir


class PoPRS:
    def __init__(self):
        self.token2key: dict[str, jose.Key] = {}

    def store_key(self, access_token: str, tir: TokenIntrospectionResponse) -> None:
        """Store key that was returned in response from token introspection.

        :param access_token: The token that was introspected
        :param tir: TokenIntrospectionResponse instance
        """
        self.token2key[access_token] = jose.key_from_jwk(json.loads(tir["key"]))

    def eval_signed_http_request(self, pop_token, access_token, method, url, headers, body=""):
        kwargs = sign_http_args(method, url, headers, body)

        shr = SignedHttpRequest(self.token2key[access_token])
        return shr.verify(
            signature=pop_token,
            strict_query_params_verification=True,
            strict_headers_verification=True,
            **kwargs,
        )
