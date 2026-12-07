import base64
import json
import os
import time
from types import SimpleNamespace
from unittest.mock import Mock, patch
from urllib.parse import quote_plus

import pytest
import responses
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from oic.exception import FailedAuthentication
from oic.extension.provider import Provider
from oic.jose import Key, key_from_jwk, key_from_pem, key_from_secret, keys_to_jwks, peek, sign, verify
from oic.oauth2 import Client
from oic.oauth2.grant import Grant
from oic.oauth2.message import (
    AccessTokenRequest,
    AccessTokenResponse,
    AuthorizationResponse,
    RefreshAccessTokenRequest,
    ResourceRequest,
)
from oic.oic import JWT_BEARER
from oic.oic.message import AuthnToken
from oic.utils.authn.authn_context import AuthnBroker
from oic.utils.authn.client import (
    AuthnFailure,
    BearerBody,
    BearerHeader,
    ClientSecretBasic,
    ClientSecretJWT,
    ClientSecretPost,
    PrivateKeyJWT,
    check_key_availability,
    valid_client_info,
    verify_client,
)
from oic.utils.authn.user import UserAuthnMethod
from oic.utils.authz import Implicit
from oic.utils.http_util import Response
from oic.utils.keystore import KeyStore

BASE_PATH = os.path.abspath(os.path.dirname(__file__))


def _rsa_key() -> Key:
    with open(os.path.join(BASE_PATH, "data/keys/rsa.key"), "rb") as f:
        return key_from_pem(f.read())


def _other_rsa_key() -> Key:
    native = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key_from_pem(
        native.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
    )


class DummyAuthn(UserAuthnMethod):
    def __init__(self, srv, user):
        UserAuthnMethod.__init__(self, srv)
        self.user = user

    def authenticated_as(self, cookie=None, **kwargs):
        return {"uid": self.user}


def _eq(l1, l2):
    return set(l1) == set(l2)


@pytest.fixture
def client():
    cli = Client(client_id="A", config={"issuer": "https://example.com/as"})
    cli.client_secret = "boarding pass"
    return cli


class TestClientSecretBasic:
    def test_construct(self, client):
        cis = AccessTokenRequest(code="foo", redirect_uri="http://example.com")

        csb = ClientSecretBasic(client)
        http_args = csb.construct(cis)
        cred = "{}:{}".format(quote_plus("A"), quote_plus("boarding pass"))
        assert http_args == {
            "headers": {"Authorization": "Basic {}".format(base64.b64encode(cred.encode("utf-8")).decode("utf-8"))}
        }

    def test_does_not_remove_padding(self):
        cis = AccessTokenRequest(code="foo", redirect_uri="http://example.com")

        csb = ClientSecretBasic(None)
        http_args = csb.construct(cis, user="ab", password="c")

        assert http_args["headers"]["Authorization"].endswith("==")


class TestBearerHeader:
    def test_construct(self, client):
        request_args = {"access_token": "Sesame"}
        bh = BearerHeader(client)
        http_args = bh.construct(request_args=request_args)

        assert http_args == {"headers": {"Authorization": "Bearer Sesame"}}

    def test_construct_with_http_args(self, client):
        request_args = {"access_token": "Sesame"}
        bh = BearerHeader(client)
        http_args = bh.construct(request_args=request_args, http_args={"foo": "bar"})

        assert _eq(http_args.keys(), ["foo", "headers"])
        assert http_args["headers"] == {"Authorization": "Bearer Sesame"}

    def test_construct_with_headers(self, client):
        request_args = {"access_token": "Sesame"}

        bh = BearerHeader(client)
        http_args = bh.construct(request_args=request_args, http_args={"headers": {"x-foo": "bar"}})

        assert _eq(http_args.keys(), ["headers"])
        assert _eq(http_args["headers"].keys(), ["Authorization", "x-foo"])
        assert http_args["headers"]["Authorization"] == "Bearer Sesame"

    def test_construct_with_resource_request(self, client):
        bh = BearerHeader(client)
        cis = ResourceRequest(access_token="Sesame")

        http_args = bh.construct(cis)

        assert "access_token" not in cis
        assert http_args == {"headers": {"Authorization": "Bearer Sesame"}}

    def test_construct_with_token(self, client):
        resp1 = AuthorizationResponse(code="auth_grant", state="state")
        client.parse_response(AuthorizationResponse, resp1.to_urlencoded(), "urlencoded")
        resp2 = AccessTokenResponse(access_token="token1", token_type="Bearer", expires_in=0, state="state")
        client.parse_response(AccessTokenResponse, resp2.to_urlencoded(), "urlencoded")

        http_args = BearerHeader(client).construct(ResourceRequest(), state="state")
        assert http_args == {"headers": {"Authorization": "Bearer token1"}}


class TestBearerBody:
    def test_construct_with_request_args(self, client):
        request_args = {"access_token": "Sesame"}
        cis = ResourceRequest()
        http_args = BearerBody(client).construct(cis, request_args)

        assert cis["access_token"] == "Sesame"
        assert http_args is None

    def test_construct_with_state(self, client):
        resp = AuthorizationResponse(code="code", state="state")
        grant = Grant()
        grant.add_code(resp)
        atr = AccessTokenResponse(
            access_token="2YotnFZFEjr1zCsicMWpAA",
            token_type="example",
            refresh_token="tGzv3JOkF0XG5Qx2TlKWIA",
            example_parameter="example_value",
            scope=["inner", "outer"],
        )
        grant.add_token(atr)
        client.grant["state"] = grant

        cis = ResourceRequest()
        http_args = BearerBody(client).construct(cis, {}, state="state", scope="inner")
        assert cis["access_token"] == "2YotnFZFEjr1zCsicMWpAA"
        assert http_args is None

    def test_construct_with_request(self, client):
        resp1 = AuthorizationResponse(code="auth_grant", state="state")
        client.parse_response(AuthorizationResponse, resp1.to_urlencoded(), "urlencoded")
        resp2 = AccessTokenResponse(access_token="token1", token_type="Bearer", expires_in=0, state="state")
        client.parse_response(AccessTokenResponse, resp2.to_urlencoded(), "urlencoded")

        cis = ResourceRequest()
        BearerBody(client).construct(cis, state="state")

        assert "access_token" in cis
        assert cis["access_token"] == "token1"


class TestClientSecretPost:
    def test_construct(self, client):
        cis = AccessTokenRequest(code="foo", redirect_uri="http://example.com")
        csp = ClientSecretPost(client)
        http_args = csp.construct(cis)

        assert cis["client_id"] == "A"
        assert cis["client_secret"] == "boarding pass"
        assert http_args is None

        cis = AccessTokenRequest(code="foo", redirect_uri="http://example.com")
        http_args = csp.construct(cis, {}, http_args={"client_secret": "another"})
        assert cis["client_id"] == "A"
        assert cis["client_secret"] == "another"
        assert http_args == {}


class TestPrivateKeyJWT:
    def test_construct(self, client):
        client.keyjar.add_keys("", [_rsa_key()])
        client.token_endpoint = "https://example.com/token"
        client.provider_info = {
            "issuer": "https://example.com/",
            "token_endpoint": "https://example.com/token",
        }
        cis = AccessTokenRequest()
        pkj = PrivateKeyJWT(client)
        http_args = pkj.construct(cis, algorithm="RS256", authn_endpoint="token")
        assert http_args == {}
        cas = cis["client_assertion"]
        header, jso = peek(cas)
        assert jso is not None
        assert _eq(jso.keys(), ["aud", "iss", "sub", "jti", "exp", "iat"])
        assert header == {"alg": "RS256"}
        assert jso["aud"] == [client.provider_info["token_endpoint"]]

    @staticmethod
    def _two_keys(client) -> None:
        client.keyjar.add_keys(
            "",
            [
                key_from_jwk({**key.to_dict(private=True), "kid": kid})
                for kid, key in [("first", _rsa_key()), ("second", _other_rsa_key())]
            ],
        )
        client.provider_info = {"issuer": "https://example.com/", "token_endpoint": "https://example.com/token"}

    def test_construct_kid_from_client_config(self, client):
        self._two_keys(client)
        client.kid["sig"]["RSA"] = "second"
        cis = AccessTokenRequest()
        PrivateKeyJWT(client).construct(cis, algorithm="RS256", authn_endpoint="token")
        assert peek(cis["client_assertion"])[0]["kid"] == "second"

    def test_construct_kid_argument(self, client):
        self._two_keys(client)
        cis = AccessTokenRequest()
        PrivateKeyJWT(client).construct(cis, algorithm="RS256", authn_endpoint="token", kid="second")
        assert peek(cis["client_assertion"])[0]["kid"] == "second"

    def test_construct_without_kid_uses_first(self, client):
        self._two_keys(client)
        cis = AccessTokenRequest()
        PrivateKeyJWT(client).construct(cis, algorithm="RS256", authn_endpoint="token")
        assert peek(cis["client_assertion"])[0]["kid"] == "first"


class TestClientSecretJWT_TE:
    def test_client_secret_jwt(self, client):
        client.token_endpoint = "https://example.com/token"
        client.provider_info = {
            "issuer": "https://example.com/",
            "token_endpoint": "https://example.com/token",
        }

        csj = ClientSecretJWT(client)
        cis = AccessTokenRequest()

        csj.construct(cis, algorithm="HS256", authn_endpoint="token")
        assert cis["client_assertion_type"] == JWT_BEARER
        assert "client_assertion" in cis
        cas = cis["client_assertion"]
        header, jso = peek(cas)
        assert jso is not None
        assert _eq(jso.keys(), ["aud", "iss", "sub", "jti", "exp", "iat"])
        assert header == {"alg": "HS256"}

        info = json.loads(verify(cas, [key_from_secret(client.client_secret.encode())]))

        assert _eq(info.keys(), ["aud", "iss", "sub", "jti", "exp", "iat"])
        assert info["aud"] == [client.provider_info["token_endpoint"]]


class TestClientSecretJWT_UI:
    def test_client_secret_jwt(self, client):
        client.token_endpoint = "https://example.com/token"
        client.provider_info = {
            "issuer": "https://example.com/",
            "token_endpoint": "https://example.com/token",
        }

        csj = ClientSecretJWT(client)
        cis = AccessTokenRequest()

        csj.construct(cis, algorithm="HS256", authn_endpoint="userinfo")
        assert cis["client_assertion_type"] == JWT_BEARER
        assert "client_assertion" in cis
        cas = cis["client_assertion"]
        header, jso = peek(cas)
        assert jso is not None
        assert _eq(jso.keys(), ["aud", "iss", "sub", "jti", "exp", "iat"])
        assert header == {"alg": "HS256"}

        info = json.loads(verify(cas, [key_from_secret(client.client_secret.encode())]))

        assert _eq(info.keys(), ["aud", "iss", "sub", "jti", "exp", "iat"])
        assert info["aud"] == [client.provider_info["issuer"]]


class TestJWSAuthnVerify:
    @staticmethod
    def _server(keyjar: KeyStore) -> SimpleNamespace:
        return SimpleNamespace(keyjar=keyjar, cdb={"A": {}}, baseurl="https://example.com/")

    @staticmethod
    def _assertion(client, method, algorithm: str) -> AccessTokenRequest:
        client.provider_info = {
            "issuer": "https://example.com/",
            "token_endpoint": "https://example.com/token",
        }
        cis = AccessTokenRequest()
        method(client).construct(cis, algorithm=algorithm, authn_endpoint="token")
        return cis

    def test_private_key_jwt(self, client):
        key = _rsa_key()
        client.keyjar.add_keys("", [key])
        cis = self._assertion(client, PrivateKeyJWT, "RS256")

        keyjar = KeyStore()
        keyjar.add_keys("A", [key_from_jwk(key.to_dict())])
        assert PrivateKeyJWT(self._server(keyjar)).verify(cis) == ("A", "private_key_jwt")
        assert cis["parsed_client_assertion"]["iss"] == "A"

    def test_private_key_jwt_bad_signature(self, client):
        client.keyjar.add_keys("", [_rsa_key()])
        cis = self._assertion(client, PrivateKeyJWT, "RS256")

        keyjar = KeyStore()
        keyjar.add_keys("A", [key_from_jwk(_other_rsa_key().to_dict())])
        with pytest.raises(AuthnFailure):
            PrivateKeyJWT(self._server(keyjar)).verify(cis)

    def test_client_secret_jwt(self, client):
        cis = self._assertion(client, ClientSecretJWT, "HS256")

        keyjar = KeyStore()
        keyjar.add_secret("A", b"boarding pass")
        assert ClientSecretJWT(self._server(keyjar)).verify(cis) == ("A", "client_secret_jwt")

    def test_client_secret_jwt_bad_signature(self, client):
        cis = self._assertion(client, ClientSecretJWT, "HS256")

        keyjar = KeyStore()
        keyjar.add_secret("A", b"another secret")
        with pytest.raises(AuthnFailure):
            ClientSecretJWT(self._server(keyjar)).verify(cis)


class TestValidClientInfo:
    @patch("oic.utils.authn.client.utc_time_sans_frac", Mock(return_value=123456))
    def test_valid_client_info(self):
        # Expiration time missing or 0, client_secret never expires
        assert valid_client_info({})
        assert valid_client_info({"client_id": "test", "client_secret": "secret"})
        assert valid_client_info({"client_secret_expires_at": 0})
        # Expired secret
        assert valid_client_info({"client_secret_expires_at": 1}) is not True
        assert valid_client_info({"client_id": "test", "client_secret_expires_at": 123455}) is not True
        # Valid secret
        assert valid_client_info({"client_secret_expires_at": 123457})
        assert valid_client_info({"client_id": "test", "client_secret_expires_at": 123457})


class TestPKCE:
    def test_pkce_create(self):
        _cli = Client(config={"code_challenge": {"method": "S256", "length": 64}})
        args, cv = _cli.add_code_challenge()
        assert args["code_challenge_method"] == "S256"
        assert _eq(list(args.keys()), ["code_challenge_method", "code_challenge"])

    def test_pkce_verify_256(self, session_db_factory):
        _cli = Client(config={"code_challenge": {"method": "S256", "length": 64}})
        args, cv = _cli.add_code_challenge()

        authn_broker = AuthnBroker()
        authn_broker.add("UNDEFINED", DummyAuthn(None, "username"))
        _prov = Provider(
            "as",
            session_db_factory("https://connect-op.heroku.com"),
            {},
            authn_broker,
            Implicit(),
            verify_client,
        )

        assert _prov.verify_code_challenge(cv, args["code_challenge"]) is True
        assert _prov.verify_code_challenge(cv, args["code_challenge"], "S256") is True
        resp = _prov.verify_code_challenge("XXX", args["code_challenge"])
        assert isinstance(resp, Response)
        assert resp.info()["status_code"] == 400
        assert json.loads(resp.message)["error"] == "invalid_grant"

    def test_pkce_verify_512(self, session_db_factory):
        _cli = Client(config={"code_challenge": {"method": "S512", "length": 96}})
        args, cv = _cli.add_code_challenge()

        authn_broker = AuthnBroker()
        authn_broker.add("UNDEFINED", DummyAuthn(None, "username"))
        _prov = Provider(
            "as",
            session_db_factory("https://connect-op.heroku.com"),
            {},
            authn_broker,
            Implicit(),
            verify_client,
        )

        assert _prov.verify_code_challenge(cv, args["code_challenge"], "S512") is True
        resp = _prov.verify_code_challenge("XXX", args["code_challenge"])
        assert isinstance(resp, Response)
        assert resp.info()["status_code"] == 400
        assert json.loads(resp.message)["error"] == "invalid_grant"


class TestJWSAuthnMethodVerify:
    @staticmethod
    def _make_unsigned_jwt(payload):
        def _b64u(data):
            return (
                base64.urlsafe_b64encode(json.dumps(data, separators=(",", ":")).encode("utf-8")).rstrip(b"=").decode()
            )

        return f"{_b64u({'alg': 'none', 'typ': 'JWT'})}.{_b64u(payload)}."

    def _make_provider(self, session_db_factory):
        rsa_key = _rsa_key()
        sym_key = key_from_secret(b"client-secret-value")

        keyjar = KeyStore()
        keyjar.add_keys("client_pkjwt", [key_from_jwk(rsa_key.to_dict())])
        keyjar.add_secret("client_secretjwt", b"client-secret-value")
        keyjar.add_secret("client_basic", b"client-secret-value")

        cdb = {
            "client_pkjwt": {
                "client_id": "client_pkjwt",
                "token_endpoint_auth_method": "private_key_jwt",
            },
            "client_secretjwt": {
                "client_id": "client_secretjwt",
                "client_secret": "client-secret-value",
                "token_endpoint_auth_method": "client_secret_jwt",
            },
            "client_basic": {
                "client_id": "client_basic",
                "client_secret": "client-secret-value",
                "token_endpoint_auth_method": "client_secret_basic",
            },
        }
        authn_broker = AuthnBroker()
        authn_broker.add("UNDEFINED", DummyAuthn(None, "username"))
        prov = Provider(
            "https://op.example",
            session_db_factory("https://op.example"),
            cdb,
            authn_broker,
            Implicit(),
            verify_client,
            keyjar=keyjar,
            baseurl="https://op.example",
        )
        return prov, rsa_key, sym_key

    def test_verify_client_rejects_alg_none_private_key_jwt(self, session_db_factory):
        prov, _, _ = self._make_provider(session_db_factory)
        now = int(time.time())
        assertion = self._make_unsigned_jwt(
            {
                "iss": "client_pkjwt",
                "sub": "client_pkjwt",
                "aud": ["https://op.example/token"],
                "jti": "jti-1",
                "exp": now + 300,
                "iat": now,
            }
        )
        areq = AccessTokenRequest(
            grant_type="authorization_code",
            code="dummy",
            redirect_uri="https://rp.example/cb",
            client_assertion_type=JWT_BEARER,
            client_assertion=assertion,
        )
        with pytest.raises(AuthnFailure):
            verify_client(prov, areq, authn="")

    def test_verify_client_rejects_alg_none_refresh_request(self, session_db_factory):
        prov, _, _ = self._make_provider(session_db_factory)
        now = int(time.time())
        assertion = self._make_unsigned_jwt(
            {
                "iss": "client_basic",
                "sub": "client_basic",
                "aud": ["https://op.example/token"],
                "jti": "jti-2",
                "exp": now + 300,
                "iat": now,
            }
        )
        rreq = RefreshAccessTokenRequest(
            grant_type="refresh_token",
            refresh_token="dummy",
            client_assertion_type=JWT_BEARER,
            client_assertion=assertion,
        )
        with pytest.raises(AuthnFailure):
            verify_client(prov, rreq, authn="")

    def test_verify_client_enforces_auth_method_on_refresh_request(self, session_db_factory):
        prov, _, sym_key = self._make_provider(session_db_factory)
        now = int(time.time())
        signed = AuthnToken(
            iss="client_basic",
            sub="client_basic",
            aud=["https://op.example/token"],
            jti="jti-3",
            exp=now + 300,
            iat=now,
        ).to_jwt(key=[sym_key], algorithm="HS256")
        rreq = RefreshAccessTokenRequest(
            grant_type="refresh_token",
            refresh_token="dummy",
            client_assertion_type=JWT_BEARER,
            client_assertion=signed,
        )
        with pytest.raises(FailedAuthentication):
            verify_client(prov, rreq, authn="")

    def test_verify_client_accepts_valid_signed_assertions(self, session_db_factory):
        prov, rsa_key, sym_key = self._make_provider(session_db_factory)
        now = int(time.time())

        pk_assertion = AuthnToken(
            iss="client_pkjwt",
            sub="client_pkjwt",
            aud=["https://op.example/token"],
            jti="jti-4",
            exp=now + 300,
            iat=now,
        ).to_jwt(key=[rsa_key], algorithm="RS256")
        areq_pk = AccessTokenRequest(
            grant_type="authorization_code",
            code="dummy",
            redirect_uri="https://rp.example/cb",
            client_assertion_type=JWT_BEARER,
            client_assertion=pk_assertion,
        )
        assert verify_client(prov, areq_pk, authn="") == "client_pkjwt"

        hs_assertion = AuthnToken(
            iss="client_secretjwt",
            sub="client_secretjwt",
            aud=["https://op.example/token"],
            jti="jti-5",
            exp=now + 300,
            iat=now,
        ).to_jwt(key=[sym_key], algorithm="HS256")
        areq_hs = AccessTokenRequest(
            grant_type="authorization_code",
            code="dummy",
            redirect_uri="https://rp.example/cb",
            client_assertion_type=JWT_BEARER,
            client_assertion=hs_assertion,
        )
        assert verify_client(prov, areq_hs, authn="") == "client_secretjwt"


class TestCheckKeyAvailability:
    @staticmethod
    def _server(cinfo: dict) -> SimpleNamespace:
        return SimpleNamespace(keyjar=KeyStore(), cdb={"some_cid": cinfo})

    @staticmethod
    def _jwt() -> str:
        return sign(b'{"iss": "some_cid"}', key_from_secret(b"top secret"), "HS256")

    def test_secret(self):
        server = self._server({"client_secret": "top secret"})
        check_key_availability(server, self._jwt())
        assert [key.kty for key in server.keyjar.keys("some_cid")] == ["oct"]

    def test_jwks(self):
        server = self._server({"client_secret": "top secret", "jwks": keys_to_jwks([_rsa_key()])})
        check_key_availability(server, self._jwt())
        assert [key.kty for key in server.keyjar.keys("some_cid")] == ["oct", "RSA"]

    def test_jwks_uri(self):
        server = self._server({"client_secret": "top secret", "jwks_uri": "https://example.com/key"})
        check_key_availability(server, self._jwt())
        with responses.RequestsMock() as rsps:
            rsps.add(responses.GET, "https://example.com/key", json=keys_to_jwks([_rsa_key()]))
            assert [key.kty for key in server.keyjar.keys("some_cid")] == ["oct", "RSA"]
            assert len(rsps.calls) == 1

    def test_known_client_untouched(self):
        server = self._server({"client_secret": "top secret"})
        server.keyjar.add_keys("some_cid", [_rsa_key()])
        check_key_availability(server, self._jwt())
        assert [key.kty for key in server.keyjar.keys("some_cid")] == ["RSA"]
