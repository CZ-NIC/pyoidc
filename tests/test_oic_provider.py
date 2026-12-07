import base64
import copy
import datetime
import hashlib
import json
import logging
import os
import warnings
from http.cookies import SimpleCookie
from time import time
from typing import Any
from unittest.mock import Mock, patch
from urllib.parse import parse_qs, urlparse

import pytest
import responses
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.keywrap import aes_key_unwrap
from freezegun import freeze_time
from requests import ConnectionError
from requests.exceptions import MissingSchema
from testfixtures import LogCapture

from oic import rndstr, unreserved
from oic.exception import FailedAuthentication, InvalidRequest, RedirectURIError
from oic.jose import (
    KeyFormatError,
    KeyNotFound,
    UnsupportedAlgorithm,
    decrypt,
    key_from_jwk,
    key_from_pem,
    key_from_secret,
    peek,
    verify,
)
from oic.oauth2.message import ErrorResponse
from oic.oic import DEF_SIGN_ALG, make_openid_request
from oic.oic.consumer import Consumer
from oic.oic.message import (
    AccessTokenRequest,
    AccessTokenResponse,
    AuthorizationRequest,
    AuthorizationResponse,
    CheckSessionRequest,
    Claims,
    ClaimsRequest,
    IdToken,
    Message,
    OpenIDSchema,
    ProviderConfigurationResponse,
    RefreshAccessTokenRequest,
    RegistrationRequest,
    RegistrationResponse,
    TokenErrorResponse,
    UserInfoRequest,
)
from oic.oic.provider import (
    InvalidPostLogoutUri,
    InvalidRedirectURIError,
    InvalidSectorIdentifier,
    Provider,
    _is_loopback_host,
)
from oic.utils.authn.authn_context import AuthnBroker
from oic.utils.authn.client import verify_client
from oic.utils.authn.user import UserAuthnMethod
from oic.utils.authz import AuthzHandling
from oic.utils.http_util import CookieDealer, Response
from oic.utils.keystore import KeyStore
from oic.utils.sdb import AuthnEvent
from oic.utils.session_backend import DictSessionBackend
from oic.utils.settings import OicProviderSettings, PyoidcSettings
from oic.utils.time_util import epoch_in_a_while
from oic.utils.userinfo import UserInfo

__author__ = "rohe0002"

CONSUMER_CONFIG = {
    "authz_page": "/authz",
    "scope": ["openid"],
    "response_type": ["code"],
    "user_info": {"name": None, "email": None, "nickname": None},
    "request_method": "param",
}

SERVER_INFO = {
    "version": "3.0",
    "issuer": "https://connect-op.heroku.com",
    "authorization_endpoint": "http://localhost:8088/authorization",
    "token_endpoint": "http://localhost:8088/token",
    "flows_supported": ["code", "token", "code token"],
}

CLIENT_CONFIG = {"client_id": "number5", "config": {"issuer": SERVER_INFO["issuer"]}}

CLIENT_CONFIG_2 = {"client_id": "client0", "config": {"issuer": SERVER_INFO["issuer"]}}

CLIENT_SECRET = "abcdefghijklmnop"
CLIENT_ID = "client_1"

BASE_PATH = os.path.abspath(os.path.join(os.path.dirname(__file__), "data/keys"))
with open(os.path.join(BASE_PATH, "rsa.key"), "rb") as _keyf:
    RSA_KEY = key_from_pem(_keyf.read())
with open(os.path.join(BASE_PATH, "cert.key"), "rb") as _keyf:
    ENC_KEY = key_from_pem(_keyf.read())


def _keyjar() -> KeyStore:
    keyjar = KeyStore()
    keyjar.add_secret(CLIENT_ID, CLIENT_SECRET.encode(), use="sig")
    keyjar.add_keys(CLIENT_ID, [RSA_KEY])
    keyjar.add_secret("number5", b"drickyoughurt", use="sig")
    keyjar.add_keys("number5", [RSA_KEY])
    keyjar.add_keys("", [RSA_KEY])
    keyjar.add_keys("https://connect-op.heroku.com", [RSA_KEY])
    return keyjar


def _rsa_jwk() -> dict[str, Any]:
    pem = rsa.generate_private_key(public_exponent=65537, key_size=2048).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    return key_from_pem(pem).to_dict(private=True)


def _ec_sig_jwks() -> dict[str, Any]:
    pem = ec.generate_private_key(ec.SECP256R1()).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    return {"keys": [{**key_from_pem(pem).to_dict(private=True), "use": "sig"}]}


def _unwrap_with_derived_key(token: str, secret: bytes) -> bytes:
    """Unwrap the CEK of an A128KW JWE with the key OIDC Core 10.2 derives from `secret`."""
    encrypted_key = token.split(".")[1]
    return aes_key_unwrap(
        hashlib.sha256(secret).digest()[:16], base64.urlsafe_b64decode(encrypted_key + "=" * (-len(encrypted_key) % 4))
    )


CDB: dict[str, dict[str, Any]] = {
    "number5": {
        "password": "hemligt",
        "client_secret": "drickyoughurt",
        "redirect_uris": [("http://localhost:8087/authz", None)],
        "post_logout_redirect_uris": [("https://example.com/post_logout", None)],
        "client_salt": "salted",
        "response_types": [
            "code",
            "token",
            "code id_token",
            "none",
            "code token",
            "id_token",
        ],
    },
    "a1b2c3": {
        "redirect_uris": [("http://localhost:8087/authz", None)],
        "client_salt": "salted",
        "client_secret": "very_secret",
        "response_types": ["code", "token", "code id_token"],
    },
    "client0": {
        "redirect_uris": [("http://www.example.org/authz", None)],
        "client_secret": "very_secret",
        "post_logout_redirect_uris": [("https://www.example.org/post_logout", None)],
        "client_salt": "salted",
        "response_types": ["code", "token", "code id_token"],
    },
    CLIENT_ID: {
        "client_secret": CLIENT_SECRET,
        "redirect_uris": [("http://localhost:8087/authz", None)],
        "client_salt": "salted",
        "token_endpoint_auth_method": "client_secret_post",
        "response_types": ["code", "token", "code id_token"],
    },
}

USERDB = {
    "user": {
        "name": "Hans Granberg",
        "nickname": "Hasse",
        "email": "hans@example.org",
        "verified": False,
        "sub": "user",
    },
    "username": {
        "name": "Linda Lindgren",
        "nickname": "Linda",
        "email": "linda@example.com",
        "verified": True,
        "sub": "username",
        "extra_claim": "extra_claim_value",
    },
}

URLMAP = {CLIENT_ID: ["https://example.com/authz"]}

# client_secret_basic credentials of two clients from CDB
BASIC_A1B2C3 = "Basic " + base64.b64encode(b"a1b2c3:very_secret").decode("ascii")
BASIC_CLIENT0 = "Basic " + base64.b64encode(b"client0:very_secret").decode("ascii")


def _s256(verifier):
    return base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode("ascii")


def _eq(l1, l2):
    return set(l1) == set(l2)


class DummyAuthn(UserAuthnMethod):
    def __init__(self, srv, user):
        UserAuthnMethod.__init__(self, srv)
        self.user = user

    def authenticated_as(self, cookie=None, **kwargs):
        if cookie == "FAIL":
            return None, 0
        else:
            return {"uid": self.user}, time()


AUTHN_BROKER = AuthnBroker()
AUTHN_BROKER.add("UNDEFINED", DummyAuthn(None, "username"))

# dealing with authorization
AUTHZ = AuthzHandling()
SYMKEY = rndstr(16)  # symmetric key used to encrypt cookie info
USERINFO = UserInfo(USERDB)


class TestProvider:
    @pytest.fixture(autouse=True)
    def create_provider(self, session_db_factory):
        self.provider = Provider(
            SERVER_INFO["issuer"],
            session_db_factory(SERVER_INFO["issuer"]),
            CDB,
            AUTHN_BROKER,
            USERINFO,
            AUTHZ,
            verify_client,
            SYMKEY,
            urlmap=URLMAP,
            keyjar=_keyjar(),
        )
        self.provider.baseurl = self.provider.name

        self.cons = Consumer(
            DictSessionBackend(),
            CONSUMER_CONFIG.copy(),
            CLIENT_CONFIG,
            server_info=SERVER_INFO,
        )
        self.cons.behaviour = {"request_object_signing_alg": DEF_SIGN_ALG["openid_request_object"]}
        self.cons.keyjar.add_keys("", [RSA_KEY])
        self.cons.keyjar.add_jwks(self.cons.issuer, self.provider.keyjar.export_jwks())
        self.cons.provider_info = ProviderConfigurationResponse(issuer=SERVER_INFO["issuer"])

        self.cons2 = Consumer({}, CONSUMER_CONFIG.copy(), CLIENT_CONFIG_2, server_info=SERVER_INFO)
        self.cons2.behaviour = {"request_object_signing_alg": DEF_SIGN_ALG["openid_request_object"]}
        self.cons2.keyjar.add_keys("", [RSA_KEY])

    def test_authorization_endpoint(self):
        bib = {
            "scope": ["openid"],
            "state": "id-6da9ca0cc23959f5f33e8becd9b08cae",
            "redirect_uri": "http://localhost:8087/authz",
            "response_type": ["code"],
            "client_id": "a1b2c3",
            "nonce": "Nonce",
        }

        arq = AuthorizationRequest(**bib)

        resp = self.provider.authorization_endpoint(request=arq.to_urlencoded())
        parsed = parse_qs(urlparse(resp.message).query)
        assert parsed["scope"] == ["openid"]
        assert parsed["state"][0] == "id-6da9ca0cc23959f5f33e8becd9b08cae"
        assert "code" in parsed

    def test_provider_features_extra_claims(self):
        self.provider.extra_claims = ["claim_1", "claim_2"]
        features = self.provider.provider_features()
        assert "claim_1" in features["claims_supported"]
        assert "claim_2" in features["claims_supported"]

    def test_providerinfo_code_challenge_methods(self):
        resp = self.provider.create_providerinfo()
        assert resp["code_challenge_methods_supported"] == ["S256", "S384", "S512"]

    def test_provider_features_extra_scopes(self):
        self.provider.extra_scope_dict = {"my_scope": ["claim_1", "claim_2"]}
        features = self.provider.provider_features()
        assert "my_scope" in features["scopes_supported"]
        assert "claim_1" in features["claims_supported"]
        assert "claim_2" in features["claims_supported"]

    def test_authorization_endpoint_request(self):
        bib = {
            "scope": ["openid"],
            "state": "id-6da9ca0cc23959f5f33e8becd9b08cae",
            "redirect_uri": "http://localhost:8087/authz",
            "response_type": ["code", "id_token"],
            "client_id": "a1b2c3",
            "nonce": "Nonce",
            "prompt": ["none"],
        }

        req = AuthorizationRequest(**bib)
        # want to be someone else !
        ic = {"sub": {"value": "userX"}}
        _keys = self.provider.keyjar.keys("")
        req["request"] = make_openid_request(req, _keys, idtoken_claims=ic, request_object_signing_alg="RS256")

        with pytest.raises(FailedAuthentication):
            self.provider.authorization_endpoint(request=req.to_urlencoded())

    def test_authorization_endpoint_id_token(self):
        bib = {
            "scope": ["openid"],
            "state": "id-6da9ca0cc23959f5f33e8becd9b08cae",
            "redirect_uri": "http://localhost:8087/authz",
            "response_type": ["code", "id_token"],
            "client_id": "a1b2c3",
            "nonce": "Nonce",
            "prompt": ["none"],
        }

        req = AuthorizationRequest(**bib)
        areq = AuthorizationRequest(
            response_type="code",
            client_id="client_1",
            redirect_uri="http://example.com/authz",
            scope=["openid"],
            state="state000",
        )

        sdb = self.provider.sdb
        ae = AuthnEvent("userX", "salt")
        sid = sdb.create_authz_session(ae, areq)
        sdb.do_sub(sid, "client_salt")
        _info = sdb[sid]
        # All this is jut removed when the id_token is constructed
        # The proper information comes from the session information
        _user_info = IdToken(
            iss="https://foo.example.om",
            sub="foo",
            aud=bib["client_id"],
            exp=epoch_in_a_while(minutes=10),
            acr="2",
            nonce=bib["nonce"],
        )

        idt = self.provider.id_token_as_signed_jwt(_info, access_token="access_token", user_info=_user_info)

        req["id_token"] = idt
        query_string = req.to_urlencoded()

        # client_id not in id_token["aud"] so login required
        resp = self.provider.authorization_endpoint(request=query_string, cookie="FAIL")
        parsed_resp = parse_qs(urlparse(resp.message).fragment)
        assert parsed_resp["error"][0] == "login_required"

        req["client_id"] = "client_1"
        query_string = req.to_urlencoded()

        # client_id is in id_token["aud"] so no login required
        resp = self.provider.authorization_endpoint(request=query_string, cookie="FAIL")

        assert resp.message.startswith("http://localhost:8087/authz")

    def test_authorization_endpoint_bad_scope(self):
        bib = {
            "scope": ["openid", "offline_access"],
            "state": "id-6da9ca0cc23959f5f33e8becd9b08cae",
            "redirect_uri": "http://localhost:8087/authz",
            "response_type": ["code"],
            "client_id": "a1b2c3",
        }

        arq = AuthorizationRequest(**bib)
        resp = self.provider.authorization_endpoint(request=arq.to_urlencoded())
        assert resp.status_code == 303
        parsed = parse_qs(urlparse(resp.message).query)
        assert parsed["error"][0] == "invalid_request"
        assert parsed["error_description"][0] == "consent in prompt"

    def test_authenticated(self):
        _state, location = self.cons.begin("openid", "code", path="http://localhost:8087")

        resp = self.provider.authorization_endpoint(request=urlparse(location).query)

        parsed = urlparse(resp.message)
        assert "{}://{}{}".format(parsed.scheme, parsed.netloc, parsed.path) == "http://localhost:8087/authz"

        part = self.cons.parse_authz(query=resp.message)

        assert isinstance(part, tuple)
        aresp = part[0]
        assert part[1] is None
        assert part[2] is None

        assert isinstance(aresp, AuthorizationResponse)
        assert _eq(aresp.keys(), ["code", "state", "scope", "client_id", "iss"])

        assert _eq(
            self.cons.grant[_state].keys(),
            ["code", "tokens", "id_token", "exp_in", "seed", "grant_expiration_time"],
        )

    def test_authenticated_url(self):
        state, location = self.cons.begin("openid", "code", path="http://localhost:8087")

        resp = self.provider.authorization_endpoint(request=urlparse(location).query)

        aresp = self.cons.parse_response(AuthorizationResponse, resp.message, sformat="urlencoded")

        assert isinstance(aresp, AuthorizationResponse)
        assert _eq(aresp.keys(), ["code", "state", "scope", "client_id", "iss"])

    def test_authenticated_hybrid(self):
        _state, location = self.cons.begin(
            scope="openid email claims_in_id_token",
            response_type="code id_token",
            path="http://localhost:8087",
        )

        resp = self.provider.authorization_endpoint(request=urlparse(location).query)

        part = self.cons.parse_authz(resp.message)

        assert isinstance(part, tuple)
        aresp = part[0]
        assert part[1] is None
        id_token = part[2]

        assert isinstance(aresp, AuthorizationResponse)
        assert _eq(aresp.keys(), ["scope", "state", "id_token", "client_id", "code"])

        assert _eq(
            self.cons.grant[_state].keys(),
            ["code", "id_token", "tokens", "exp_in", "grant_expiration_time", "seed"],
        )
        assert isinstance(id_token, IdToken)
        assert _eq(
            id_token.keys(),
            ["nonce", "c_hash", "sub", "iss", "acr", "exp", "auth_time", "iat", "aud"],
        )

    def test_authenticated_token(self):
        _state, location = self.cons.begin("openid", response_type="token", path="http://localhost:8087")

        resp = self.provider.authorization_endpoint(request=urlparse(location).query)
        parsed = parse_qs(urlparse(resp.message).fragment)
        assert parsed["token_type"][0] == "Bearer"
        assert "access_token" in parsed

    def test_authenticated_none(self):
        _state, location = self.cons.begin("openid", response_type="none", path="http://localhost:8087")

        resp = self.provider.authorization_endpoint(request=location.split("?")[1])
        parsed = urlparse(resp.message)
        assert "{}://{}{}".format(parsed.scheme, parsed.netloc, parsed.path) == "http://localhost:8087/authz"
        assert "state" in parse_qs(parsed.query)

    def test_code_grant_type_ok(self):
        authreq = AuthorizationRequest(
            state="state",
            redirect_uri="http://example.com/authz",
            client_id=CLIENT_ID,
            response_type="code",
            scope=["openid"],
        )

        _sdb = self.provider.sdb
        sid = _sdb.access_token.key(user="sub", areq=authreq)
        access_grant = _sdb.access_token(sid=sid)
        ae = AuthnEvent("user", "salt")
        _sdb[sid] = {
            "oauth_state": "authz",
            "authn_event": ae.to_json(),
            "authzreq": authreq.to_json(),
            "client_id": CLIENT_ID,
            "code": access_grant,
            "code_used": False,
            "scope": ["openid"],
            "redirect_uri": "http://example.com/authz",
        }
        _sdb.do_sub(sid, "client_salt")

        # Construct Access token request
        areq = AccessTokenRequest(
            code=access_grant,
            client_id=CLIENT_ID,
            redirect_uri="http://example.com/authz",
            client_secret=CLIENT_SECRET,
            grant_type="authorization_code",
        )
        resp = self.provider.code_grant_type(areq)
        atr = AccessTokenResponse().deserialize(resp.message, "json")
        assert _eq(atr.keys(), ["token_type", "id_token", "access_token", "scope"])

    def test_code_grant_type_missing_code(self):
        # Construct Access token request
        areq = AccessTokenRequest(
            client_id=CLIENT_ID,
            redirect_uri="http://example.com/authz",
            client_secret=CLIENT_SECRET,
            grant_type="authorization_code",
        )
        resp = self.provider.code_grant_type(areq)
        atr = TokenErrorResponse().deserialize(resp.message, "json")
        assert atr["error"] == "invalid_request"
        assert atr["error_description"] == "Missing code"

    def test_code_grant_type_revoked(self):
        authreq = AuthorizationRequest(
            state="state",
            redirect_uri="http://example.com/authz",
            client_id=CLIENT_ID,
            response_type="code",
            scope=["openid"],
        )

        _sdb = self.provider.sdb
        sid = _sdb.access_token.key(user="sub", areq=authreq)
        access_grant = _sdb.access_token(sid=sid)
        ae = AuthnEvent("user", "salt")
        _sdb[sid] = {
            "oauth_state": "authz",
            "authn_event": ae.to_json(),
            "authzreq": authreq.to_json(),
            "client_id": CLIENT_ID,
            "code": access_grant,
            "revoked": True,
            "scope": ["openid"],
            "redirect_uri": "http://example.com/authz",
        }
        _sdb.do_sub(sid, "client_salt")

        # Construct Access token request
        areq = AccessTokenRequest(
            code=access_grant,
            client_id=CLIENT_ID,
            redirect_uri="http://example.com/authz",
            client_secret=CLIENT_SECRET,
            grant_type="authorization_code",
        )
        resp = self.provider.code_grant_type(areq)
        atr = TokenErrorResponse().deserialize(resp.message, "json")
        assert atr["error"] == "invalid_grant"
        assert atr["error_description"] == "Token is revoked"

    def test_code_grant_type_no_session(self):
        # Construct Access token request
        areq = AccessTokenRequest(
            code="some grant",
            client_id=CLIENT_ID,
            redirect_uri="http://example.com/authz",
            client_secret=CLIENT_SECRET,
            grant_type="authorization_code",
        )
        resp = self.provider.code_grant_type(areq)
        atr = TokenErrorResponse().deserialize(resp.message, "json")
        assert atr["error"] == "invalid_grant"
        assert atr["error_description"] == "Code is invalid"

    def test_code_grant_type_missing_redirect_uri(self):
        authreq = AuthorizationRequest(
            state="state",
            redirect_uri="http://example.com/authz",
            client_id=CLIENT_ID,
            response_type="code",
            scope=["openid"],
        )

        _sdb = self.provider.sdb
        sid = _sdb.access_token.key(user="sub", areq=authreq)
        access_grant = _sdb.access_token(sid=sid)
        ae = AuthnEvent("user", "salt")
        _sdb[sid] = {
            "oauth_state": "authz",
            "authn_event": ae.to_json(),
            "authzreq": authreq.to_json(),
            "client_id": CLIENT_ID,
            "code": access_grant,
            "code_used": False,
            "scope": ["openid"],
            "redirect_uri": "http://example.com/authz",
        }
        _sdb.do_sub(sid, "client_salt")

        # Construct Access token request
        areq = AccessTokenRequest(
            code=access_grant,
            client_id=CLIENT_ID,
            client_secret=CLIENT_SECRET,
            grant_type="authorization_code",
        )
        resp = self.provider.code_grant_type(areq)
        atr = TokenErrorResponse().deserialize(resp.message, "json")
        assert atr["error"] == "invalid_request"
        assert atr["error_description"] == "Missing redirect_uri"

    def test_token_endpoint_missing_redirect_uri(self):
        # Same as above, but through token_endpoint, which checks redirect_uri before code_grant_type
        authreq = AuthorizationRequest(
            state="state",
            redirect_uri="http://example.com/authz",
            client_id=CLIENT_ID,
            response_type="code",
            scope=["openid"],
        )

        _sdb = self.provider.sdb
        sid = _sdb.access_token.key(user="sub", areq=authreq)
        access_grant = _sdb.access_token(sid=sid)
        ae = AuthnEvent("user", "salt")
        _sdb[sid] = {
            "oauth_state": "authz",
            "authn_event": ae.to_json(),
            "authzreq": authreq.to_json(),
            "client_id": CLIENT_ID,
            "code": access_grant,
            "code_used": False,
            "scope": ["openid"],
            "redirect_uri": "http://example.com/authz",
        }
        _sdb.do_sub(sid, "client_salt")

        areq = AccessTokenRequest(
            code=access_grant,
            client_id=CLIENT_ID,
            client_secret=CLIENT_SECRET,
            grant_type="authorization_code",
        )
        areq.lax = True  # allow serializing without the required redirect_uri

        resp = self.provider.token_endpoint(request=areq.to_urlencoded())

        assert resp.status_code == 400
        atr = TokenErrorResponse().deserialize(resp.message, "json")
        assert atr["error"] == "invalid_request"
        assert atr["error_description"] == "Missing redirect_uri"
        assert _sdb[sid]["code_used"] is False

    def test_code_grant_type_used(self):
        authreq = AuthorizationRequest(
            state="state",
            redirect_uri="http://example.com/authz",
            client_id=CLIENT_ID,
            response_type="code",
            scope=["openid"],
        )

        _sdb = self.provider.sdb
        sid = _sdb.access_token.key(user="sub", areq=authreq)
        access_grant = _sdb.access_token(sid=sid)
        ae = AuthnEvent("user", "salt")
        _sdb[sid] = {
            "oauth_state": "authz",
            "authn_event": ae.to_json(),
            "authzreq": authreq.to_json(),
            "client_id": CLIENT_ID,
            "code": access_grant,
            "code_used": True,
            "scope": ["openid"],
            "redirect_uri": "http://example.com/authz",
        }
        _sdb.do_sub(sid, "client_salt")

        # Construct Access token request
        areq = AccessTokenRequest(
            code=access_grant,
            client_id=CLIENT_ID,
            redirect_uri="http://example.com/authz",
            client_secret=CLIENT_SECRET,
            grant_type="authorization_code",
        )
        resp = self.provider.code_grant_type(areq)
        atr = TokenErrorResponse().deserialize(resp.message, "json")
        assert atr["error"] == "invalid_grant"
        assert atr["error_description"] == "Access Code already used"

    def test_code_grant_type_refresh(self):
        authreq = AuthorizationRequest(
            state="state",
            redirect_uri="http://example.com/authz",
            client_id=CLIENT_ID,
            response_type="code",
            scope=["openid offline_access"],
            prompt="consent",
        )

        _sdb = self.provider.sdb
        sid = _sdb.access_token.key(user="sub", areq=authreq)
        access_grant = _sdb.access_token(sid=sid)
        ae = AuthnEvent("user", "salt")
        _sdb[sid] = {
            "oauth_state": "authz",
            "authn_event": ae.to_json(),
            "authzreq": authreq.to_json(),
            "client_id": CLIENT_ID,
            "code": access_grant,
            "code_used": False,
            "scope": ["openid", "offline_access"],
            "redirect_uri": "http://example.com/authz",
        }
        _sdb.do_sub(sid, "client_salt")

        # Construct Access token request
        areq = AccessTokenRequest(
            code=access_grant,
            client_id=CLIENT_ID,
            redirect_uri="http://example.com/authz",
            client_secret=CLIENT_SECRET,
            grant_type="authorization_code",
        )
        resp = self.provider.code_grant_type(areq)
        atr = AccessTokenResponse().deserialize(resp.message, "json")
        assert _eq(
            atr.keys(),
            ["token_type", "id_token", "access_token", "scope", "refresh_token"],
        )

    def test_code_grant_type_id_token_claims(self):
        id_token_claims = Claims(name={"essential": True})
        claims_req = ClaimsRequest(id_token=id_token_claims)
        authreq = AuthorizationRequest(
            state="state",
            redirect_uri="http://example.com/authz",
            client_id=CLIENT_ID,
            response_type="code",
            scope=["openid"],
            claims=claims_req,
        )

        _sdb = self.provider.sdb
        sid = _sdb.access_token.key(user="sub", areq=authreq)
        access_grant = _sdb.access_token(sid=sid)
        ae = AuthnEvent("user", "salt")
        _sdb[sid] = {
            "oauth_state": "authz",
            "authn_event": ae.to_json(),
            "authzreq": authreq.to_json(),
            "client_id": CLIENT_ID,
            "code": access_grant,
            "code_used": False,
            "scope": ["openid"],
            "redirect_uri": "http://example.com/authz",
        }
        _sdb.do_sub(sid, "client_salt")

        # Construct Access token request
        areq = AccessTokenRequest(
            code=access_grant,
            client_id=CLIENT_ID,
            redirect_uri="http://example.com/authz",
            client_secret=CLIENT_SECRET,
            grant_type="authorization_code",
        )
        resp = self.provider.code_grant_type(areq)
        atr = AccessTokenResponse().deserialize(resp.message, "json")
        assert _eq(atr.keys(), ["token_type", "id_token", "access_token", "scope"])
        assert atr.verify(keyjar=self.provider.keyjar)
        assert "name" in atr["id_token"]

    def test_client_credentials_grant_type(self):
        resp = self.provider.client_credentials_grant_type(Message())
        parsed = ErrorResponse().from_json(resp.message)
        assert parsed["error"] == "unsupported_grant_type"
        assert parsed["error_description"] == "Unsupported grant_type"

    def test_password_grant_type(self):
        resp = self.provider.password_grant_type(Message())
        parsed = ErrorResponse().from_json(resp.message)
        assert parsed["error"] == "unsupported_grant_type"
        assert parsed["error_description"] == "Unsupported grant_type"

    def test_authz_endpoint(self):
        _state, location = self.cons.begin("openid", response_type=["code", "token"], path="http://localhost:8087")
        resp = self.provider.authorization_endpoint(request=urlparse(location).query)

        parsed = parse_qs(urlparse(resp.message).fragment)
        assert parsed["token_type"][0] == "Bearer"
        assert "code" in parsed

    def test_idtoken(self):
        AREQ = AuthorizationRequest(
            response_type="code",
            client_id=CLIENT_ID,
            redirect_uri="http://example.com/authz",
            scope=["openid"],
            state="state000",
        )

        ae = AuthnEvent("sub", "salt")
        sid = self.provider.sdb.create_authz_session(ae, AREQ)
        self.provider.sdb.do_sub(sid, "client_salt")
        session = self.provider.sdb[sid]

        id_token = self.provider.id_token_as_signed_jwt(session)
        assert len(id_token.split(".")) == 3

    def test_idtoken_with_extra_claims(self):
        areq = AuthorizationRequest(
            response_type="code",
            client_id=CLIENT_ID,
            redirect_uri="http://example.com/authz",
            scope=["openid"],
            state="state000",
        )
        aevent = AuthnEvent("sub", "salt")
        sid = self.provider.sdb.create_authz_session(aevent, areq)
        self.provider.sdb.do_sub(sid, "client_salt")
        session = self.provider.sdb[sid]

        claims = {"k1": "v1", "k2": 32}

        id_token = self.provider.id_token_as_signed_jwt(session, extra_claims=claims)
        parsed = IdToken().from_jwt(id_token, keyjar=self.provider.keyjar)

        for key, value in claims.items():
            assert parsed[key] == value

    def test_userinfo_endpoint(self):
        self.cons.client_secret = "drickyoughurt"
        self.cons.config["response_type"] = ["token"]
        self.cons.config["request_method"] = "parameter"
        state, location = self.cons.begin("openid", "token", path="http://localhost:8087")

        resp = self.provider.authorization_endpoint(request=urlparse(location).query)

        # redirect
        atr = AuthorizationResponse().deserialize(urlparse(resp.message).fragment, "urlencoded")

        uir = UserInfoRequest(access_token=atr["access_token"], schema="openid")

        resp = self.provider.userinfo_endpoint(request=uir.to_urlencoded())
        ident = OpenIDSchema().deserialize(resp.message, "json")
        assert _eq(ident.keys(), ["nickname", "sub", "name", "email"])

    def test_userinfo_endpoint_wrong_token_type(self):
        self.cons.client_secret = "drickyoughurt"
        self.cons.config["response_type"] = ["code"]
        self.cons.config["request_method"] = "parameter"
        state, location = self.cons.begin("openid", "code", path="http://localhost:8087")

        resp = self.provider.authorization_endpoint(request=urlparse(location).query)
        aresp = AuthorizationResponse().deserialize(urlparse(resp.message).query, "urlencoded")

        # An authorization code is not an access token
        uir = UserInfoRequest(access_token=aresp["code"], schema="openid")
        resp = self.provider.userinfo_endpoint(request=uir.to_urlencoded())

        assert resp.status_code == 401
        assert json.loads(resp.message)["error"] == "invalid_token"
        assert (
            "WWW-Authenticate",
            'Bearer realm="{}", error="invalid_token"'.format(self.provider.baseurl),
        ) in resp.headers

    def test_userinfo_endpoint_invalid_token(self):
        uir = UserInfoRequest(access_token="not-a-valid-token", schema="openid")
        resp = self.provider.userinfo_endpoint(request=uir.to_urlencoded())

        assert resp.status_code == 401
        message = json.loads(resp.message)
        assert message["error"] == "invalid_token"
        assert message["error_description"] == "Invalid Token"
        assert (
            "WWW-Authenticate",
            'Bearer realm="{}", error="invalid_token"'.format(self.provider.baseurl),
        ) in resp.headers

    def test_userinfo_endpoint_revoked(self):
        self.cons.client_secret = "drickyoughurt"
        self.cons.config["response_type"] = ["token"]
        self.cons.config["request_method"] = "parameter"
        state, location = self.cons.begin("openid", "token", path="http://localhost:8087")

        resp = self.provider.authorization_endpoint(request=urlparse(location).query)
        atr = AuthorizationResponse().deserialize(urlparse(resp.message).fragment, "urlencoded")
        self.provider.sdb.revoke_token(atr["access_token"])

        uir = UserInfoRequest(access_token=atr["access_token"], schema="openid")
        resp = self.provider.userinfo_endpoint(request=uir.to_urlencoded())

        assert resp.status_code == 401
        message = json.loads(resp.message)
        assert message["error"] == "invalid_token"
        assert message["error_description"] == "Token is revoked"
        assert (
            "WWW-Authenticate",
            'Bearer realm="{}", error="invalid_token"'.format(self.provider.baseurl),
        ) in resp.headers

    def test_userinfo_endpoint_expired(self):
        self.cons.client_secret = "drickyoughurt"
        self.cons.config["response_type"] = ["token"]
        self.cons.config["request_method"] = "parameter"
        state, location = self.cons.begin("openid", "token", path="http://localhost:8087")

        initial_datetime = datetime.datetime(2018, 2, 5, 10, 0, 0, 0)
        final_datetime = datetime.datetime(2018, 2, 9, 10, 0, 0, 0)
        with freeze_time(initial_datetime) as frozen:
            resp = self.provider.authorization_endpoint(request=urlparse(location).query)

            # redirect
            atr = AuthorizationResponse().deserialize(urlparse(resp.message).fragment, "urlencoded")
            frozen.move_to(final_datetime)

            uir = UserInfoRequest(access_token=atr["access_token"], schema="openid")
            resp = self.provider.userinfo_endpoint(request=uir.to_urlencoded())

        message = json.loads(resp.message)
        assert message["error"] == "invalid_token"
        assert message["error_description"] == "Token is expired"
        assert resp.status_code == 401
        assert (
            "WWW-Authenticate",
            'Bearer realm="{}", error="invalid_token"'.format(self.provider.baseurl),
        ) in resp.headers

    def test_userinfo_endpoint_extra_claim(self):
        # We have to recreate the cache again
        self.provider.extra_claims = ["extra_claim"]
        self.provider.capabilities = self.provider.provider_features()

        self.cons.client_secret = "drickyoughurt"
        self.cons.config["response_type"] = ["token"]
        self.cons.config["request_method"] = "parameter"
        # Request the extra claim
        self.cons.consumer_config["user_info"] = {"extra_claim": None}
        state, location = self.cons.begin("openid", "token", path="http://localhost:8087")

        resp = self.provider.authorization_endpoint(request=urlparse(location).query)

        # redirect
        atr = AuthorizationResponse().deserialize(urlparse(resp.message).fragment, "urlencoded")

        uir = UserInfoRequest(access_token=atr["access_token"], schema="openid")

        resp = self.provider.userinfo_endpoint(request=uir.to_urlencoded())
        ident = OpenIDSchema().deserialize(resp.message, "json")
        assert _eq(ident.keys(), ["sub", "extra_claim"])

    def test_userinfo_endpoint_unknown_claim(self):
        self.cons.client_secret = "drickyoughurt"
        self.cons.config["response_type"] = ["token"]
        self.cons.config["request_method"] = "parameter"
        # Request the extra claim
        self.cons.consumer_config["user_info"] = {"extra_claim": None}
        state, location = self.cons.begin("openid", "token", path="http://localhost:8087")

        resp = self.provider.authorization_endpoint(request=urlparse(location).query)

        # redirect
        atr = AuthorizationResponse().deserialize(urlparse(resp.message).fragment, "urlencoded")

        uir = UserInfoRequest(access_token=atr["access_token"], schema="openid")

        resp = self.provider.userinfo_endpoint(request=uir.to_urlencoded())
        ident = OpenIDSchema().deserialize(resp.message, "json")
        assert _eq(ident.keys(), ["sub"])

    def test_userinfo_endpoint_extra_scopes(self):
        # We have to recreate the cache again
        self.provider.extra_scope_dict = {"extra_scope": ["extra_claim"]}
        self.provider.capabilities = self.provider.provider_features()

        self.cons.client_secret = "drickyoughurt"
        self.cons.consumer_config["user_info"] = {"extra_claim": None}
        self.cons.config["response_type"] = ["token"]
        self.cons.config["request_method"] = "parameter"
        # Request the extra scope
        state, location = self.cons.begin("openid extra_scope", "token", path="http://localhost:8087")

        resp = self.provider.authorization_endpoint(request=urlparse(location).query)

        # redirect
        atr = AuthorizationResponse().deserialize(urlparse(resp.message).fragment, "urlencoded")

        uir = UserInfoRequest(access_token=atr["access_token"], schema="openid")

        resp = self.provider.userinfo_endpoint(request=uir.to_urlencoded())
        ident = OpenIDSchema().deserialize(resp.message, "json")
        assert _eq(ident.keys(), ["sub", "extra_claim"])

    def test_userinfo_endpoint_authn(self):
        self.cons.client_secret = "drickyoughurt"
        self.cons.config["response_type"] = ["token"]
        self.cons.config["request_method"] = "parameter"
        state, location = self.cons.begin("openid", "token", path="http://localhost:8087")

        resp = self.provider.authorization_endpoint(request=urlparse(location).query)

        # redirect
        atr = AuthorizationResponse().deserialize(urlparse(resp.message).fragment, "urlencoded")

        uir = UserInfoRequest(schema="openid")

        resp = self.provider.userinfo_endpoint(request=uir.to_urlencoded(), authn="Bearer " + atr["access_token"])
        ident = OpenIDSchema().deserialize(resp.message, "json")
        assert _eq(ident.keys(), ["nickname", "sub", "name", "email"])

    def test_userinfo_endpoint_missing_client(self):
        self.provider.cdb["unknownclient"] = {
            "client_secret": "unknownclient",
            "redirect_uris": [("http://localhost:8087/authz", None)],
            "post_logout_redirect_uris": [("https://example.com/post_logout", None)],
            "client_salt": "salted",
            "response_types": [
                "code",
                "token",
                "code id_token",
                "none",
                "code token",
                "id_token",
            ],
        }
        self.cons.client_id = "unknownclient"
        self.cons.client_secret = "unknownclient"
        self.cons.config["response_type"] = ["token"]
        self.cons.config["request_method"] = "parameter"
        state, location = self.cons.begin("openid", "token", path="http://localhost:8087")

        resp = self.provider.authorization_endpoint(request=urlparse(location).query)

        # redirect
        atr = AuthorizationResponse().deserialize(urlparse(resp.message).fragment, "urlencoded")

        uir = UserInfoRequest(schema="openid")

        del self.provider.cdb["unknownclient"]
        resp = self.provider.userinfo_endpoint(request=uir.to_urlencoded(), authn="Bearer " + atr["access_token"])
        ident = OpenIDSchema().deserialize(resp.message, "json")
        assert ident["error"] == "unauthorized_client"

    def test_userinfo_endpoint_malformed(self):
        uir = UserInfoRequest(schema="openid")

        resp = self.provider.userinfo_endpoint(request=uir.to_urlencoded(), authn="Not a token")

        # RFC 6750, section 3.1: no (usable) credentials is a 401 challenge without an error code
        assert resp.status_code == 401
        assert resp.headers[0][0] == "WWW-Authenticate"
        assert "error=" not in resp.headers[0][1]

    def _userinfo_response(self, **client_info):
        self.provider.cdb = copy.deepcopy(self.provider.cdb)
        self.provider.cdb["number5"].update(client_info)
        self.cons.client_secret = "drickyoughurt"
        self.cons.config["response_type"] = ["token"]
        self.cons.config["request_method"] = "parameter"
        state, location = self.cons.begin("openid", "token", path="http://localhost:8087")
        resp = self.provider.authorization_endpoint(request=urlparse(location).query)
        atr = AuthorizationResponse().deserialize(urlparse(resp.message).fragment, "urlencoded")
        uir = UserInfoRequest(access_token=atr["access_token"], schema="openid")
        return self.provider.userinfo_endpoint(request=uir.to_urlencoded())

    @pytest.mark.parametrize(
        "alg,key", [("RS256", RSA_KEY), ("HS256", key_from_secret(b"drickyoughurt")), ("none", None)]
    )
    def test_userinfo_endpoint_signed(self, alg, key):
        resp = self._userinfo_response(client_id="number5", userinfo_signed_response_alg=alg)
        assert resp.status_code == 200
        assert peek(resp.message)[0]["alg"] == alg
        claims = json.loads(verify(resp.message, [key] if key else [], allow_none=alg == "none"))
        assert claims["name"] == "Linda Lindgren"

    def test_userinfo_endpoint_signed_missing_key(self):
        resp = self._userinfo_response(userinfo_signed_response_alg="ES256")
        assert resp.status_code == 400
        assert json.loads(resp.message) == {"error": "invalid_request", "error_description": "Missing signing key"}

    def test_userinfo_endpoint_encrypted_unsupported_alg(self):
        resp = self._userinfo_response(
            userinfo_encrypted_response_alg="RSA1_5", userinfo_encrypted_response_enc="A128CBC-HS256"
        )
        assert resp.status_code == 400
        assert json.loads(resp.message)["error_description"].startswith("Not supported algorithm")

    def test_userinfo_endpoint_encrypted_missing_key(self):
        resp = self._userinfo_response(
            userinfo_encrypted_response_alg="ECDH-ES", userinfo_encrypted_response_enc="A128GCM"
        )
        assert resp.status_code == 400
        assert json.loads(resp.message)["error_description"] == "Could not encrypt"

    def test_userinfo_endpoint_mising_authn(self):
        authreq = AuthorizationRequest(
            state="state",
            redirect_uri="http://example.com/authz",
            client_id=CLIENT_ID,
            response_type="code",
            scope=["openid", "offline_access"],
            prompt="consent",
        )
        _sdb = self.provider.sdb
        sid = _sdb.access_token.key(user="sub", areq=authreq)
        access_grant = _sdb.access_token(sid=sid)
        # authn_event is missing - this can happen for offline requests
        _sdb[sid] = {
            "sub": "my_sub",
            "oauth_state": "authz",
            "uid": "user",
            "authzreq": authreq.to_json(),
            "client_id": CLIENT_ID,
            "code": access_grant,
            "code_used": False,
            "scope": ["openid", "offline_access"],
            "redirect_uri": "http://example.com/authz",
        }

        uir = UserInfoRequest(access_token=access_grant, schema="openid")

        resp = self.provider.userinfo_endpoint(request=uir.to_urlencoded())
        ident = OpenIDSchema().deserialize(resp.message, "json")
        assert _eq(ident.keys(), ["sub"])

    def test_check_session_endpoint(self):
        session = {"sub": "UserID", "client_id": "number5"}
        idtoken = self.provider.id_token_as_signed_jwt(session)
        csr = CheckSessionRequest(id_token=idtoken)

        info = self.provider.check_session_endpoint(request=csr.to_urlencoded())
        idt = IdToken().deserialize(info.message, "json")
        assert _eq(idt.keys(), ["sub", "aud", "iss", "acr", "exp", "iat"])
        assert idt["iss"] == self.provider.name

    def test_response_mode_fragment(self):
        areq = {"response_mode": "fragment"}
        assert self.provider.response_mode(areq, True) is None
        with pytest.raises(InvalidRequest):
            self.provider.response_mode(areq, False)

    def test_response_mode_query(self):
        areq = {"response_mode": "query"}
        assert self.provider.response_mode(areq, False) is None
        with pytest.raises(InvalidRequest):
            self.provider.response_mode(areq, True)

    def test_response_mode_form_post(self):
        areq = {"response_mode": "form_post"}
        aresp = AuthorizationResponse()
        aresp["state"] = "state"
        response = self.provider.response_mode(areq, False, redirect_uri="http://example.com", aresp=aresp, headers="")
        assert "Submit This Form" in response.message
        assert "http://example.com" in response.message
        assert '<input type="hidden" name="state" value="state"/>' in response.message

    def test_auth_init_invalid(self):
        areq = {
            "response_mode": "unknown",
            "redirect_uri": "http://localhost:8087/authz",
            "client_id": "number5",
            "scope": "openid",
            "response_type": "code",
            "client_secret": "drickyoghurt",
        }
        response = self.provider.auth_init(areq)

        assert isinstance(response, Response)
        assert response.status_code == 400
        assert json.loads(response.message) == {
            "error": "invalid_request",
            "error_description": "Contains unsupported response mode",
        }

    @patch("oic.oic.provider.utc_time_sans_frac", Mock(return_value=123456))
    def test_client_secret_expiration_time(self):
        exp_time = self.provider.client_secret_expiration_time()
        assert exp_time == 209856

    def test_registration_endpoint_post(self):
        req = RegistrationRequest()

        req["application_type"] = "web"
        req["client_name"] = "My super service"
        req["redirect_uris"] = ["http://example.com/authz"]
        req["contacts"] = ["foo@example.com"]
        req["response_types"] = ["code"]

        resp = self.provider.registration_endpoint(request=req.to_json())

        regresp = RegistrationResponse().deserialize(resp.message, "json")
        assert _eq(
            regresp.keys(),
            [
                "redirect_uris",
                "contacts",
                "application_type",
                "client_name",
                "registration_client_uri",
                "client_secret_expires_at",
                "registration_access_token",
                "client_id",
                "client_secret",
                "client_id_issued_at",
                "response_types",
            ],
        )

    @pytest.mark.parametrize("alg, kept", [("RS256", True), ("ES256", False), ("HS256", True)])
    def test_registration_endpoint_id_token_signing_alg(self, alg, kept):
        req = RegistrationRequest(
            redirect_uris=["http://example.com/authz"], response_types=["code"], id_token_signed_response_alg=alg
        )

        resp = self.provider.registration_endpoint(request=req.to_json())

        regresp = RegistrationResponse().deserialize(resp.message, "json")
        assert ("id_token_signed_response_alg" in regresp) is kept
        assert ("id_token_signed_response_alg" in self.provider.cdb[regresp["client_id"]]) is kept

    def test_registration_endpoint_post_unicode(self):
        data = (
            "application_type=web&client_name=M%C3%A1+supe%C5%99+service&"
            "redirect_uris=http%3A%2F%2Fexample.com%2Fauthz&response_types=code"
        )
        resp = self.provider.registration_endpoint(request=data)

        regresp = RegistrationResponse().deserialize(resp.message, "json")
        assert _eq(
            regresp.keys(),
            [
                "redirect_uris",
                "application_type",
                "client_name",
                "registration_client_uri",
                "client_secret_expires_at",
                "registration_access_token",
                "client_id",
                "client_secret",
                "client_id_issued_at",
                "response_types",
            ],
        )

    def test_registration_endpoint_get(self):
        rr = RegistrationRequest(
            operation="register",
            redirect_uris=["http://example.org/new"],
            response_types=["code"],
        )
        registration_req = rr.to_json()
        resp = self.provider.registration_endpoint(request=registration_req)
        regresp = RegistrationResponse().from_json(resp.message)

        authn = " ".join(["Bearer", regresp["registration_access_token"]])
        query = "=".join(["client_id", regresp["client_id"]])
        resp = self.provider.registration_endpoint(request=query, authn=authn, method="GET")

        assert json.loads(resp.message) == regresp.to_dict()

    def test_registration_endpoint_delete(self):
        resp = self.provider.registration_endpoint(request="", method="PUT")
        assert json.loads(resp.message) == {
            "error": "Unsupported operation",
            "error_description": "Altering of the registration is not supported",
        }

    def test_registration_endpoint_put(self):
        resp = self.provider.registration_endpoint(request="", method="DELETE")
        assert json.loads(resp.message) == {
            "error": "Unsupported operation",
            "error_description": "Deletion of the registration is not supported",
        }

    def test_registration_endpoint_unsupported(self):
        resp = self.provider.registration_endpoint(request="", method="HEAD")
        assert json.loads(resp.message) == {
            "error": "Unsupported method",
            "error_description": "Unsupported HTTP method",
        }

    def test_do_client_registration_invalid_sector_uri(self):
        rr = RegistrationRequest(
            operation="register",
            sector_identifier_uri="https://example.com",
            redirect_uris=["http://example.com/changed"],
        )
        redirects = ["http://example.com/present"]
        with responses.RequestsMock() as rsps:
            rsps.add(rsps.GET, "https://example.com", body=json.dumps(redirects))
            resp = self.provider.do_client_registration(rr, "client0")

        assert resp.status_code == 400
        error = json.loads(resp.message)
        assert error["error"] == "invalid_configuration_parameter"

    def test_registration_endpoint_with_non_https_redirect_uri_implicit_flow(self):
        params = {
            "application_type": "web",
            "redirect_uris": ["http://example.com/authz"],
            "response_types": ["id_token", "token"],
        }
        req = RegistrationRequest(**params)
        resp = self.provider.registration_endpoint(request=req.to_json())

        assert resp.status_code == 400
        error = json.loads(resp.message)
        assert error["error"] == "invalid_redirect_uri"

    def test_verify_redirect_uris_with_https_code_flow(self):
        params = {
            "application_type": "web",
            "redirect_uris": ["http://example.com/authz"],
            "response_types": ["code"],
        }
        request = RegistrationRequest(**params)
        verified_uris = self.provider.verify_redirect_uris(request)
        assert verified_uris == [("http://example.com/authz", None)]

    def test_verify_redirect_uris_with_non_https_redirect_uri_implicit_flow(self):
        params = {
            "application_type": "web",
            "redirect_uris": ["http://example.com/authz"],
            "response_types": ["id_token", "token"],
        }
        request = RegistrationRequest(**params)

        with pytest.raises(InvalidRedirectURIError) as exc_info:
            self.provider.verify_redirect_uris(request)

        assert str(exc_info.value) == "None https redirect_uri not allowed"

    def test_verify_redirect_uris_unicode(self):
        url = "http://example.com/a\xc5\xaf\xc5\xa5h\xc5\xbe"
        params = {
            "application_type": "web",
            "redirect_uris": [url],
            "response_types": ["code"],
        }
        request = RegistrationRequest(**params)
        verified_uris = self.provider.verify_redirect_uris(request)
        assert verified_uris == [(url, None)]

    @pytest.mark.parametrize(
        "params",
        [
            {"response_types": ["code"]},
            {"response_types": ["id_token", "token"]},
            {"application_type": "native"},
        ],
    )
    def test_verify_redirect_uris_relative_rejected(self, params):
        request = RegistrationRequest(redirect_uris=["hello", "world"], **params)

        with pytest.raises(InvalidRedirectURIError) as exc_info:
            self.provider.verify_redirect_uris(request)

        assert str(exc_info.value) == "redirect_uri must be an absolute URI"

    @pytest.mark.parametrize("uri", ["http:foo", "https:///x", "https://"])
    @pytest.mark.parametrize("params", [{"response_types": ["code"]}, {"application_type": "native"}])
    def test_verify_redirect_uris_http_without_host_rejected(self, uri, params):
        request = RegistrationRequest(redirect_uris=[uri], **params)

        with pytest.raises(InvalidRedirectURIError):
            self.provider.verify_redirect_uris(request)

    def test_verify_redirect_uris_native_custom_scheme_accepted(self):
        request = RegistrationRequest(redirect_uris=["com.example.app:/cb"], application_type="native")

        assert self.provider.verify_redirect_uris(request) == [("com.example.app:/cb", None)]

    def test_verify_post_logout_uri_relative_rejected(self):
        request = RegistrationRequest(redirect_uris=["https://example.com/cb"], post_logout_redirect_uris=["/logout"])

        with pytest.raises(InvalidPostLogoutUri):
            self.provider._verify_post_logout_uri(request)

    def test_registration_endpoint_relative_post_logout_uri(self):
        req = RegistrationRequest(
            redirect_uris=["https://example.com/cb"],
            post_logout_redirect_uris=["/logout"],
            response_types=["code"],
        )

        resp = self.provider.create_registration(request=req.to_json())

        assert resp.status_code == 400
        assert json.loads(resp.message)["error"] == "invalid_configuration_parameter"

    def test_registration_endpoint_valid_post_logout_uri(self):
        req = RegistrationRequest(
            redirect_uris=["https://example.com/cb"],
            post_logout_redirect_uris=["https://example.com/logout?a=b"],
            response_types=["code"],
        )

        resp = self.provider.create_registration(request=req.to_json())

        assert resp.status_code == 201
        client_id = json.loads(resp.message)["client_id"]
        assert self.provider.cdb[client_id]["post_logout_redirect_uris"] == [
            ("https://example.com/logout", {"a": ["b"]})
        ]

    @pytest.mark.parametrize("host", [None, ""])
    def test_is_loopback_host_without_host(self, host):
        assert _is_loopback_host(host) is False
        assert _is_loopback_host(host, include_unspecified=True) is False

    @pytest.mark.parametrize(
        "uri",
        [
            "javascript:alert(1)",
            "data:text/html,x",
            "c:\\path",
            "ftp://example.com/cb",
        ],
    )
    def test_verify_redirect_uris_web_non_http_scheme_rejected(self, uri):
        request = RegistrationRequest(redirect_uris=[uri], response_types=["code"])

        with pytest.raises(InvalidRedirectURIError):
            self.provider.verify_redirect_uris(request)

    @pytest.mark.parametrize(
        "uri",
        [
            "javascript:alert(1)",
            "data:text/html,x",
            "vbscript:x",
            "file:///etc/passwd",
            "about:blank",
            "blob:https://example.com/uuid",
            "filesystem:https://example.com/temporary/x",
            "view-source:https://example.com/",
            "jar:https://example.com/x.jar!/x",
            "ms-msdt:/id%20PCWDiagnostic",
            "search-ms:query=x&crumb=location:\\\\attacker\\share",
            "search:query=x",
            "ms-officecmd:{}",
            "smb://attacker/share",
            "ldap://attacker/x",
        ],
    )
    def test_verify_redirect_uris_native_dangerous_scheme_rejected(self, uri):
        request = RegistrationRequest(redirect_uris=[uri], application_type="native")

        with pytest.raises(InvalidRedirectURIError):
            self.provider.verify_redirect_uris(request)

    @pytest.mark.parametrize(
        "uri",
        [
            "https://example.com:99999/cb",
            "https://example.com:abc/cb",
            "https://[::1/cb",
            " https://example.com/cb",
            "https://example.com/cb ",
            "https://example.com/cb\t",
            "https://example.com/c b",
            "https://example.com/cb\n",
        ],
    )
    @pytest.mark.parametrize("params", [{"response_types": ["code"]}, {"application_type": "native"}])
    def test_verify_redirect_uris_malformed_rejected(self, uri, params):
        request = RegistrationRequest(redirect_uris=[uri], **params)

        with pytest.raises(InvalidRedirectURIError):
            self.provider.verify_redirect_uris(request)

    @pytest.mark.parametrize(
        "uri",
        [
            "com.example.app://cb",
            "com.example.app:cb",
            "http://127.0.0.1:8080/cb",
            "http://localhost:8080/cb",
            "http://[::1]:8080/cb",
        ],
    )
    def test_verify_redirect_uris_native_accepted(self, uri):
        request = RegistrationRequest(redirect_uris=[uri], application_type="native")

        assert self.provider.verify_redirect_uris(request) == [(uri, None)]

    def test_registration_endpoint_malformed_ipv6_redirect_uri(self):
        req = RegistrationRequest(redirect_uris=["https://[::1/cb"], response_types=["code"])

        resp = self.provider.registration_endpoint(request=req.to_json())

        assert resp.status_code == 400
        assert json.loads(resp.message)["error"] == "invalid_redirect_uri"

    @pytest.mark.parametrize("uri", ["http:foo", "https:///x"])
    def test_verify_post_logout_uri_without_host_rejected(self, uri):
        request = RegistrationRequest(redirect_uris=["https://example.com/cb"], post_logout_redirect_uris=[uri])

        with pytest.raises(InvalidPostLogoutUri):
            self.provider._verify_post_logout_uri(request)

    @pytest.mark.parametrize(
        "uri,params",
        [
            ("javascript:alert(1)", {}),
            ("data:text/html,x", {}),
            ("javascript:alert(1)", {"application_type": "native"}),
            ("file:///etc/passwd", {"application_type": "native"}),
            ("https://example.com:abc/x", {}),
            ("https://[::1/x", {}),
            (" https://example.com/x", {}),
        ],
    )
    def test_verify_post_logout_uri_scheme_policy(self, uri, params):
        request = RegistrationRequest(
            redirect_uris=["https://example.com/cb"], post_logout_redirect_uris=[uri], **params
        )

        with pytest.raises(InvalidPostLogoutUri):
            self.provider._verify_post_logout_uri(request)

    @pytest.mark.parametrize(
        "uri,params,expected",
        [
            ("http://example.com/x", {}, ("http://example.com/x", None)),
            ("https://example.com/x?a=b", {}, ("https://example.com/x", {"a": ["b"]})),
            ("com.example.app:/logout", {"application_type": "native"}, ("com.example.app:/logout", None)),
            ("https://example.com/x", {"application_type": "native"}, ("https://example.com/x", None)),
        ],
    )
    def test_verify_post_logout_uri_accepted(self, uri, params, expected):
        request = RegistrationRequest(
            redirect_uris=["https://example.com/cb"], post_logout_redirect_uris=[uri], **params
        )

        assert self.provider._verify_post_logout_uri(request) == [expected]

    def test_verify_redirect_uris_custom_scheme_default_client_rejected(self):
        request = RegistrationRequest(redirect_uris=["com.example.app:/cb"])

        with pytest.raises(InvalidRedirectURIError):
            self.provider.verify_redirect_uris(request)

    @pytest.mark.parametrize("uri", ["JAVASCRIPT:alert(1)", "FILE:///etc/passwd", "Data:text/html,x"])
    def test_verify_redirect_uris_native_dangerous_scheme_uppercase_rejected(self, uri):
        request = RegistrationRequest(redirect_uris=[uri], application_type="native")

        with pytest.raises(InvalidRedirectURIError):
            self.provider.verify_redirect_uris(request)

    def test_verify_redirect_uris_native_fragment_rejected(self):
        request = RegistrationRequest(redirect_uris=["com.example.app:/cb#f"], application_type="native")

        with pytest.raises(InvalidRedirectURIError):
            self.provider.verify_redirect_uris(request)

    @pytest.mark.parametrize("uri", ["https://example.com/c\u200bb", "https://example.com/c\x80b"])
    @pytest.mark.parametrize("params", [{"response_types": ["code"]}, {"application_type": "native"}])
    def test_verify_redirect_uris_invisible_characters_rejected(self, uri, params):
        request = RegistrationRequest(redirect_uris=[uri], **params)

        with pytest.raises(InvalidRedirectURIError):
            self.provider.verify_redirect_uris(request)

    @pytest.mark.parametrize(
        "host",
        [
            "localhost",
            "LOCALHOST",
            "localhost.",
            "app.localhost",
            "127.0.0.1",
            "127.0.0.2",
            "127.1",
            "2130706433",
            "0x7f.1",
            "0.0.0.0",
            "[::1]",
            "[0:0:0:0:0:0:0:1]",
            "[::ffff:127.0.0.1]",
            "[::]",
        ],
    )
    def test_verify_redirect_uris_web_implicit_loopback_rejected(self, host):
        request = RegistrationRequest(
            redirect_uris=["https://{}/cb".format(host)], response_types=["id_token", "token"]
        )

        with pytest.raises(InvalidRedirectURIError):
            self.provider.verify_redirect_uris(request)

    @pytest.mark.parametrize(
        "host", ["example.com", "localhost.example.com", "mylocalhost", "128.0.0.1", "[2001:db8::1]", "bücher.example"]
    )
    def test_verify_redirect_uris_web_implicit_non_loopback_accepted(self, host):
        uri = "https://{}/cb".format(host)
        request = RegistrationRequest(redirect_uris=[uri], response_types=["id_token", "token"])

        assert self.provider.verify_redirect_uris(request) == [(uri, None)]

    @pytest.mark.parametrize("host", ["127.0.0.2", "localhost.", "app.localhost", "[::ffff:127.0.0.1]"])
    def test_verify_redirect_uris_native_loopback_variants_accepted(self, host):
        uri = "http://{}:8080/cb".format(host)
        request = RegistrationRequest(redirect_uris=[uri], application_type="native")

        assert self.provider.verify_redirect_uris(request) == [(uri, None)]

    @pytest.mark.parametrize("host", ["0.0.0.0", "example.com"])
    def test_verify_redirect_uris_native_non_loopback_http_rejected(self, host):
        request = RegistrationRequest(redirect_uris=["http://{}:8080/cb".format(host)], application_type="native")

        with pytest.raises(InvalidRedirectURIError):
            self.provider.verify_redirect_uris(request)

    def test_verify_redirect_uris_web_code_flow_localhost_accepted(self):
        request = RegistrationRequest(redirect_uris=["http://localhost/cb"], response_types=["code"])

        assert self.provider.verify_redirect_uris(request) == [("http://localhost/cb", None)]

    @pytest.mark.parametrize("uri", ["javascript:alert(1)", "https://[::1/x"])
    def test_registration_endpoint_invalid_post_logout_uri(self, uri):
        req = RegistrationRequest(
            redirect_uris=["https://example.com/cb"], post_logout_redirect_uris=[uri], response_types=["code"]
        )

        resp = self.provider.create_registration(request=req.to_json())

        assert resp.status_code == 400
        assert json.loads(resp.message)["error"] == "invalid_configuration_parameter"

    def test_verify_post_logout_uri_native_fragment_rejected(self):
        request = RegistrationRequest(
            redirect_uris=["com.example.app:/cb"],
            post_logout_redirect_uris=["com.example.app:/cb#f"],
            application_type="native",
        )

        with pytest.raises(InvalidPostLogoutUri):
            self.provider._verify_post_logout_uri(request)

    def _native_request(self, uri):
        return RegistrationRequest(redirect_uris=[uri], application_type="native")

    def _native_logout_request(self, uri):
        return RegistrationRequest(
            redirect_uris=["com.example.app:/cb"], post_logout_redirect_uris=[uri], application_type="native"
        )

    def test_native_dotted_scheme_accepted_by_default(self):
        assert self.provider.verify_redirect_uris(self._native_request("com.example.app:/cb")) == [
            ("com.example.app:/cb", None)
        ]

    def test_native_undotted_scheme_rejected_by_default(self):
        with pytest.raises(InvalidRedirectURIError) as exc_info:
            self.provider.verify_redirect_uris(self._native_request("myapp:/cb"))

        assert "native_redirect_schemes" in str(exc_info.value)

    @pytest.mark.parametrize(
        "patterns,uri",
        [
            (["myapp"], "myapp:/cb"),
            (["MyApp"], "myapp:/cb"),
            (["ms-*"], "ms-myapp:/cb"),
            (["*"], "myapp:/cb"),
        ],
    )
    def test_native_allowlisted_scheme_accepted(self, patterns, uri):
        self.provider.settings = OicProviderSettings(native_redirect_schemes=patterns)

        assert self.provider.verify_redirect_uris(self._native_request(uri)) == [(uri, None)]
        plr = self._native_logout_request(uri)
        assert self.provider._verify_post_logout_uri(plr) == [(uri, None)]

    def test_native_prefix_pattern_does_not_match_other_scheme(self):
        self.provider.settings = OicProviderSettings(native_redirect_schemes=["ms-*"])

        with pytest.raises(InvalidRedirectURIError):
            self.provider.verify_redirect_uris(self._native_request("myapp:/cb"))
        with pytest.raises(InvalidPostLogoutUri):
            self.provider._verify_post_logout_uri(self._native_logout_request("myapp:/cb"))

    @pytest.mark.parametrize(
        "uri",
        [
            "javascript:alert(1)",
            "mailto:a@example.com",
            "ms-msdt:/x",
            "tel:+123",
            "sms:+123",
            "sip:a@b",
            "xmpp:a@b",
            "facetime:a@b",
            "irc://x/y",
        ],
    )
    @pytest.mark.parametrize("patterns", [["*"], ["javascript", "mailto", "ms-msdt"]])
    def test_native_forbidden_scheme_never_allowed(self, patterns, uri):
        self.provider.settings = OicProviderSettings(native_redirect_schemes=patterns)

        with pytest.raises(InvalidRedirectURIError):
            self.provider.verify_redirect_uris(self._native_request(uri))
        with pytest.raises(InvalidPostLogoutUri):
            self.provider._verify_post_logout_uri(self._native_logout_request(uri))

    def test_native_undotted_post_logout_scheme_rejected_by_default(self):
        with pytest.raises(InvalidPostLogoutUri) as exc_info:
            self.provider._verify_post_logout_uri(self._native_logout_request("myapp:/logout"))

        assert "native_redirect_schemes" in str(exc_info.value)

    def test_native_dotted_post_logout_scheme_accepted_by_default(self):
        request = self._native_logout_request("com.example.app:/logout")

        assert self.provider._verify_post_logout_uri(request) == [("com.example.app:/logout", None)]

    def test_registration_endpoint_native_undotted_scheme(self):
        req = RegistrationRequest(redirect_uris=["myapp:/cb"], application_type="native")

        resp = self.provider.registration_endpoint(request=req.to_json())

        assert resp.status_code == 400
        error = json.loads(resp.message)
        assert error["error"] == "invalid_redirect_uri"
        assert "native_redirect_schemes" in error["error_description"]

    def test_native_redirect_schemes_from_environment(self, monkeypatch):
        monkeypatch.setenv("NATIVE_REDIRECT_SCHEMES", '["myapp"]')
        settings = OicProviderSettings()
        assert settings.native_redirect_schemes == ["myapp"]
        self.provider.settings = settings

        assert self.provider.verify_redirect_uris(self._native_request("myapp:/cb")) == [("myapp:/cb", None)]

    @pytest.mark.parametrize(
        "value,expected",
        [
            ('["myapp"]', ["myapp"]),
            ("myapp", ["myapp"]),
            (" MyApp , ms-* ,, other", ["myapp", "ms-*", "other"]),
            ("", []),
        ],
    )
    def test_native_redirect_schemes_env_parsing(self, monkeypatch, value, expected):
        monkeypatch.setenv("NATIVE_REDIRECT_SCHEMES", value)

        assert OicProviderSettings().native_redirect_schemes == expected

    def test_native_redirect_schemes_env_malformed(self, monkeypatch):
        monkeypatch.setenv("NATIVE_REDIRECT_SCHEMES", "myapp://")

        with pytest.raises(ValueError, match="native_redirect_schemes"):
            OicProviderSettings()

    def test_native_redirect_schemes_env_invalid_json(self, monkeypatch):
        monkeypatch.setenv("NATIVE_REDIRECT_SCHEMES", '["myapp"')

        with pytest.raises(ValueError, match="not a valid JSON list"):
            OicProviderSettings()

    @pytest.mark.parametrize("value", ['["myapp", 1]', '[["myapp"]]'])
    def test_native_redirect_schemes_env_non_string_entry(self, monkeypatch, value):
        monkeypatch.setenv("NATIVE_REDIRECT_SCHEMES", value)

        with pytest.raises(ValueError, match="entries must be strings"):
            OicProviderSettings()

    @pytest.mark.parametrize("value", [None, 5, '"myapp"', '{"a": 1}'])
    def test_native_redirect_schemes_not_a_list(self, value):
        with pytest.raises(ValueError, match="native_redirect_schemes"):
            OicProviderSettings(native_redirect_schemes=value)

    @pytest.mark.parametrize("entry", ["myapp:", "my/app", "my app", "my_app"])
    def test_native_redirect_schemes_invalid_entry(self, entry):
        with pytest.raises(ValueError):
            OicProviderSettings(native_redirect_schemes=[entry])

    def test_native_redirect_schemes_custom_settings_class(self):
        class CustomSettings(PyoidcSettings):
            native_redirect_schemes: list[str] = ["myapp"]

        self.provider.settings = CustomSettings()  # type: ignore[assignment]

        assert self.provider.verify_redirect_uris(self._native_request("myapp:/cb")) == [("myapp:/cb", None)]

    def test_registration_endpoint_native_undotted_post_logout_scheme(self):
        req = RegistrationRequest(
            redirect_uris=["com.example.app:/cb"],
            post_logout_redirect_uris=["myapp:/logout"],
            application_type="native",
        )

        resp = self.provider.create_registration(request=req.to_json())

        assert resp.status_code == 400
        assert json.loads(resp.message)["error"] == "invalid_configuration_parameter"

    def test_provider_key_setup(self, tmpdir, session_db_factory):
        path = tmpdir.strpath

        # Path is actually just a random name we turn into a subpath of
        # our current directory, that doesn't work with drive letters on
        # windows, so we throw them away and add a '.' for a local path.
        path = "." + os.path.splitdrive(path)[1].replace(os.path.sep, "/")

        provider = Provider(
            "pyoicserv",
            session_db_factory(SERVER_INFO["issuer"]),
            {},
            None,
            None,
            None,
            None,
            None,
        )
        provider.baseurl = "http://www.example.com"
        provider.key_setup(path, path, sig={"format": "jwk", "alg": "RSA"})

        keys = provider.keyjar.keys("")

        assert [key.kty for key in keys] == ["RSA"]
        assert keys[0].use == "sig"
        with open(os.path.join(path, "jwks")) as f:
            assert json.load(f) == provider.keyjar.export_jwks()
        assert provider.jwks_uri == "http://www.example.com/{}/jwks".format(path)

    @staticmethod
    def _key_setup(path: str, session_db_factory, **kwargs: Any) -> Provider:
        provider = Provider("pyoicserv", session_db_factory(SERVER_INFO["issuer"]), {}, None, None, None, None, None)
        provider.baseurl = "http://www.example.com"
        provider.key_setup(path, path, **kwargs)
        return provider

    @staticmethod
    def _vault(tmpdir) -> str:
        return "." + os.path.splitdrive(tmpdir.strpath)[1].replace(os.path.sep, "/")

    def test_provider_key_setup_reuses_vault_key(self, tmpdir, session_db_factory):
        path = self._vault(tmpdir)
        first = self._key_setup(path, session_db_factory, sig={"format": "jwk", "alg": "RSA"})
        second = self._key_setup(path, session_db_factory, sig={"format": "jwk", "alg": "RSA"})

        assert [key.thumbprint() for key in first.keyjar.keys("")] == [
            key.thumbprint() for key in second.keyjar.keys("")
        ]

    def test_provider_key_setup_enc(self, tmpdir, session_db_factory):
        provider = self._key_setup(
            self._vault(tmpdir),
            session_db_factory,
            sig={"format": "jwk", "alg": "RSA"},
            enc={"format": "jwk", "alg": "RSA"},
        )

        sig, enc = provider.keyjar.keys("")
        assert (sig.use, enc.use) == ("sig", "enc")
        assert sig.thumbprint() == enc.thumbprint()
        assert sig.kid != enc.kid

    def test_provider_key_setup_unparseable_vault_key(self, tmpdir, session_db_factory):
        path = self._vault(tmpdir)
        os.makedirs(path, exist_ok=True)
        with open(os.path.join(path, "pyoidc"), "w") as f:
            f.write("garbage")

        with pytest.raises(KeyFormatError):
            self._key_setup(path, session_db_factory, sig={"format": "jwk", "alg": "RSA"})
        with open(os.path.join(path, "pyoidc")) as f:
            assert f.read() == "garbage"

    @pytest.mark.skipif(os.name == "nt", reason="Windows has no POSIX file permissions")
    def test_provider_key_setup_private_key_mode(self, tmpdir, session_db_factory):
        path = self._vault(tmpdir)
        self._key_setup(path, session_db_factory, sig={"format": "jwk", "alg": "RSA"})

        assert os.stat(os.path.join(path, "pyoidc")).st_mode & 0o777 == 0o600

    @pytest.mark.parametrize(
        "uri",
        [
            "http://example.org/foo",
            "http://example.com/cb",
            "http://example.org/cb?got=you",
            "http://example.org/cb/foo?got=you",
        ],
    )
    def test_verify_redirect_uri_faulty_without_query(self, uri):
        rr = RegistrationRequest(
            operation="register",
            redirect_uris=["http://example.org/cb"],
            response_types=["code"],
        )
        registration_req = rr.to_json()

        resp = self.provider.registration_endpoint(request=registration_req)
        regresp = RegistrationResponse().from_json(resp.message)
        cid = regresp["client_id"]

        areq = AuthorizationRequest(redirect_uri=uri, client_id=cid, response_type="code", scope="openid")

        with pytest.raises(RedirectURIError):
            self.provider._verify_redirect_uri(areq)

    @pytest.mark.parametrize(
        "uri",
        [
            "http://example.org/foo",
            "http://example.com/cb",
            "http://example.org/cb?got=you",
            "http://example.org/cb?test=fail",
            "http://example.org/cb/foo?got=you",
        ],
    )
    def test_verify_redirect_uri_faulty_with_query(self, uri):
        rr = RegistrationRequest(
            operation="register",
            redirect_uris=["http://example.org/cb?test=test"],
            response_types=["code"],
        )
        registration_req = rr.to_json()

        resp = self.provider.registration_endpoint(request=registration_req)
        regresp = RegistrationResponse().from_json(resp.message)
        cid = regresp["client_id"]

        areq = AuthorizationRequest(redirect_uri=uri, client_id=cid, response_type="code", scope="openid")

        with pytest.raises(RedirectURIError):
            self.provider._verify_redirect_uri(areq)

    @pytest.mark.parametrize("uri", ["http://example.org/cb"])
    def test_verify_redirect_uri_correct_without_query(self, uri):
        rr = RegistrationRequest(
            operation="register",
            redirect_uris=["http://example.org/cb"],
            response_types=["code"],
        )
        registration_req = rr.to_json()
        resp = self.provider.registration_endpoint(request=registration_req)
        regresp = RegistrationResponse().from_json(resp.message)
        cid = regresp["client_id"]

        areq = AuthorizationRequest(redirect_uri=uri, client_id=cid, response_type="code", scope="openid")

        self.provider._verify_redirect_uri(areq)

    @pytest.mark.parametrize("uri", ["http://example.org/cb", "http://example.org/cb?test=test"])
    def test_verify_redirect_uri_correct_with_query(self, uri):
        rr = RegistrationRequest(
            operation="register",
            redirect_uris=["http://example.org/cb", "http://example.org/cb?test=test"],
            response_types=["code"],
        )
        registration_req = rr.to_json()
        resp = self.provider.registration_endpoint(request=registration_req)
        regresp = RegistrationResponse().from_json(resp.message)
        cid = regresp["client_id"]

        areq = AuthorizationRequest(redirect_uri=uri, client_id=cid, response_type="code", scope="openid")

        self.provider._verify_redirect_uri(areq)

    def test_verify_sector_identifier_no_scheme(self):
        rr = RegistrationRequest(operation="register", sector_identifier_uri="example.com")
        with LogCapture(level=logging.DEBUG) as logcap:
            message = "Couldn't open sector_identifier_uri"
            with pytest.raises(InvalidSectorIdentifier, match=message):
                self.provider._verify_sector_identifier(rr)

        assert len(logcap.records) == 2
        # First log record is from server...
        assert isinstance(logcap.records[1].args[0], MissingSchema)
        error = "Invalid URL 'example.com': No scheme supplied. Perhaps you meant https://example.com?"
        assert logcap.records[1].getMessage() == error

    def test_verify_sector_identifier_nonreachable(self):
        rr = RegistrationRequest(operation="register", sector_identifier_uri="https://example.com")
        with responses.RequestsMock() as rsps, LogCapture(level=logging.DEBUG) as logcap:
            rsps.add(rsps.GET, "https://example.com", status=404)
            message = "Couldn't open sector_identifier_uri"
            with pytest.raises(InvalidSectorIdentifier, match=message):
                self.provider._verify_sector_identifier(rr)

        assert len(logcap.records) == 0

    def test_verify_sector_identifier_error(self):
        rr = RegistrationRequest(operation="register", sector_identifier_uri="https://example.com")
        error = ConnectionError("broken connection")
        with responses.RequestsMock() as rsps, LogCapture(level=logging.DEBUG) as logcap:
            rsps.add(rsps.GET, "https://example.com", body=error)
            with pytest.raises(InvalidSectorIdentifier, match="Couldn't open sector_identifier_uri"):
                self.provider._verify_sector_identifier(rr)

        assert len(logcap.records) == 2
        # First log record is from server...
        assert logcap.records[1].args[0] == error

    def test_verify_sector_identifier_malformed(self):
        rr = RegistrationRequest(operation="register", sector_identifier_uri="https://example.com")
        body = "This is not the JSON you are looking for"
        with responses.RequestsMock() as rsps, LogCapture(level=logging.DEBUG) as logcap:
            rsps.add(rsps.GET, "https://example.com", body=body)
            with pytest.raises(
                InvalidSectorIdentifier,
                match="Error deserializing sector_identifier_uri content",
            ):
                self.provider._verify_sector_identifier(rr)

        assert len(logcap.records) == 1
        assert logcap.records[0].msg == "sector_identifier_uri => %s"
        assert logcap.records[0].args == (body,)

    def test_verify_sector_identifier_ru_missing_in_si(self):
        """Redirect_uris is not present in the sector_identifier_uri content."""
        rr = RegistrationRequest(
            operation="register",
            sector_identifier_uri="https://example.com",
            redirect_uris=["http://example.com/missing"],
        )
        with responses.RequestsMock() as rsps, LogCapture(level=logging.DEBUG) as logcap:
            rsps.add(
                rsps.GET,
                "https://example.com",
                body=json.dumps(["http://example.com/present"]),
            )
            with pytest.raises(
                InvalidSectorIdentifier,
                match="redirect_uri missing from sector_identifiers",
            ):
                self.provider._verify_sector_identifier(rr)

        assert len(logcap.records) == 2
        assert logcap.records[0].msg == "sector_identifier_uri => %s"
        assert logcap.records[0].args == ('["http://example.com/present"]',)
        assert logcap.records[1].msg == "redirect_uris: %s"
        assert logcap.records[1].args == (["http://example.com/missing"],)

    def test_verify_sector_identifier_ru_missing(self):
        """Redirect_uris is not present in the request."""
        rr = RegistrationRequest(operation="register", sector_identifier_uri="https://example.com")
        redirects = ["http://example.com/present"]

        with responses.RequestsMock() as rsps, LogCapture(level=logging.DEBUG) as logcap:
            rsps.add(rsps.GET, "https://example.com", body=json.dumps(redirects))
            si_redirects, si_url = self.provider._verify_sector_identifier(rr)

        assert si_url == "https://example.com"
        assert si_redirects == redirects
        assert len(logcap.records) == 1
        assert logcap.records[0].msg == "sector_identifier_uri => %s"
        assert logcap.records[0].args == ('["http://example.com/present"]',)

    def test_verify_sector_identifier_ru_ok(self):
        """Redirect_uris is present in the sector_identifier_uri content."""
        rr = RegistrationRequest(
            operation="register",
            sector_identifier_uri="https://example.com",
            redirect_uris=["http://example.com/present"],
        )
        redirects = ["http://example.com/present"]

        with responses.RequestsMock() as rsps, LogCapture(level=logging.DEBUG) as logcap:
            rsps.add(rsps.GET, "https://example.com", body=json.dumps(redirects))
            si_redirects, si_url = self.provider._verify_sector_identifier(rr)

        assert si_url == "https://example.com"
        assert si_redirects == redirects
        assert len(logcap.records) == 2
        assert logcap.records[0].msg == "sector_identifier_uri => %s"
        assert logcap.records[0].args == ('["http://example.com/present"]',)
        assert logcap.records[1].msg == "redirect_uris: %s"
        assert logcap.records[1].args == (["http://example.com/present"],)

    @pytest.mark.parametrize(
        "uri",
        [
            "http://example.org/cb",
            "http://example.org/cb?got=you",
            "http://example.org/cb?foo=youhttp://example.org/cb?foo=bar&got=you",
            "http://example.org/cb?foo=you&foo=bar",
        ],
    )
    def test_registered_redirect_uri_faulty_with_query_component(self, uri):
        rr = RegistrationRequest(
            operation="register",
            redirect_uris=["http://example.org/cb?foo=bar"],
            response_types=["code"],
        )

        registration_req = rr.to_json()
        resp = self.provider.registration_endpoint(request=registration_req)
        regresp = RegistrationResponse().from_json(resp.message)
        cid = regresp["client_id"]

        areq = AuthorizationRequest(redirect_uri=uri, client_id=cid, scope="openid", response_type="code")

        with pytest.raises(RedirectURIError):
            self.provider._verify_redirect_uri(areq)

    def test_registered_redirect_uri_correct_with_query_component(self):
        rr = RegistrationRequest(
            operation="register",
            redirect_uris=["http://example.org/cb?foo=bar"],
            response_types=["code"],
        )

        registration_req = rr.to_json()
        resp = self.provider.registration_endpoint(request=registration_req)
        regresp = RegistrationResponse().from_json(resp.message)
        cid = regresp["client_id"]

        areq = AuthorizationRequest(
            redirect_uri="http://example.org/cb?foo=bar",
            client_id=cid,
            scope="openid",
            response_type="code",
        )

        self.provider._verify_redirect_uri(areq)

    def test_verify_redirect_uri_native_http_localhost(self):
        areq = RegistrationRequest(redirect_uris=["http://localhost/cb"], application_type="native")

        self.provider.verify_redirect_uris(areq)

    def test_verify_redirect_uri_native_loopback(self):
        areq = RegistrationRequest(redirect_uris=["http://127.0.0.1/cb"], application_type="native")

        self.provider.verify_redirect_uris(areq)

    def test_verify_redirect_uri_native_http_non_localhost(self):
        areq = RegistrationRequest(redirect_uris=["http://example.org/cb"], application_type="native")

        try:
            self.provider.verify_redirect_uris(areq)
        except InvalidRedirectURIError:
            assert True

    def test_verify_redirect_uri_native_custom(self):
        areq = RegistrationRequest(redirect_uris=["com.example.app:/oauth2redirect"], application_type="native")

        self.provider.verify_redirect_uris(areq)

    def test_verify_redirect_uri_native_https(self):
        areq = RegistrationRequest(redirect_uris=["https://example.org/cb"], application_type="native")

        try:
            self.provider.verify_redirect_uris(areq)
        except InvalidRedirectURIError:
            assert True

    def test_read_registration(self):
        rr = RegistrationRequest(
            operation="register",
            redirect_uris=["http://example.org/new"],
            response_types=["code"],
        )
        registration_req = rr.to_json()
        resp = self.provider.registration_endpoint(request=registration_req)
        regresp = RegistrationResponse().from_json(resp.message)

        authn = " ".join(["Bearer", regresp["registration_access_token"]])
        query = "=".join(["client_id", regresp["client_id"]])
        resp = self.provider.read_registration(authn, query)

        assert json.loads(resp.message) == regresp.to_dict()

    def test_read_registration_malformed_authn(self):
        # RFC 6750, section 3.1: no (usable) credentials is a 401 challenge without an error code
        resp = self.provider.read_registration("wrong string", "request")
        assert resp.status_code == 401
        assert resp.headers[0][0] == "WWW-Authenticate"
        assert "error=" not in resp.headers[0][1]

    def test_read_registration_missing_clientid(self):
        resp = self.provider.read_registration("Bearer wrong string", "request")
        assert resp.status_code == 400
        assert json.loads(resp.message) == {
            "error": "invalid_request",
            "error_description": "Missing client_id",
        }

    def test_read_registration_wrong_cid(self):
        rr = RegistrationRequest(
            operation="register",
            redirect_uris=["http://example.org/new"],
            response_types=["code"],
        )
        registration_req = rr.to_json()
        resp = self.provider.registration_endpoint(request=registration_req)
        regresp = RegistrationResponse().from_json(resp.message)

        authn = " ".join(["Bearer", regresp["registration_access_token"]])
        query = "=".join(["client_id", "123456789012"])
        resp = self.provider.read_registration(authn, query)

        assert resp.headers[0][0] == "WWW-Authenticate"
        assert resp.status_code == 401
        assert resp.headers[0][1].endswith('error="invalid_token"')

    def test_read_registration_wrong_rat(self):
        rr = RegistrationRequest(
            operation="register",
            redirect_uris=["http://example.org/new"],
            response_types=["code"],
        )
        registration_req = rr.to_json()
        resp = self.provider.registration_endpoint(request=registration_req)
        regresp = RegistrationResponse().from_json(resp.message)

        authn = " ".join(["Bearer", "registration_access_token"])
        query = "=".join(["client_id", regresp["client_id"]])
        resp = self.provider.read_registration(authn, query)

        assert resp.status_code == 401
        assert resp.headers[0][0] == "WWW-Authenticate"
        assert resp.headers[0][1].startswith("Bearer realm=") and resp.headers[0][1].endswith('error="invalid_token"')

    def test_key_rollover(self):
        provider2 = Provider("FOOP", {}, {}, None, None, None, None, None)
        provider2.keyjar = KeyStore()
        provider2.keyjar.add_keys("", [RSA_KEY])
        provider2.do_key_rollover(_ec_sig_jwks(), "b%d")
        first = provider2.keyjar.keys("")[-1]
        assert first.kid == first.thumbprint()
        assert provider2.kid["sig"]["EC"] == first.kid

        provider2.do_key_rollover(_ec_sig_jwks(), "b%d")
        second = provider2.keyjar.keys("")[-1]
        assert [key.kid for key in provider2.keyjar.keys("")] == [None, second.kid]
        assert len(provider2.keyjar.keys("", include_inactive=True)) == 3
        assert [key["kid"] for key in provider2.keyjar.export_jwks()["keys"] if key["kty"] == "EC"] == [second.kid]

        provider2.remove_inactive_keys(-1)
        assert [key.kid for key in provider2.keyjar.keys("", include_inactive=True)] == [None, second.kid]

    def test_key_rollover_external_kidless_key(self):
        provider2 = Provider("FOOP", {}, {}, None, None, None, None, None)
        provider2.keyjar = KeyStore()
        old = key_from_jwk({**_rsa_jwk(), "use": "sig"})
        provider2.keyjar.add_keys("", [old])
        assert old.kid is None

        provider2.do_key_rollover({"keys": [{**_rsa_jwk(), "use": "sig"}]}, "b%d")
        (new,) = provider2.keyjar.keys("")
        assert new is not old
        assert provider2.keyjar.keys("", include_inactive=True) == [old, new]

    def test_key_rollover_kidless_rsa(self):
        provider2 = Provider("FOOP", {}, {}, None, None, None, None, None)
        provider2.keyjar = KeyStore()
        old_jwks = {"keys": [{**_rsa_jwk(), "use": "sig"}]}
        new_jwks = {"keys": [{**_rsa_jwk(), "use": "sig"}]}
        provider2.do_key_rollover(old_jwks, "b%d")
        (old,) = provider2.keyjar.keys("")
        assert old.kid == old.thumbprint()

        provider2.do_key_rollover(new_jwks, "b%d")
        (new,) = provider2.keyjar.keys("")
        assert new.kid == new.thumbprint() != old.kid
        assert [key.kid for key in provider2.keyjar.keys("", include_inactive=True)] == [old.kid, new.kid]
        token = IdToken(iss="FOOP").to_jwt(provider2.keyjar.keys(""), "RS256")
        assert peek(token)[0]["kid"] == new.kid

    def test_key_rollover_writes_jwks(self, tmpdir):
        provider2 = Provider("FOOP", {}, {}, None, None, None, None, None)
        provider2.keyjar = KeyStore()
        provider2.jwks_name = os.path.join(tmpdir.strpath, "jwks.json")
        provider2.do_key_rollover(_ec_sig_jwks(), "b%d")
        with open(provider2.jwks_name) as f:
            assert json.load(f) == provider2.keyjar.export_jwks()

    def test_end_session_endpoint(self):
        # End session not allowed if no cookie and no id_token_hint is sent
        # (can't determine session)
        resp = self.provider.end_session_endpoint("", cookie="FAIL")
        assert resp.status_code == 400

    def _create_cookie(self, user, client_id, c_type="sso"):
        cd = CookieDealer(self.provider)
        set_cookie = cd.create_cookie("{}][{}".format(user, client_id), c_type, self.provider.sso_cookie_name)
        cookies_string = set_cookie[1]
        all_cookies: SimpleCookie = SimpleCookie()

        try:
            cookies_string = cookies_string.decode()
        except (AttributeError, UnicodeDecodeError):
            pass

        all_cookies.load(cookies_string)

        return all_cookies

    def _code_auth(self):
        state, location = self.cons.begin("openid", "code", path="http://localhost:8087")
        return self.provider.authorization_endpoint(request=location.split("?")[1])

    def _code_auth2(self):
        state, location = self.cons2.begin("openid", "code", path="http://www.example.org")
        return self.provider.authorization_endpoint(request=location.split("?")[1])

    def test_session_state_in_auth_req_for_session_support(self, session_db_factory):
        provider = Provider(
            SERVER_INFO["issuer"],
            session_db_factory(SERVER_INFO["issuer"]),
            CDB,
            AUTHN_BROKER,
            USERINFO,
            AUTHZ,
            verify_client,
            SYMKEY,
            urlmap=URLMAP,
            keyjar=_keyjar(),
        )

        provider.capabilities.update({"check_session_iframe": "https://op.example.com/check_session"})

        req_args = {
            "scope": ["openid"],
            "redirect_uri": "http://localhost:8087/authz",
            "response_type": ["code"],
            "client_id": "number5",
        }
        areq = AuthorizationRequest(**req_args)
        resp = provider.authorization_endpoint(request=areq.to_urlencoded())
        aresp = self.cons.parse_response(AuthorizationResponse, resp.message, sformat="urlencoded")
        assert "session_state" in aresp

    def _assert_cookies_expired(self, http_headers):
        cookies_string = ";".join([c[1] for c in http_headers if c[0] == "Set-Cookie"])
        all_cookies: SimpleCookie = SimpleCookie()

        all_cookies.load(cookies_string)

        now = datetime.datetime.now(datetime.timezone.utc)
        for c in [self.provider.cookie_name, self.provider.session_cookie_name]:
            dt = datetime.datetime.strptime(all_cookies[c]["expires"], "%a, %d-%b-%Y %H:%M:%S GMT")
            assert dt < now  # make sure the cookies have expired to be cleared

    def _auth_with_id_token(self):
        state, location = self.cons.begin("openid", "id_token", path="http://localhost:8087")
        resp = self.provider.authorization_endpoint(request=location.split("?")[1])
        aresp = self.cons.parse_response(AuthorizationResponse, resp.message, sformat="urlencoded")
        return aresp["id_token"]

    def test_id_token_RS512_sign(self):
        self.provider.capabilities["id_token_signing_alg_values_supported"] = ["RS512"]
        self.provider.build_jwx_def()
        id_token = self._auth_with_id_token()
        assert id_token.jws_header["alg"] == "RS512"

    def test_refresh_token_grant_type_ok(self):
        authreq = AuthorizationRequest(
            state="state",
            redirect_uri="http://example.com/authz",
            client_id=CLIENT_ID,
            response_type="code",
            scope=["openid", "offline_access"],
            prompt="consent",
        )

        _sdb = self.provider.sdb
        sid = _sdb.access_token.key(user="sub", areq=authreq)
        access_grant = _sdb.access_token(sid=sid)
        ae = AuthnEvent("user", "salt")
        _sdb[sid] = {
            "oauth_state": "authz",
            "authn_event": ae.to_json(),
            "authzreq": authreq.to_json(),
            "client_id": CLIENT_ID,
            "code": access_grant,
            "code_used": False,
            "scope": ["openid", "offline_access"],
            "redirect_uri": "http://example.com/authz",
        }
        _sdb.do_sub(sid, "client_salt")
        info = _sdb.upgrade_to_token(access_grant, issue_refresh=True)

        rareq = RefreshAccessTokenRequest(
            grant_type="refresh_token",
            refresh_token=info["refresh_token"],
            client_id=CLIENT_ID,
            client_secret=CLIENT_SECRET,
            scope=["openid"],
        )

        resp = self.provider.refresh_token_grant_type(rareq)
        atr = AccessTokenResponse().deserialize(resp.message, "json")
        assert atr["refresh_token"] is not None
        assert atr["token_type"] == "Bearer"

    def test_refresh_token_grant_type_wrong_token(self):
        rareq = RefreshAccessTokenRequest(
            grant_type="refresh_token",
            refresh_token="some_other_refresh_token",
            client_id=CLIENT_ID,
            client_secret=CLIENT_SECRET,
            scope=["openid"],
        )

        resp = self.provider.refresh_token_grant_type(rareq)
        atr = TokenErrorResponse().deserialize(resp.message, "json")
        assert atr["error"] == "invalid_grant"
        assert atr["error_description"] == "Not a refresh token"

    def test_refresh_token_grant_type_expired(self):
        authreq = AuthorizationRequest(
            state="state",
            redirect_uri="http://example.com/authz",
            client_id=CLIENT_ID,
            response_type="code",
            scope=["openid", "offline_access"],
            prompt="consent",
        )

        _sdb = self.provider.sdb
        sid = _sdb.access_token.key(user="sub", areq=authreq)
        access_grant = _sdb.access_token(sid=sid)
        ae = AuthnEvent("user", "salt")
        _sdb[sid] = {
            "oauth_state": "authz",
            "authn_event": ae.to_json(),
            "authzreq": authreq.to_json(),
            "client_id": CLIENT_ID,
            "code": access_grant,
            "code_used": False,
            "scope": ["openid", "offline_access"],
            "redirect_uri": "http://example.com/authz",
        }
        _sdb.do_sub(sid, "client_salt")
        with freeze_time("2000-01-01"):
            info = _sdb.upgrade_to_token(access_grant, issue_refresh=True)

        rareq = RefreshAccessTokenRequest(
            grant_type="refresh_token",
            refresh_token=info["refresh_token"],
            client_id=CLIENT_ID,
            client_secret=CLIENT_SECRET,
            scope=["openid"],
        )

        resp = self.provider.refresh_token_grant_type(rareq)
        atr = TokenErrorResponse().deserialize(resp.message, "json")
        assert atr["error"] == "invalid_grant"
        assert atr["error_description"] == "Refresh token is expired"

    # --- grants must be bound to the client they were issued to (RFC 6749, sections 4.1.3 and 6) ---

    def _grant_for_a1b2c3(self, **authzreq_extra):
        authreq = AuthorizationRequest(
            state="state",
            redirect_uri="http://localhost:8087/authz",
            client_id="a1b2c3",
            response_type="code",
            scope=["openid", "offline_access"],
            nonce="nonce",
            **authzreq_extra,
        )
        _sdb = self.provider.sdb
        sid = _sdb.access_token.key(user="sub", areq=authreq)
        access_grant = _sdb.access_token(sid=sid)
        _sdb[sid] = {
            "oauth_state": "authz",
            "authn_event": AuthnEvent("user", "salt").to_json(),
            "authzreq": authreq.to_json(),
            "client_id": "a1b2c3",
            "code": access_grant,
            "code_used": False,
            "scope": ["openid", "offline_access"],
            "redirect_uri": "http://localhost:8087/authz",
        }
        _sdb.do_sub(sid, "client_salt")
        return sid, access_grant

    def _code_request(self, code, **kwargs):
        return AccessTokenRequest(
            code=code, redirect_uri="http://localhost:8087/authz", grant_type="authorization_code", **kwargs
        ).to_urlencoded()

    def _refresh_token_for_a1b2c3(self):
        _, access_grant = self._grant_for_a1b2c3()
        return self.provider.sdb.upgrade_to_token(access_grant, issue_refresh=True)["refresh_token"]

    def _no_id_token_key_for_a1b2c3(self):
        self.provider.cdb = copy.deepcopy(self.provider.cdb)
        self.provider.cdb["a1b2c3"]["id_token_signed_response_alg"] = "ES256"  # The provider has no EC key

    def test_token_endpoint_code_id_token_not_signed(self):
        _, access_grant = self._grant_for_a1b2c3()
        self._no_id_token_key_for_a1b2c3()

        resp = self.provider.token_endpoint(request=self._code_request(access_grant), authn=BASIC_A1B2C3)

        assert resp.status_code == 400
        assert json.loads(resp.message)["error_description"] == "Could not sign/encrypt id_token"

    def test_token_endpoint_refresh_id_token_not_signed(self):
        rareq = RefreshAccessTokenRequest(refresh_token=self._refresh_token_for_a1b2c3())
        self._no_id_token_key_for_a1b2c3()

        resp = self.provider.token_endpoint(request=rareq.to_urlencoded(), authn=BASIC_A1B2C3)

        assert resp.status_code == 400
        assert json.loads(resp.message)["error_description"] == "Could not sign/encrypt id_token"

    def test_token_endpoint_code_by_owner(self):
        # Control: the client the code was issued to gets its tokens
        _, access_grant = self._grant_for_a1b2c3()

        resp = self.provider.token_endpoint(request=self._code_request(access_grant), authn=BASIC_A1B2C3)

        assert resp.status_code == 200
        assert "access_token" in json.loads(resp.message)

    def test_token_endpoint_code_issued_to_other_client(self):
        sid, access_grant = self._grant_for_a1b2c3()

        resp = self.provider.token_endpoint(request=self._code_request(access_grant), authn=BASIC_CLIENT0)

        assert resp.status_code == 400
        assert json.loads(resp.message)["error"] == "invalid_grant"
        assert self.provider.sdb[sid]["code_used"] is False

    def test_token_endpoint_code_client_id_must_match_authenticated_client(self):
        # Authenticated as client0 via HTTP Basic, while the body claims to be the code's owner a1b2c3
        sid, access_grant = self._grant_for_a1b2c3()

        resp = self.provider.token_endpoint(
            request=self._code_request(access_grant, client_id="a1b2c3"), authn=BASIC_CLIENT0
        )

        assert resp.status_code == 401
        assert json.loads(resp.message)["error"] == "invalid_client"
        assert self.provider.sdb[sid]["code_used"] is False

    def test_token_endpoint_refresh_token_by_owner(self):
        # Control: the client the refresh token was issued to can use it
        rareq = RefreshAccessTokenRequest(refresh_token=self._refresh_token_for_a1b2c3())

        resp = self.provider.token_endpoint(request=rareq.to_urlencoded(), authn=BASIC_A1B2C3)

        assert resp.status_code == 200
        assert "access_token" in json.loads(resp.message)

    def test_token_endpoint_refresh_token_issued_to_other_client(self):
        rareq = RefreshAccessTokenRequest(refresh_token=self._refresh_token_for_a1b2c3())

        resp = self.provider.token_endpoint(request=rareq.to_urlencoded(), authn=BASIC_CLIENT0)

        assert resp.status_code == 400
        assert json.loads(resp.message)["error"] == "invalid_grant"

    def test_token_endpoint_refresh_client_id_must_match_authenticated_client(self):
        rareq = RefreshAccessTokenRequest(refresh_token=self._refresh_token_for_a1b2c3(), client_id="a1b2c3")

        resp = self.provider.token_endpoint(request=rareq.to_urlencoded(), authn=BASIC_CLIENT0)

        assert resp.status_code == 401
        assert json.loads(resp.message)["error"] == "invalid_client"

    def test_refresh_token_grant_type_issued_to_other_client(self):
        # The grant type handler itself must check the owner, too
        rareq = RefreshAccessTokenRequest(refresh_token=self._refresh_token_for_a1b2c3(), client_id="client0")

        resp = self.provider.refresh_token_grant_type(rareq)

        assert resp.status_code == 400
        assert json.loads(resp.message)["error"] == "invalid_grant"

    # --- PKCE (RFC 7636) ---

    def test_token_endpoint_pkce_correct_verifier(self):
        cv = unreserved(64)
        _, access_grant = self._grant_for_a1b2c3(code_challenge=_s256(cv), code_challenge_method="S256")

        resp = self.provider.token_endpoint(
            request=self._code_request(access_grant, code_verifier=cv), authn=BASIC_A1B2C3
        )

        assert resp.status_code == 200
        body = json.loads(resp.message)
        assert "access_token" in body
        assert "id_token" in body

    @pytest.mark.parametrize("verifier", [None, "wrong", "malformed"])
    def test_token_endpoint_pkce_challenge_without_matching_verifier(self, verifier):
        sid, access_grant = self._grant_for_a1b2c3(code_challenge=_s256(unreserved(64)), code_challenge_method="S256")
        extra = {
            None: {},
            "wrong": {"code_verifier": unreserved(64)},
            "malformed": {"code_verifier": "äöü" * 15},
        }[verifier]

        resp = self.provider.token_endpoint(request=self._code_request(access_grant, **extra), authn=BASIC_A1B2C3)

        assert resp.status_code == 400
        assert json.loads(resp.message)["error"] == "invalid_grant"
        assert self.provider.sdb[sid]["code_used"] is False

    def test_token_endpoint_pkce_verifier_without_challenge(self):
        # RFC 9700, section 2.1.1: PKCE downgrade
        sid, access_grant = self._grant_for_a1b2c3()

        resp = self.provider.token_endpoint(
            request=self._code_request(access_grant, code_verifier=unreserved(64)), authn=BASIC_A1B2C3
        )

        assert resp.status_code == 400
        assert json.loads(resp.message)["error"] == "invalid_grant"
        assert self.provider.sdb[sid]["code_used"] is False

    @pytest.mark.parametrize("method", ["plain", "unknown", "s256"])
    def test_authorization_endpoint_pkce_unsupported_challenge_method(self, method):
        bib = {
            "scope": ["openid"],
            "state": "state",
            "redirect_uri": "http://localhost:8087/authz",
            "response_type": ["code"],
            "client_id": "a1b2c3",
            "code_challenge": _s256(unreserved(64)),
            "code_challenge_method": method,
        }

        resp = self.provider.authorization_endpoint(request=AuthorizationRequest(**bib).to_urlencoded())

        assert resp.status_code == 303
        location = urlparse(resp.message)
        assert location.netloc == "localhost:8087"
        params = parse_qs(location.query)
        assert "code" not in params
        assert params["error"] == ["invalid_request"]
        assert params["state"] == ["state"]

    def test_authorization_endpoint_faulty_request_uri(self):
        bib = {
            "scope": ["openid"],
            "state": "id-6da9ca0cc23959f5f33e8becd9b08cae",
            "redirect_uri": "http://localhost:8087/authz",
            "request_uri": "https://some-non-resolving.hostname.com/request_uri#1234",
            # faulty request_uri
            "response_type": ["code"],
            "client_id": "a1b2c3",
        }

        arq = AuthorizationRequest(**bib)
        resp = self.provider.authorization_endpoint(request=arq.to_urlencoded())
        assert resp.status_code == 400
        msg = json.loads(resp.message)
        assert msg["error"] == "invalid_request_uri"

    def test_encrypt_missing_info(self):
        payload = self.provider.encrypt("payload", {}, "some_client")
        assert payload == "payload"

    def test_encrypt_missing_recuperated(self):
        self.provider.keyjar = KeyStore()  # Empty keyjar, all keys are lost
        with open(os.path.join(BASE_PATH, "jwk_enc.json")) as keyf:
            key = keyf.read()
        info = {
            "id_token_encrypted_response_alg": "A128KW",
            "id_token_encrypted_response_enc": "A128CBC-HS256",
            "client_secret": "some_secret",
            "jwks_uri": "https://example.com/key",
        }
        with responses.RequestsMock() as rsps:
            rsps.add(
                responses.GET,
                "https://example.com/key",
                body=key,
                content_type="application/json",
            )
            payload = self.provider.encrypt("payload", info, "some_client")
        headers = peek(payload)[0]
        assert headers["alg"] == "A128KW"
        assert headers["enc"] == "A128CBC-HS256"
        assert len(_unwrap_with_derived_key(payload, b"some_secret")) == 32

    def test_encrypt_missing_not_recuperated(self):
        self.provider.keyjar = KeyStore()  # Empty keyjar, all keys are lost
        info = {
            "id_token_encrypted_response_alg": "RSA1_5",
            "id_token_encrypted_response_enc": "A128CBC-HS256",
            "client_secret": "some_secret",
        }
        with pytest.raises(KeyNotFound):
            self.provider.encrypt("payload", info, "some_client")

    def test_encrypt_userinfo_missing_recuperated(self):
        self.provider.keyjar = KeyStore()  # Empty keyjar, all keys are lost
        with open(os.path.join(BASE_PATH, "jwk_enc.json")) as keyf:
            key = keyf.read()
        info = {
            "userinfo_encrypted_response_alg": "A128KW",
            "userinfo_encrypted_response_enc": "A128CBC-HS256",
            "client_secret": "some_secret",
            "jwks_uri": "https://example.com/key",
        }
        with responses.RequestsMock() as rsps:
            rsps.add(
                responses.GET,
                "https://example.com/key",
                body=key,
                content_type="application/json",
            )
            payload = self.provider.encrypt("payload", info, "some_client", val_type="userinfo")
        headers = peek(payload)[0]
        assert headers["alg"] == "A128KW"
        assert headers["enc"] == "A128CBC-HS256"
        assert len(_unwrap_with_derived_key(payload, b"some_secret")) == 32

    def test_encrypt_missing_userinfo_not_recuperated(self):
        self.provider.keyjar = KeyStore()  # Empty keyjar, all keys are lost
        info = {
            "userinfo_encrypted_response_alg": "RSA1_5",
            "userinfo_encrypted_response_enc": "A128CBC-HS256",
            "client_secret": "some_secret",
        }
        with pytest.raises(KeyNotFound):
            self.provider.encrypt("payload", info, "some_client", val_type="userinfo")

    def test_recuperate_jwks(self):
        self.provider.keyjar = KeyStore()  # Empty keyjar, all keys are lost
        with open(os.path.join(BASE_PATH, "jwk.json")) as keyf:
            key = keyf.read()
        info = {
            "id_token_encrypted_response_alg": "A128KW",
            "id_token_encrypted_response_enc": "A128CBC-HS256",
            "client_secret": "some_secret",
            "jwks": json.loads(key),
        }
        self.provider.recuperate_keys("some_client", info)
        assert [(key.kid, key.kty) for key in self.provider.keyjar.keys("some_client")] == [
            (None, "oct"),
            ("abc", "RSA"),
        ]

    def test_recuperate_jwks_uri(self):
        self.provider.keyjar = KeyStore()  # Empty keyjar, all keys are lost
        with open(os.path.join(BASE_PATH, "jwk.json")) as keyf:
            key = keyf.read()
        info = {
            "id_token_encrypted_response_alg": "A128KW",
            "id_token_encrypted_response_enc": "A128CBC-HS256",
            "client_secret": "some_secret",
            "jwks_uri": "https://example.com/key",
        }
        with responses.RequestsMock() as rsps:
            rsps.add(
                responses.GET,
                "https://example.com/key",
                body=key,
                content_type="application/json",
            )
            self.provider.recuperate_keys("some_client", info)
            assert [(key.kid, key.kty) for key in self.provider.keyjar.keys("some_client")] == [
                (None, "oct"),
                ("abc", "RSA"),
            ]

    def test_recuperate_none(self):
        self.provider.keyjar = KeyStore()  # Empty keyjar, all keys are lost
        info = {
            "id_token_encrypted_response_alg": "A128KW",
            "id_token_encrypted_response_enc": "A128CBC-HS256",
            "client_secret": "some_secret",
        }
        self.provider.recuperate_keys("some_client", info)
        assert [key.kty for key in self.provider.keyjar.keys("some_client")] == ["oct"]

    @pytest.mark.parametrize("val_type", ["id_token", "userinfo"])
    def test_encrypt_rsa1_5_default(self, val_type):
        self.provider.keyjar.add_keys("some_client", [RSA_KEY])
        info = {
            "{}_encrypted_response_alg".format(val_type): "RSA1_5",
            "{}_encrypted_response_enc".format(val_type): "A128CBC-HS256",
        }
        with pytest.raises(UnsupportedAlgorithm):
            self.provider.encrypt("payload", info, "some_client", val_type=val_type)

    def test_encrypt_rsa1_5_enabled(self, session_db_factory):
        provider = Provider(
            SERVER_INFO["issuer"],
            session_db_factory(SERVER_INFO["issuer"]),
            {},
            None,
            None,
            None,
            None,
            None,
            keyjar=KeyStore(),
            settings=OicProviderSettings(allow_rsa1_5=True),
        )
        provider.keyjar.add_keys("some_client", [ENC_KEY])
        info = {
            "id_token_encrypted_response_alg": "RSA1_5",
            "id_token_encrypted_response_enc": "A128CBC-HS256",
        }
        with pytest.warns(UserWarning, match="RSA1_5"):
            payload = provider.encrypt("payload", info, "some_client")
        assert peek(payload)[0]["alg"] == "RSA1_5"
        with pytest.warns(UserWarning, match="RSA1_5"):
            assert decrypt(payload, [ENC_KEY], allow_rsa1_5=True) == b"payload"

    def test_rsa1_5_not_advertised_by_default(self):
        features = self.provider.provider_features()
        for typ in ["userinfo", "id_token", "request_object"]:
            assert "RSA1_5" not in features["{}_encryption_alg_values_supported".format(typ)]
            assert "RSA-OAEP" in features["{}_encryption_alg_values_supported".format(typ)]

    def test_rsa1_5_advertised_when_enabled(self, session_db_factory):
        provider = Provider(
            SERVER_INFO["issuer"],
            session_db_factory(SERVER_INFO["issuer"]),
            {},
            None,
            None,
            None,
            None,
            None,
            settings=OicProviderSettings(allow_rsa1_5=True),
        )
        features = provider.provider_features()
        for typ in ["userinfo", "id_token", "request_object"]:
            assert "RSA1_5" in features["{}_encryption_alg_values_supported".format(typ)]

    def test_registration_adds_client_secret_key(self):
        req = RegistrationRequest(redirect_uris=["http://example.com/authz"], response_types=["code"])
        resp = self.provider.registration_endpoint(request=req.to_json())
        regresp = RegistrationResponse().deserialize(resp.message, "json")

        keys = self.provider.keyjar.keys(regresp["client_id"])
        expected = key_from_secret(regresp["client_secret"].encode()).to_dict(private=True)
        assert [key.to_dict(private=True) for key in keys] == [expected]

    def _none_request_object_query(self) -> str:
        areq = AuthorizationRequest(
            scope=["openid"],
            state="state0",
            redirect_uri="http://localhost:8087/authz",
            response_type=["code"],
            client_id="number5",
        )
        with pytest.warns(UserWarning, match='"none"'):
            areq["request"] = make_openid_request(areq, request_object_signing_alg="none")
        return areq.to_urlencoded()

    def test_auth_init_none_request_object_registered(self):
        cdb = copy.deepcopy(CDB)
        cdb["number5"]["request_object_signing_alg"] = "none"
        self.provider.cdb = cdb
        info = self.provider.auth_init(self._none_request_object_query())
        assert not isinstance(info, Response)
        assert info["areq"].jws_header["alg"] == "none"

    def test_auth_init_none_request_object_not_registered(self):
        resp = self.provider.auth_init(self._none_request_object_query())
        assert isinstance(resp, Response)
        assert json.loads(resp.message)["error"] == "invalid_request_object"

    def test_get_by(self):
        _sdb = self.provider.sdb

        # First authn
        authreq_1 = AuthorizationRequest(
            state="state",
            redirect_uri="http://example.com/authz",
            client_id=CLIENT_ID,
            response_type="code",
            scope=["openid", "offline_access"],
            prompt="consent",
        )

        sid = _sdb.access_token.key(user="sub", areq=authreq_1)
        access_grant = _sdb.access_token(sid=sid)
        ae = AuthnEvent("user", "salt")
        _sdb[sid] = {
            "oauth_state": "authz",
            "authn_event": ae.to_json(),
            "authzreq": authreq_1.to_json(),
            "client_id": CLIENT_ID,
            "code": access_grant,
            "code_used": False,
            "scope": ["openid", "offline_access"],
            "redirect_uri": "http://example.com/authz",
        }
        _sdb.do_sub(sid, "client_salt")
        _sdb.upgrade_to_token(access_grant, issue_refresh=True)

        # Second authn
        authreq_2 = AuthorizationRequest(
            state="next_state",
            redirect_uri="http://example.com/authz",
            client_id=CLIENT_ID,
            response_type="code",
            scope=["openid", "offline_access"],
        )

        sid_2 = _sdb.access_token.key(user="sub", areq=authreq_2)
        access_grant = _sdb.access_token(sid=sid_2)
        ae = AuthnEvent("user", "salt")
        _sdb[sid_2] = {
            "oauth_state": "authz",
            "authn_event": ae.to_json(),
            "authzreq": authreq_1.to_json(),
            "client_id": "2ndClient",
            "code": access_grant,
            "code_used": False,
            "scope": ["openid", "offline_access"],
            "redirect_uri": "http://example.com/authz",
        }
        _sdb.do_sub(sid_2, "client_salt")
        _sdb.upgrade_to_token(access_grant, issue_refresh=True)

        sub = _sdb[sid_2]["sub"]
        assert self.provider.sdb.get_uid_by_sub(sub) == "user"
        assert self.provider.sdb.get_uid_by_sid(sid_2) == "user"

        assert self.provider.get_by_sub_and_(sub, "client_id", "2ndClient") == sid_2
        assert self.provider.get_by_sub_and_(sub, "client_id", CLIENT_ID) == sid

        # Error cases
        assert self.provider.get_by_sub_and_(sub, "client_id", "unknown") is None
        assert self.provider.get_by_sub_and_("who", "client_id", CLIENT_ID) is None
        assert self.provider.get_by_sub_and_(sub, "foo", "bar") is None

    def test_init_capabilities_via_settings(self, session_db_factory):
        caps = {
            "response_types_supported": ["code"],
            "id_token_signing_alg_values_supported": ["RS256"],
        }
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            provider = Provider(
                SERVER_INFO["issuer"],
                session_db_factory(SERVER_INFO["issuer"]),
                CDB,
                AUTHN_BROKER,
                USERINFO,
                AUTHZ,
                verify_client,
                SYMKEY,
                settings=OicProviderSettings(capabilities=caps),
            )
        assert not [w for w in caught if issubclass(w.category, DeprecationWarning)]
        assert provider.capabilities["response_types_supported"] == ["code"]
        assert provider.jwx_def["signing_alg"]["id_token"] == "RS256"

    def test_init_capabilities_kwarg_deprecated(self, session_db_factory):
        caps = {
            "response_types_supported": ["code"],
            "id_token_signing_alg_values_supported": ["RS256"],
        }
        with pytest.warns(DeprecationWarning, match="capabilities"):
            provider = Provider(
                SERVER_INFO["issuer"],
                session_db_factory(SERVER_INFO["issuer"]),
                CDB,
                AUTHN_BROKER,
                USERINFO,
                AUTHZ,
                verify_client,
                SYMKEY,
                capabilities=caps,
            )
        assert provider.capabilities["response_types_supported"] == ["code"]
        assert isinstance(provider.settings, OicProviderSettings)
        assert provider.settings.capabilities == caps

    def test_init_jwks_uri_forwarded(self, session_db_factory):
        jwks_uri = "https://example.com/custom-jwks.json"
        provider = Provider(
            SERVER_INFO["issuer"],
            session_db_factory(SERVER_INFO["issuer"]),
            CDB,
            AUTHN_BROKER,
            USERINFO,
            AUTHZ,
            verify_client,
            SYMKEY,
            keyjar=_keyjar(),
            jwks_uri=jwks_uri,
            baseurl=SERVER_INFO["issuer"],
        )
        assert provider.jwks_uri == jwks_uri
        info = provider.create_providerinfo().to_dict()
        assert info["jwks_uri"] == jwks_uri
