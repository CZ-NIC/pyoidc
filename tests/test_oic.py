import base64
import hashlib
import json
import os
import time
from collections import Counter
from typing import Any
from urllib.parse import parse_qs, urlencode, urlparse

import pytest
import responses
from requests import Response

from oic.exception import CommunicationError, RegistrationError
from oic.jose import (
    BadSignature,
    Key,
    KeyNotFound,
    UnsupportedAlgorithm,
    key_from_jwk,
    key_from_pem,
    key_from_secret,
    keys_to_jwks,
    left_hash,
    peek,
)
from oic.oauth2.exception import OtherError
from oic.oauth2.message import SINGLE_OPTIONAL_STRING, Message, MessageTuple, WrongEncryptionAlgorithm
from oic.oic import DEF_SIGN_ALG, Client, Grant, Server, Token, scope2claims
from oic.oic.message import (
    SCOPE2CLAIMS,
    AccessTokenRequest,
    AccessTokenResponse,
    AuthorizationRequest,
    AuthorizationResponse,
    CheckSessionRequest,
    Claims,
    ClaimsRequest,
    EndSessionRequest,
    IdToken,
    OIDCMessageFactory,
    OpenIDRequest,
    OpenIDSchema,
    ProviderConfigurationResponse,
    RefreshAccessTokenRequest,
    RefreshSessionRequest,
    RegistrationRequest,
    RegistrationResponse,
    UserInfoRequest,
)
from oic.utils.authn.client import CLIENT_AUTHN_METHOD
from oic.utils.keystore import KeyStore
from oic.utils.time_util import utc_time_sans_frac

__author__ = "rohe0002"

SYM_KEY = key_from_jwk({**key_from_secret(b"abcdefghijklmnop").to_dict(private=True), "use": "sig", "alg": "HS256"})

BASE_PATH = os.path.abspath(os.path.join(os.path.dirname(__file__), "data/keys"))


def _load_key(filename: str, **members: Any) -> Key:
    with open(os.path.join(BASE_PATH, filename), "rb") as f:
        return key_from_jwk({**key_from_pem(f.read()).to_dict(private=True), **members})


RSA_KEY = _load_key("rsa.key", use="sig")
PROVIDER_KEY = _load_key("cert.key", kid="provider")

ISSUER = "https://provider.example.com"
JWKS_URI = "https://provider.example.com/jwks"


def _keyjar() -> KeyStore:
    keyjar = KeyStore()
    keyjar.add_keys("", [RSA_KEY, SYM_KEY])
    keyjar.add_keys("client_1", [RSA_KEY, SYM_KEY])
    return keyjar


CLIENT_ID = "client_1"
IDTOKEN = IdToken(
    iss="http://oic.example.org/",
    sub="sub",
    aud=CLIENT_ID,
    exp=utc_time_sans_frac() + 86400,
    nonce="N0nce",
    iat=time.time(),
)


def _eq(l1, l2):
    return set(l1) == set(l2)


# ----------------- CLIENT --------------------


class TestClient:
    @pytest.fixture(autouse=True)
    def create_client(self):
        self.redirect_uri = "https://example.com/redirect"
        self.client = Client(CLIENT_ID, client_authn_method=CLIENT_AUTHN_METHOD)
        self.client.redirect_uris = [self.redirect_uri]
        self.client.authorization_endpoint = "https://example.com/authorization"
        self.client.token_endpoint = "https://example.com/token"
        self.client.userinfo_endpoint = "https://example.com/userinfo"  # type: ignore
        self.client.check_session_endpoint = (  # type: ignore
            "https://example.com/check_session"
        )
        self.client.client_secret = "abcdefghijklmnop"
        self.client.keyjar.add_keys("", [RSA_KEY])
        self.client.behaviour = {"request_object_signing_alg": DEF_SIGN_ALG["openid_request_object"]}

    def test_construct_authz_req_with_request_object(self, tmpdir):
        path = tmpdir.strpath
        request_uri_args = {"local_dir": path, "base_path": "http://example.com/"}
        areq = self.client.construct_AuthorizationRequest(request_method="file", **request_uri_args)
        p = urlparse(areq["request_uri"])
        local_path = os.path.join(path, p.path.lstrip("/"))
        with open(local_path) as f:
            data = f.read()
        _, payload = peek(data)
        assert payload

        assert payload["redirect_uri"] == "https://example.com/redirect"
        assert payload["client_id"] == CLIENT_ID
        assert "nonce" in payload

        os.remove(local_path)

    def test_construct_authz_req_nonce_for_token(self):
        assert "nonce" in self.client.construct_AuthorizationRequest(response_type="token")
        assert "nonce" in self.client.construct_AuthorizationRequest(response_type="id_token")
        assert "nonce" in self.client.construct_AuthorizationRequest(response_type="token id_token")

    def test_do_authorization_request(self):
        args = {"response_type": ["code"], "scope": "openid"}

        location = "https://example.com/redirect?code=code&state=state0"
        with responses.RequestsMock() as rsps:
            rsps.add(
                responses.GET,
                "https://example.com/authorization",
                status=302,
                headers={"location": location},
            )
            result = self.client.do_authorization_request(state="state0", request_args=args)
        _loc = result.headers["location"]
        _, query = _loc.split("?")

        self.client.parse_response(AuthorizationResponse, info=_loc, sformat="urlencoded")

    def test_access_token_request(self):
        args = {"response_type": ["code"], "scope": ["openid"]}
        location = "https://example.com/redirect?code=code&state=state0"
        with responses.RequestsMock() as rsps:
            rsps.add(
                responses.GET,
                "https://example.com/authorization",
                status=302,
                headers={"location": location},
            )
            rsps.add(
                responses.POST,
                "https://example.com/token",
                content_type="application/json",
                json={
                    "token_type": "Bearer",
                    "access_token": "token",
                    "scope": "openid",
                    "state": "state0",
                },
            )
            r = self.client.do_authorization_request(state="state0", request_args=args)
            self.client.parse_response(AuthorizationResponse, r.headers["location"], sformat="urlencoded")

            resp = self.client.do_access_token_request(scope="openid", state="state0")
        assert isinstance(resp, AccessTokenResponse)
        assert _eq(resp.keys(), ["token_type", "state", "access_token", "scope"])

    def test_access_token_request_with_custom_response_class(self):
        # AccessTokenResponse wrapper class
        class AccessTokenResponseWrapper(AccessTokenResponse):
            c_param = AccessTokenResponse.c_param.copy()
            c_param.update({"raw_id_token": SINGLE_OPTIONAL_STRING})

            def __init__(self, **kwargs):
                super().__init__(**kwargs)
                self["raw_id_token"] = None

            def verify(self, **kwargs):
                if "id_token" in self:
                    self["raw_id_token"] = self["id_token"]
                return super().verify(**kwargs)

        args = {"response_type": ["code"], "scope": ["openid"]}

        class CustomMessageFactory(OIDCMessageFactory):
            token_endpoint = MessageTuple(AccessTokenRequest, AccessTokenResponseWrapper)

        # Change message_factory
        self.client.message_factory = CustomMessageFactory

        location = "https://example.com/redirect?code=code&state=state0"
        with responses.RequestsMock() as rsps:
            rsps.add(
                responses.GET,
                "https://example.com/authorization",
                status=302,
                headers={"location": location},
            )
            rsps.add(
                responses.POST,
                "https://example.com/token",
                content_type="application/json",
                json={
                    "token_type": "Bearer",
                    "access_token": "token",
                    "scope": "openid",
                    "state": "state0",
                    "raw_id_token": "token",
                },
            )

            r = self.client.do_authorization_request(state="state0", request_args=args)

            self.client.parse_response(AuthorizationResponse, r.headers["location"], sformat="urlencoded")

            resp = self.client.do_access_token_request(scope="openid", state="state0")

        assert isinstance(resp, AccessTokenResponse)
        assert isinstance(resp, AccessTokenResponseWrapper)
        assert _eq(
            resp.keys(),
            ["token_type", "state", "access_token", "scope", "raw_id_token"],
        )
        assert len(self.client.grant["state0"].tokens) == 1

    def test_do_user_info_request(self):
        resp = AuthorizationResponse(code="code", state="state")
        grant = Grant(10)  # expired grant
        grant.add_code(resp)
        resp2 = AccessTokenResponse(refresh_token="refresh_with_me", access_token="access", token_type="Bearer")
        token = Token(resp2)
        grant.tokens.append(token)
        self.client.grant["state0"] = grant
        with responses.RequestsMock() as rsps:
            rsps.add(
                responses.POST,
                "https://example.com/userinfo",
                content_type="application/json",
                json={
                    "name": "Melody Gardot",
                    "email": "some@example.com",
                    "verified": False,
                    "nickname": "Melody",
                    "sub": "some sub",
                },
            )

            resp3 = self.client.do_user_info_request(state="state0")
        assert isinstance(resp3, OpenIDSchema)
        assert _eq(resp3.keys(), ["name", "email", "verified", "nickname", "sub"])
        assert resp3["name"] == "Melody Gardot"

    def test_do_user_info_request_http_errors(self):
        resp = AuthorizationResponse(code="code", state="state")
        grant = Grant(10)  # expired grant
        grant.add_code(resp)
        resp2 = AccessTokenResponse(refresh_token="refresh_with_me", access_token="access", token_type="Bearer")
        token = Token(resp2)
        grant.tokens.append(token)
        self.client.grant["state0"] = grant
        with responses.RequestsMock() as rsps:
            rsps.add(
                responses.POST,
                "https://example.com/userinfo",
                status=405,
                headers={"Allow": "GET"},
            )
            with pytest.raises(CommunicationError) as excp:
                self.client.do_user_info_request(state="state0")
            assert excp.value.args[0] == "Server responded with HTTP Error Code 405"
            assert excp.value.args[1] == ["GET"]

    def test_do_access_token_refresh(self):
        args = {
            "response_type": ["code"],
            "scope": ["openid", "offline_access"],
            "prompt": ["consent"],
        }
        location = "https://example.com/redirect?code=code&state=state0"
        with responses.RequestsMock() as rsps:
            rsps.add(
                responses.GET,
                "https://example.com/authorization",
                status=302,
                headers={"location": location},
            )
            rsps.add(
                responses.POST,
                "https://example.com/token",
                content_type="application/json",
                json={
                    "state": "state0",
                    "access_token": "my_token",
                    "token_type": "bearer",
                    "refresh_token": "my_refresh",
                    "scope": "openid offline_access",
                },
            )
            rsps.add(
                responses.POST,
                "https://example.com/token",
                content_type="application/json",
                json={
                    "state": "state0",
                    "access_token": "my_token",
                    "token_type": "bearer",
                    "refresh_token": "my_refresh",
                    "scope": "openid offline_access",
                },
            )
            r = self.client.do_authorization_request(state="state0", request_args=args)
            self.client.parse_response(AuthorizationResponse, r.headers["location"], sformat="urlencoded")
            self.client.do_access_token_request(scope="openid offline_access", state="state0")

            resp = self.client.do_access_token_refresh(scope="openid offline_access", state="state0")
        assert len(self.client.grant["state0"].tokens) == 1
        assert isinstance(resp, AccessTokenResponse)
        assert _eq(
            resp.keys(),
            ["token_type", "access_token", "refresh_token", "scope", "state"],
        )

    def test_client_id(self):
        resp = AuthorizationResponse(code="code", state="stateX").to_urlencoded()
        self.client.parse_response(AuthorizationResponse, resp, sformat="urlencoded")
        args = {
            "code": "code",
            "redirect_uri": self.client.redirect_uris[0],
            "client_id": self.client.client_id,
        }

        url, query, ht_args, cis = self.client.request_info(
            AccessTokenRequest,
            method="POST",
            request_args=args,
            state="stateX",
            authn_method="client_secret_basic",
            grant_type="authorization_code",
        )

        assert "client_id" not in cis

        args = {"code": "code", "redirect_uri": self.client.redirect_uris[0]}

        url, query, ht_args, cis = self.client.request_info(
            AccessTokenRequest,
            method="POST",
            request_args=args,
            state="stateX",
            authn_method="client_secret_basic",
            grant_type="authorization_code",
        )

        assert "client_id" not in cis

    def test_do_check_session_request(self):
        # RSA signing
        alg = "RS256"
        _sign_key = self.client.keyjar.keys("")
        args = {"id_token": IDTOKEN.to_jwt(key=_sign_key, algorithm=alg)}
        with responses.RequestsMock() as rsps:
            rsps.add(
                responses.GET,
                "https://example.com/check_session",
                content_type="application/json",
                body=IDTOKEN.to_json(),
            )
            resp = self.client.do_check_session_request(request_args=args)
            parsed = parse_qs(str(urlparse(rsps.calls[0].request.url).query))
            assert parsed["id_token"] is not None

        assert isinstance(resp, IdToken)
        assert _eq(resp.keys(), ["nonce", "sub", "aud", "iss", "exp", "iat"])

    def test_do_end_session_request(self):
        self.client.redirect_uris = ["https://www.example.com/authz"]
        self.client.client_id = "a1b2c3"
        self.client.end_session_endpoint = (  # type: ignore
            "https://example.org/end_session"
        )

        # RSA signing
        alg = "RS256"
        _sign_key = self.client.keyjar.keys("")
        id_token_jwt = IDTOKEN.to_jwt(key=_sign_key, algorithm=alg)
        args = {
            "id_token_hint": id_token_jwt,
            "post_logout_redirect_uri": "http://example.com/end",
        }

        with responses.RequestsMock() as rsps:
            rsps.add(
                responses.GET,
                "https://example.org/end_session",
                status=302,
                headers={"location": ""},
            )
            resp = self.client.do_end_session_request(request_args=args)
            parsed = parse_qs(urlparse(resp.request.url).query)
            assert parsed["post_logout_redirect_uri"] == ["http://example.com/end"]
            assert parsed["id_token_hint"] == [id_token_jwt]

    def test_do_registration_request(self):
        self.client.registration_endpoint = (  # type: ignore
            "https://example.com/registration"
        )

        args = {
            "operation": "register",
            "application_type": "web",
            "application_name": "my service",
            "redirect_uri": "https://example.com/authz",
        }
        with responses.RequestsMock() as rsps:
            rsps.add(
                responses.POST,
                "https://example.com/registration",
                json={
                    "client_secret": "some_secret",
                    "client_id": "some_id",
                    "redirect_uris": ["https://example.com/authz"],
                    "application_type": "web",
                    "client_secret_expires_at": 123456,
                    "application_name": "my service",
                    "registration_client_uri": "https://example.com/registration/client1",
                    "registration_access_token": "token",
                    "response_types": ["code"],
                },
            )
            resp = self.client.do_registration_request(request_args=args)
        assert _eq(
            resp.keys(),
            [
                "redirect_uris",
                "application_type",
                "registration_client_uri",
                "client_secret_expires_at",
                "registration_access_token",
                "client_id",
                "application_name",
                "client_secret",
                "response_types",
            ],
        )

    def test_do_registration_response_missing_attribute(self):
        # this is lacking the required "redirect_uris" claim in the registration response
        msg = {
            "client_id": "s6BhdRkqt3",
            "client_secret": "ZJYCqe3GGRvdrudKyZS0XhGv_Z45DuKhCUk0gBR1vZk",
            "token_endpoint_auth_method": "client_secret_basic",
        }
        r = Response()
        r.status_code = 201
        r._content = str.encode(json.dumps(msg))  # type: ignore

        with pytest.raises(RegistrationError) as ex:
            self.client.handle_registration_info(response=r)
            assert "Missing required attribute 'redirect_uris'" in str(ex.value)

    def test_do_user_info_request_with_access_token_refresh(self):
        args = {
            "response_type": ["code"],
            "scope": ["openid offline_access"],
            "prompt": "consent",
        }
        location = "https://example.com/redirect?code=code&state=state0"
        with responses.RequestsMock() as rsps:
            rsps.add(
                responses.GET,
                "https://example.com/authorization",
                status=302,
                headers={"location": location},
            )
            rsps.add(
                responses.POST,
                "https://example.com/token",
                content_type="application/json",
                json={
                    "state": "state0",
                    "access_token": "my_token",
                    "token_type": "bearer",
                },
            )
            rsps.add(
                responses.POST,
                "https://example.com/userinfo",
                content_type="application/json",
                json={
                    "name": "Melody Gardot",
                    "sub": "some_sub",
                    "email": "melody@example.com",
                    "nickname": "gardot",
                    "verified": True,
                },
            )
            r = self.client.do_authorization_request(state="state0", request_args=args)
            self.client.parse_response(AuthorizationResponse, r.headers["location"], sformat="urlencoded")
            self.client.do_access_token_request(scope="openid offline_access", state="state0")

            token = self.client.get_token(state="state0", scope="openid offline_access")
            token.token_expiration_time = utc_time_sans_frac() - 86400

            resp = self.client.do_user_info_request(state="state0")
        assert isinstance(resp, OpenIDSchema)
        assert _eq(resp.keys(), ["name", "email", "verified", "nickname", "sub"])
        assert resp["name"] == "Melody Gardot"

    def test_openid_request_with_claims_request(self):
        claims = {
            "name": {"essential": True},
            "nickname": None,
            "email": {"essential": True},
            "verified": {"essential": True},
            "picture": None,
        }

        areq = self.client.construct_AuthorizationRequest(
            request_args={
                "scope": "openid",
                "response_type": ["code"],
                "claims": ClaimsRequest(
                    userinfo=Claims(**claims),
                    id_token=Claims(auth_time=None, acr={"values": ["2"]}),
                ),
                "max_age": 86400,
            },
            request_param="request",
        )

        assert "request" in areq

    def test_openid_request_with_id_token_claims_request(self):
        areq = self.client.construct_AuthorizationRequest(
            request_args={
                "scope": "openid",
                "response_type": ["code"],
                "claims": {"id_token": {"sub": {"value": "248289761001"}}},
            },
            request_param="request",
        )

        jwtreq = OpenIDRequest().deserialize(areq["request"], "jwt", keyjar=self.client.keyjar)
        assert _eq(
            jwtreq.keys(),
            ["claims", "redirect_uri", "response_type", "client_id", "scope"],
        )

    def test_construct_UserInfoRequest_with_req_args(self):
        uir = self.client.construct_UserInfoRequest(request_args={"access_token": "access_token"})
        assert uir["access_token"] == "access_token"

    def test_construct_UserInfoRequest_2_with_token(self):
        self.client.grant["foo"] = Grant()
        self.client.grant["foo"].grant_expiration_time = int(time.time() + 60)
        self.client.grant["foo"].code = "access_code"

        resp = AccessTokenResponse(
            refresh_token="refresh_with_me",
            access_token="access",
            id_token="IDTOKEN",
            scope=["openid"],
        )

        self.client.grant["foo"].tokens.append(Token(resp))
        uir = self.client.construct_UserInfoRequest(state="foo", scope=["openid"])
        assert uir["access_token"] == "access"

    def test_construct_CheckSessionRequest_with_req_args(self):
        csr = self.client.construct_CheckSessionRequest(request_args={"id_token": "id_token"})
        assert csr["id_token"] == "id_token"

    def test_construct_CheckSessionRequest_2(self):
        self.client.grant["foo"] = Grant()
        self.client.grant["foo"].grant_expiration_time = int(time.time() + 60)
        self.client.grant["foo"].code = "access_code"

        # Need a proper ID Token
        self.client.keyjar.add_keys(IDTOKEN["iss"], [SYM_KEY])
        _sig_key = self.client.keyjar.keys(IDTOKEN["iss"])
        _signed_jwt = IDTOKEN.to_jwt(_sig_key, algorithm="HS256")

        resp = AccessTokenResponse(
            id_token=_signed_jwt,
            access_token="access",
            scope=["openid"],
            token_type="bearer",
        )

        assert resp.verify(keyjar=self.client.keyjar)

        self.client.grant["foo"].tokens.append(Token(resp))

        csr = self.client.construct_CheckSessionRequest(state="foo", scope=["openid"])
        assert csr["id_token"] == _signed_jwt

    def test_construct_RegistrationRequest(self):
        request_args = {
            "type": "client_associate",
            "client_id": CLIENT_ID,
            "contacts": ["foo@example.com"],
            "application_type": "web",
            "application_name": "EXAMPLE OIC service",
        }

        crr = self.client.construct_RegistrationRequest(request_args=request_args)
        assert _eq(
            crr.keys(),
            [
                "application_name",
                "application_type",
                "type",
                "client_id",
                "contacts",
                "redirect_uris",
                "response_types",
            ],
        )

    def test_construct_EndSessionRequest_kwargs_state(self):
        self.client.grant["foo"] = Grant()
        self.client.grant["foo"].grant_expiration_time = int(time.time() + 60)
        self.client.grant["foo"].code = "access_code"

        # Need a proper ID Token
        self.client.keyjar.add_keys(IDTOKEN["iss"], [SYM_KEY])
        _sig_key = self.client.keyjar.keys(IDTOKEN["iss"])
        _signed_jwt = IDTOKEN.to_jwt(_sig_key, algorithm="HS256")

        resp = AccessTokenResponse(
            id_token=_signed_jwt,
            access_token="access",
            scope=["openid"],
            token_type="bearer",
        )

        assert resp.verify(keyjar=self.client.keyjar)

        self.client.grant["foo"].tokens.append(Token(resp))

        # state only in kwargs
        args = {"post_logout_redirect_uri": "http://example.com/end"}
        esr = self.client.construct_EndSessionRequest(state="foo", request_args=args)
        assert _eq(esr.keys(), ["id_token_hint", "post_logout_redirect_uri"])

    def test_construct_EndSessionRequest_reqargs_state(self):
        self.client.grant["foo"] = Grant()
        self.client.grant["foo"].grant_expiration_time = int(time.time()) + 60
        self.client.grant["foo"].code = "access_code"

        # Need a proper ID Token
        self.client.keyjar.add_keys(IDTOKEN["iss"], [SYM_KEY])
        _sig_key = self.client.keyjar.keys(IDTOKEN["iss"])
        _signed_jwt = IDTOKEN.to_jwt(_sig_key, algorithm="HS256")

        resp = AccessTokenResponse(
            id_token=_signed_jwt,
            access_token="access",
            scope=["openid"],
            token_type="bearer",
        )

        # Need to do this to get things in place
        assert resp.verify(keyjar=self.client.keyjar)

        self.client.grant["foo"].tokens.append(Token(resp))

        # state only in request_args
        args = {"post_logout_redirect_uri": "http://example.com/end", "state": "foo"}
        esr = self.client.construct_EndSessionRequest(request_args=args)
        assert _eq(esr.keys(), ["id_token_hint", "state", "post_logout_redirect_uri"])

    def test_construct_EndSessionRequest_kwargs_and_reqargs_state(self):
        self.client.grant["foo"] = Grant()
        self.client.grant["foo"].grant_expiration_time = int(time.time()) + 60
        self.client.grant["foo"].code = "access_code"

        # Need a proper ID Token
        self.client.keyjar.add_keys(IDTOKEN["iss"], [SYM_KEY])
        _sig_key = self.client.keyjar.keys(IDTOKEN["iss"])
        _signed_jwt = IDTOKEN.to_jwt(_sig_key, algorithm="HS256")

        resp = AccessTokenResponse(
            id_token=_signed_jwt,
            access_token="access",
            scope=["openid"],
            token_type="bearer",
        )

        assert resp.verify(keyjar=self.client.keyjar)

        self.client.grant["foo"].tokens.append(Token(resp))

        # state both in request_args and kwargs
        args = {
            "post_logout_redirect_uri": "http://example.com/end",
            "state": "req_args_state",
        }
        esr = self.client.construct_EndSessionRequest(state="foo", request_args=args)
        assert _eq(esr.keys(), ["id_token_hint", "state", "post_logout_redirect_uri"])
        assert esr["state"] == "req_args_state"

    def test_construct_EndSessionRequest_with_id_token_hint_and_post_logout_redirect_uri(
        self,
    ):
        """Should construct end session request using id_token_hint and post_logout_redirect_uri."""
        self.client.keyjar.add_keys(IDTOKEN["iss"], [SYM_KEY])
        _sig_key = self.client.keyjar.keys(IDTOKEN["iss"])
        _signed_jwt = IDTOKEN.to_jwt(_sig_key, algorithm="HS256")

        args = {
            "post_logout_redirect_uri": "http://example.com/end",
            "id_token_hint": _signed_jwt,
        }
        esr = self.client.construct_EndSessionRequest(request_args=args)
        assert _eq(esr.keys(), ["id_token_hint", "post_logout_redirect_uri"])

    def test_construct_OpenIDRequest(self):
        request_args = {"response_type": "code id_token", "state": "af0ifjsldkj"}

        areq = self.client.construct_AuthorizationRequest(request_args=request_args)
        assert _eq(
            areq.keys(),
            ["nonce", "state", "redirect_uri", "response_type", "client_id", "scope"],
        )

    def test_userinfo_request(self):
        aresp = AuthorizationResponse(code="code", state="state000")
        tresp = AccessTokenResponse(
            access_token="access_token",
            token_type="Bearer",
            expires_in=600,
            refresh_token="refresh",
            scope=["openid"],
        )

        self.client.parse_response(
            AuthorizationResponse,
            aresp.to_urlencoded(),
            sformat="urlencoded",
            state="state0",
        )
        self.client.parse_response(AccessTokenResponse, tresp.to_json(), state="state0")

        path, body, method, h_args = self.client.user_info_request(state="state0")
        assert path == "https://example.com/userinfo"
        assert method == "GET"
        assert body is None
        assert h_args == {"headers": {"Authorization": "Bearer access_token"}}

    def test_userinfo_request_post(self):
        aresp = AuthorizationResponse(code="code", state="state000")
        tresp = AccessTokenResponse(
            access_token="access_token",
            token_type="bearer",
            expires_in=600,
            refresh_token="refresh",
            scope=["openid"],
        )

        self.client.parse_response(
            AuthorizationResponse,
            aresp.to_urlencoded(),
            sformat="urlencoded",
            state="state0",
        )
        self.client.parse_response(AccessTokenResponse, tresp.to_json(), state="state0")

        path, body, method, h_args = self.client.user_info_request(method="POST", state="state0")

        assert path == "https://example.com/userinfo"
        assert method == "POST"
        assert body == "access_token=access_token"
        assert h_args == {"headers": {"Content-Type": "application/x-www-form-urlencoded"}}

    def test_sign_enc_request(self):
        self.client.keyjar.add_keys("test_provider", [_load_key("cert.key", use="enc")])

        request_args = {
            "redirect_uri": self.redirect_uri,
            "client_id": self.client.client_id,
            "scope": "openid",
            "response_type": "code",
        }

        kwargs = {
            "request_object_signing_alg": "none",
            "request_object_encryption_alg": "RSA-OAEP",
            "request_object_encryption_enc": "A128CBC-HS256",
            "request_method": "parameter",
            "target": "test_provider",
        }

        areq = self.client.construct_AuthorizationRequest(request_args=request_args, **kwargs)

        assert peek(areq["request"])[0] == {"alg": "RSA-OAEP", "enc": "A128CBC-HS256"}

    def _request_object(self, **kwargs: Any) -> str:
        request_args = {
            "redirect_uri": self.redirect_uri,
            "client_id": self.client.client_id,
            "scope": "openid",
            "response_type": "code",
        }
        areq = self.client.construct_AuthorizationRequest(
            request_args=request_args, request_method="parameter", **kwargs
        )
        return areq["request"]

    def _add_two_signing_keys(self) -> None:
        self.client.keyjar.add_keys(
            "", [_load_key("cert.key", use="sig", kid="first"), _load_key("cert.key", use="sig", kid="second")]
        )

    def test_request_object_sig_kid(self):
        self._add_two_signing_keys()
        token = self._request_object(request_object_signing_alg="RS256", sig_kid="second")
        assert peek(token)[0]["kid"] == "second"

    def test_request_object_client_kid(self):
        self._add_two_signing_keys()
        self.client.kid["sig"]["RSA"] = "second"
        token = self._request_object(request_object_signing_alg="RS256")
        assert peek(token)[0]["kid"] == "second"

    def test_request_object_enc_kid(self):
        self.client.keyjar.add_keys(
            "test_provider",
            [_load_key("cert.key", use="enc", kid="enc1"), _load_key("cert.key", use="enc", kid="enc2")],
        )
        token = self._request_object(
            request_object_signing_alg="none",
            request_object_encryption_alg="RSA-OAEP",
            request_object_encryption_enc="A128CBC-HS256",
            target="test_provider",
            enc_kid="enc2",
        )
        assert peek(token)[0]["kid"] == "enc2"

    def test_sign_enc_request_no_encryption_key(self):
        with pytest.raises(KeyNotFound):
            self._request_object(
                request_object_signing_alg="none",
                request_object_encryption_alg="RSA-OAEP",
                request_object_encryption_enc="A128CBC-HS256",
                target="test_provider",
            )

    def test_sign_enc_request_rsa1_5_not_allowed(self):
        self.client.keyjar.add_keys("test_provider", [_load_key("cert.key", use="enc")])
        kwargs = {
            "request_object_signing_alg": "none",
            "request_object_encryption_alg": "RSA1_5",
            "request_object_encryption_enc": "A128CBC-HS256",
            "request_method": "parameter",
            "target": "test_provider",
        }

        with pytest.raises(UnsupportedAlgorithm):
            self.client.construct_AuthorizationRequest(
                request_args={"redirect_uri": self.redirect_uri, "scope": "openid", "response_type": "code"}, **kwargs
            )

    def _id_token(self, **claims: Any) -> IdToken:
        _now = utc_time_sans_frac()
        return IdToken(iss=ISSUER, sub="sub", aud=CLIENT_ID, exp=_now + 3600, iat=_now, **claims)

    def _do_access_token_request(self, id_token: str) -> AccessTokenResponse:
        self.client.provider_info = ProviderConfigurationResponse(issuer=ISSUER)
        self.client.keyjar.load_provider_keys(ISSUER, {"jwks_uri": JWKS_URI})
        self.client.grant["state0"] = Grant()
        self.client.grant["state0"].grant_expiration_time = int(time.time() + 60)
        self.client.grant["state0"].code = "code"
        with responses.RequestsMock(assert_all_requests_are_fired=False) as rsps:
            rsps.add(responses.GET, JWKS_URI, json=keys_to_jwks([PROVIDER_KEY]))
            rsps.add(
                responses.POST,
                "https://example.com/token",
                json={"token_type": "Bearer", "access_token": "token", "state": "state0", "id_token": id_token},
            )
            return self.client.do_access_token_request(state="state0")

    def test_id_token_rs256_from_jwks_uri(self):
        resp = self._do_access_token_request(self._id_token().to_jwt([PROVIDER_KEY], "RS256"))

        assert resp["id_token"]["sub"] == "sub"
        assert resp["id_token"].jws_header["alg"] == "RS256"

    def test_id_token_hs256_client_secret(self):
        resp = self._do_access_token_request(self._id_token().to_jwt([key_from_secret(b"abcdefghijklmnop")], "HS256"))

        assert resp["id_token"].jws_header["alg"] == "HS256"

    def _do_access_token_refresh(self, id_token: str) -> AccessTokenResponse:
        self.client.provider_info = ProviderConfigurationResponse(issuer=ISSUER)
        self.client.keyjar.add_keys(ISSUER, [PROVIDER_KEY])
        self.client.grant["state0"] = Grant()
        self.client.grant["state0"].tokens.append(
            Token(AccessTokenResponse(access_token="token", token_type="Bearer", refresh_token="refresh"))
        )
        with responses.RequestsMock() as rsps:
            rsps.add(
                responses.POST,
                "https://example.com/token",
                json={"token_type": "Bearer", "access_token": "token2", "state": "state0", "id_token": id_token},
            )
            return self.client.do_access_token_refresh(state="state0")

    def test_id_token_none_from_token_endpoint_registered(self):
        self.client.registration_response = RegistrationResponse(id_token_signed_response_alg="none")
        resp = self._do_access_token_request(self._id_token().to_jwt(algorithm="none", allow_none=True))

        assert resp["id_token"].jws_header["alg"] == "none"

    def test_id_token_none_from_token_endpoint_registered_behaviour(self):
        self.client.behaviour = {"id_token_signed_response_alg": "none"}
        resp = self._do_access_token_request(self._id_token().to_jwt(algorithm="none", allow_none=True))

        assert resp["id_token"].jws_header["alg"] == "none"

    def test_id_token_none_from_token_endpoint_not_registered(self):
        with pytest.raises(UnsupportedAlgorithm):
            self._do_access_token_request(self._id_token().to_jwt(algorithm="none", allow_none=True))

    def test_id_token_none_from_refresh_registered(self):
        self.client.registration_response = RegistrationResponse(id_token_signed_response_alg="none")
        resp = self._do_access_token_refresh(self._id_token().to_jwt(algorithm="none", allow_none=True))

        assert resp["id_token"].jws_header["alg"] == "none"

    def test_id_token_none_from_refresh_not_registered(self):
        with pytest.raises(UnsupportedAlgorithm):
            self._do_access_token_refresh(self._id_token().to_jwt(algorithm="none", allow_none=True))

    def test_id_token_none_rejected_in_authorization_response(self):
        self.client.provider_info = ProviderConfigurationResponse(issuer=ISSUER)
        self.client.keyjar.add_keys(ISSUER, [PROVIDER_KEY])
        id_token = self._id_token().to_jwt(algorithm="none", allow_none=True)
        info = urlencode({"id_token": id_token, "access_token": "token", "token_type": "Bearer", "state": "state0"})

        with pytest.raises(UnsupportedAlgorithm):
            self.client.parse_response(AuthorizationResponse, info=info, sformat="urlencoded")

    def _do_user_info_request(self, token: str) -> OpenIDSchema:
        self.client.provider_info = ProviderConfigurationResponse(issuer=ISSUER)
        with responses.RequestsMock() as rsps:
            rsps.add(responses.POST, "https://example.com/userinfo", content_type="application/jwt", body=token)
            return self.client.do_user_info_request(token="access")

    def _register_userinfo_encryption(self, alg: str) -> Key:
        self.client.registration_response = RegistrationResponse(
            userinfo_encrypted_response_alg=alg, userinfo_encrypted_response_enc="A128CBC-HS256"
        )
        enc_key = _load_key("cert.key", use="enc")
        self.client.keyjar.add_keys("", [enc_key])
        return key_from_jwk(enc_key.to_dict())

    def test_do_user_info_request_encrypted(self):
        public_key = self._register_userinfo_encryption("RSA-OAEP")
        token = OpenIDSchema(sub="sub").to_jwe([public_key], "A128CBC-HS256", "RSA-OAEP")

        resp = self._do_user_info_request(token)

        assert resp["sub"] == "sub"
        assert resp.jwe_header == {"alg": "RSA-OAEP", "enc": "A128CBC-HS256"}

    def test_do_user_info_request_encrypted_client_secret(self):
        self.client.client_secret = "some_secret"
        self.client.registration_response = RegistrationResponse(
            userinfo_encrypted_response_alg="A128KW", userinfo_encrypted_response_enc="A128CBC-HS256"
        )
        derived = base64.urlsafe_b64encode(hashlib.sha256(b"some_secret").digest()[:16]).rstrip(b"=").decode()
        token = OpenIDSchema(sub="sub").to_jwe([key_from_jwk({"kty": "oct", "k": derived})], "A128CBC-HS256", "A128KW")

        assert self._do_user_info_request(token)["sub"] == "sub"

    @pytest.mark.parametrize("alg, enc", [("RSA-OAEP-256", "A128CBC-HS256"), ("RSA-OAEP", "A256GCM")])
    def test_do_user_info_request_encrypted_wrong_alg(self, alg, enc):
        public_key = self._register_userinfo_encryption("RSA-OAEP")
        token = OpenIDSchema(sub="sub").to_jwe([public_key], enc, alg)

        with pytest.raises(WrongEncryptionAlgorithm):
            self._do_user_info_request(token)

    def test_do_user_info_request_rsa1_5_not_allowed(self):
        public_key = self._register_userinfo_encryption("RSA1_5")
        token = OpenIDSchema(sub="sub").to_jwe([public_key], "A128CBC-HS256", "RSA1_5", allow_rsa1_5=True)

        with pytest.raises(UnsupportedAlgorithm):
            self._do_user_info_request(token)

    def test_do_user_info_request_rsa1_5_allowed(self):
        public_key = self._register_userinfo_encryption("RSA1_5")
        token = OpenIDSchema(sub="sub").to_jwe([public_key], "A128CBC-HS256", "RSA1_5", allow_rsa1_5=True)
        self.client.settings.allow_rsa1_5 = True

        assert self._do_user_info_request(token)["sub"] == "sub"

    def test_do_user_info_request_none_rejected(self):
        token = OpenIDSchema(sub="sub").to_jwt(algorithm="none", allow_none=True)

        with pytest.raises(UnsupportedAlgorithm):
            self._do_user_info_request(token)

    def test_verify_id_token_reject_wrong_aud(self, monkeypatch):
        issuer = "https://provider.example.com"
        monkeypatch.setattr(self.client, "provider_info", {"issuer": issuer})
        id_token = IdToken(**{"iss": issuer, "aud": ["nobody"]})

        with pytest.raises(OtherError) as exc:
            self.client._verify_id_token(id_token)
        assert "me" in str(exc.value)

    def test_verify_id_token_reject_wrong_azp(self, monkeypatch):
        issuer = "https://provider.example.com"
        monkeypatch.setattr(self.client, "provider_info", {"issuer": issuer})
        id_token = IdToken(
            **{
                "iss": issuer,
                "aud": ["nobody", "somebody", self.client.client_id],
                "azp": "nobody",
            }
        )

        with pytest.raises(OtherError) as exc:
            self.client._verify_id_token(id_token)
        assert "me" in str(exc.value)

    def test_clean_tokens_fresh(self):
        self.client.grant["foo"] = Grant()
        self.client.grant["foo"].grant_expiration_time = int(time.time() + 60)
        self.client.grant["foo"].code = "access_code"

        resp = AccessTokenResponse(
            refresh_token="refresh_with_me",
            access_token="access",
            id_token="IDTOKEN",
            scope=["openid"],
        )

        self.client.grant["foo"].tokens.append(Token(resp))
        self.client.clean_tokens()
        assert len(self.client.grant["foo"].tokens) == 1

    def test_clean_tokens_replaced(self):
        self.client.grant["foo"] = Grant()
        self.client.grant["foo"].grant_expiration_time = int(time.time() + 60)
        self.client.grant["foo"].code = "access_code"

        resp = AccessTokenResponse(
            refresh_token="refresh_with_me",
            access_token="access",
            id_token="IDTOKEN",
            scope=["openid"],
        )

        self.client.grant["foo"].tokens.append(Token(resp))
        self.client.grant["foo"].tokens[0].replaced = True
        self.client.clean_tokens()
        assert len(self.client.grant["foo"].tokens) == 0

    def test_clean_tokens_stale(self):
        self.client.grant["foo"] = Grant()
        self.client.grant["foo"].grant_expiration_time = int(time.time() + 60)
        self.client.grant["foo"].code = "access_code"

        resp = AccessTokenResponse(
            refresh_token="refresh_with_me",
            access_token="access",
            id_token="IDTOKEN",
            scope=["openid"],
        )

        self.client.grant["foo"].tokens.append(Token(resp))
        self.client.grant["foo"].tokens[0].token_expiration_time = 10
        self.client.clean_tokens()
        assert len(self.client.grant["foo"].tokens) == 0


class TestServer:
    @pytest.fixture(autouse=True)
    def create_server(self):
        self.srv = Server()
        self.srv.keyjar = _keyjar()

    def test_parse_authz_req(self):
        ar = AuthorizationRequest(
            response_type=["code"],
            client_id="foobar",
            redirect_uri="http://foobar.example.com/oaclient",
            state="cold",
            nonce="NONCE",
            scope=["openid"],
        )

        # query string
        uencq = ar.to_urlencoded()
        areq = self.srv.parse_authorization_request(query=uencq)

        assert isinstance(areq, AuthorizationRequest)
        assert areq["response_type"] == ["code"]
        assert areq["client_id"] == "foobar"
        assert areq["redirect_uri"] == "http://foobar.example.com/oaclient"
        assert areq["state"] == "cold"

        # urlencoded
        urluenc = "https://example.com/authz?{}".format(uencq)
        areq = self.srv.parse_authorization_request(url=urluenc)

        assert isinstance(areq, AuthorizationRequest)
        assert areq["response_type"] == ["code"]
        assert areq["client_id"] == "foobar"
        assert areq["redirect_uri"] == "http://foobar.example.com/oaclient"
        assert areq["state"] == "cold"

    def test_parse_authz_req_jwt(self):
        ar = AuthorizationRequest(
            response_type=["code"],
            client_id=CLIENT_ID,
            redirect_uri="http://foobar.example.com/oaclient",
            state="cold",
            nonce="NONCE",
            scope=["openid"],
        )

        _keys = self.srv.keyjar.keys(CLIENT_ID)
        _jwt = ar.to_jwt(key=_keys, algorithm="HS256")

        req = self.srv.parse_jwt_request(txt=_jwt)

        assert isinstance(req, AuthorizationRequest)
        assert req["response_type"] == ["code"]
        assert req["client_id"] == CLIENT_ID
        assert req["redirect_uri"] == "http://foobar.example.com/oaclient"
        assert req["state"] == "cold"

    def test_server_parse_token_request(self):
        atr = AccessTokenRequest(
            grant_type="authorization_code",
            code="SplxlOBeZQQYbYS6WxSbIA",
            redirect_uri="https://client.example.com/cb",
            client_id=CLIENT_ID,
            extra="foo",
        )

        uenc = atr.to_urlencoded()

        tr = self.srv.parse_token_request(body=uenc)

        assert isinstance(tr, AccessTokenRequest)
        assert _eq(tr.keys(), ["code", "redirect_uri", "grant_type", "client_id", "extra"])
        assert tr["grant_type"] == "authorization_code"
        assert tr["code"] == "SplxlOBeZQQYbYS6WxSbIA"
        assert tr["extra"] == "foo"

    def test_server_parse_refresh_token_request(self):
        ratr = RefreshAccessTokenRequest(refresh_token="ababababab", client_id="Client_id")
        uenc = ratr.to_urlencoded()
        tr = self.srv.parse_refresh_token_request(body=uenc)

        assert isinstance(tr, RefreshAccessTokenRequest)
        assert tr["refresh_token"] == "ababababab"
        assert tr["client_id"] == "Client_id"

    def test_parse_urlencoded(self):
        loc = "http://example.com/userinfo?access_token=access_token"
        qdict = self.srv._parse_urlencoded(loc)
        assert qdict["access_token"] == ["access_token"]

    def test_parse_authorization_request(self):
        areq = AuthorizationRequest(
            response_type="code",
            client_id="client_id",
            redirect_uri="http://example.com/authz",
            scope=["openid"],
            state="state0",
            nonce="N0nce",
        )
        qdict = self.srv.parse_authorization_request(query=areq.to_urlencoded())
        assert _eq(
            qdict.keys(),
            ["nonce", "state", "redirect_uri", "response_type", "client_id", "scope"],
        )
        assert qdict["state"] == "state0"

    def test_parse_token_request(self):
        treq = AccessTokenRequest(
            code="code",
            redirect_uri="http://example.com/authz",
            client_id=CLIENT_ID,
            grant_type="authorization_code",
        )
        qdict = self.srv.parse_token_request(body=treq.to_urlencoded())
        assert isinstance(qdict, AccessTokenRequest)
        assert _eq(qdict.keys(), ["code", "redirect_uri", "client_id", "grant_type"])
        assert qdict["client_id"] == CLIENT_ID
        assert qdict["code"] == "code"

    def test_parse_userinfo_requesr(self):
        uireq = UserInfoRequest(access_token="access_token")
        uencq = uireq.to_urlencoded()

        qdict = self.srv.parse_user_info_request(data=uencq)
        assert _eq(qdict.keys(), ["access_token"])
        assert qdict["access_token"] == "access_token"

        url = "https://example.org/userinfo?{}".format(uencq)
        qdict = self.srv.parse_user_info_request(data=url)
        assert _eq(qdict.keys(), ["access_token"])
        assert qdict["access_token"] == "access_token"

    def test_parse_registration_request(self):
        regreq = RegistrationRequest(
            contacts=["roland.hedberg@adm.umu.se"],
            redirect_uris=["http://example.org/jqauthz"],
            application_name="pacubar",
            client_id=CLIENT_ID,
            operation="register",
            application_type="web",
        )

        request = self.srv.parse_registration_request(data=regreq.to_urlencoded())
        assert isinstance(request, RegistrationRequest)
        assert _eq(
            request.keys(),
            [
                "redirect_uris",
                "contacts",
                "client_id",
                "application_name",
                "operation",
                "application_type",
                "response_types",
            ],
        )
        assert request["application_name"] == "pacubar"
        assert request["operation"] == "register"

    def test_parse_refresh_session_request(self):
        rsreq = RefreshSessionRequest(id_token="id_token", redirect_url="http://example.com/authz", state="state0")
        uencq = rsreq.to_urlencoded()

        request = self.srv.parse_refresh_session_request(query=uencq)
        assert isinstance(request, RefreshSessionRequest)
        assert _eq(request.keys(), ["id_token", "state", "redirect_url"])
        assert request["id_token"] == "id_token"

        url = "https://example.org/userinfo?{}".format(uencq)
        request = self.srv.parse_refresh_session_request(url=url)
        assert isinstance(request, RefreshSessionRequest)
        assert _eq(request.keys(), ["id_token", "state", "redirect_url"])
        assert request["id_token"] == "id_token"

    def test_parse_check_session_request(self):
        csreq = CheckSessionRequest(id_token=IDTOKEN.to_jwt(key=[SYM_KEY], algorithm="HS256"))
        request = self.srv.parse_check_session_request(query=csreq.to_urlencoded())
        assert isinstance(request, IdToken)
        assert _eq(request.keys(), ["nonce", "sub", "aud", "iss", "exp", "iat"])
        assert request["aud"] == ["client_1"]

    def test_parse_end_session_request(self):
        esreq = EndSessionRequest(
            id_token=IDTOKEN.to_jwt(key=[SYM_KEY], algorithm="HS256"),
            redirect_url="http://example.org/jqauthz",
            state="state0",
        )

        request = self.srv.parse_end_session_request(query=esreq.to_urlencoded())
        assert isinstance(request, EndSessionRequest)
        assert _eq(request.keys(), ["id_token", "redirect_url", "state"])
        assert request["state"] == "state0"

        assert request["id_token"]["aud"] == ["client_1"]

    def test_parse_open_id_request(self):
        userinfo_claims = Claims(
            name={"essential": True},
            nickname=None,
            email={"essential": True},
            email_verified={"essential": True},
            picture=None,
        )
        id_token_claims = Claims(
            auth_time={
                "essential": True,
                "acr": {"values": ["urn:mace:incommon:iap:silver"]},
            }
        )
        claims_req = ClaimsRequest(userinfo=userinfo_claims, id_token=id_token_claims)

        oidreq = OpenIDRequest(
            response_type=["code", "id_token"],
            client_id=CLIENT_ID,
            redirect_uri="https://client.example.com/cb",
            scope="openid profile",
            state="n-0S6_WzA2Mj",
            nonce="af0ifjsldkj",
            max_age=86400,
            claims=claims_req,
        )

        request = self.srv.parse_open_id_request(data=oidreq.to_json(), sformat="json")
        assert isinstance(request, OpenIDRequest)
        assert _eq(
            request.keys(),
            [
                "nonce",
                "claims",
                "state",
                "redirect_uri",
                "response_type",
                "client_id",
                "scope",
                "max_age",
            ],
        )
        assert request["nonce"] == "af0ifjsldkj"
        assert "email" in request["claims"]["userinfo"]

    def test_make_id_token(self):
        self.srv.keyjar.add_keys("http://oic.example/idp", [RSA_KEY])

        session = {"sub": "user0", "client_id": "http://oic.example/rp"}
        issuer = "http://oic.example/idp"
        code = "abcdefghijklmnop"
        _idt = self.srv.make_id_token(session, loa="2", issuer=issuer, code=code, access_token="access_token")

        algo = "RS256"
        ckey = self.srv.keyjar.keys(issuer)
        _signed_jwt = _idt.to_jwt(key=ckey, algorithm=algo)

        idt = IdToken().from_jwt(_signed_jwt, keyjar=self.srv.keyjar)

        lha = left_hash(code, idt.jws_header["alg"])
        assert lha == idt["c_hash"]

        atr = AccessTokenResponse(id_token=_signed_jwt, access_token="access_token", token_type="Bearer")
        atr["code"] = code
        assert atr.verify(keyjar=self.srv.keyjar)


class TestScope2Claims:
    def test_scope2claims(self):
        claims = scope2claims(["profile", "email"])
        assert Counter(claims.keys()) == Counter(SCOPE2CLAIMS["profile"] + SCOPE2CLAIMS["email"])

    def test_scope2claims_with_non_standard_scope(self):
        claims = scope2claims(["my_scope", "email"])
        assert Counter(claims.keys()) == Counter(SCOPE2CLAIMS["email"])

    def test_scope2claims_extra_scope_dict(self):
        claims = scope2claims(["my_scope", "email"], extra_scope_dict={"my_scope": ["my_attribute"]})
        assert sorted(claims.keys()) == ["email", "email_verified", "my_attribute"]


def test_request_attr_mis_match():
    redirect_uri = "http://example.com/redirect"
    client = Client(CLIENT_ID, client_authn_method=CLIENT_AUTHN_METHOD)
    client.redirect_uris = [redirect_uri]
    client.authorization_endpoint = "http://example.com/authorization"
    client.client_secret = "abcdefghijklmnop"
    client.keyjar.add_keys("", [RSA_KEY])
    client.behaviour = {"request_object_signing_alg": DEF_SIGN_ALG["openid_request_object"]}

    srv = Server()
    srv.keyjar = _keyjar()

    areq = client.construct_AuthorizationRequest(
        request_args={
            "scope": "openid",
            "response_type": ["code"],
            "max_age": 86400,
            "state": "foobar",
        },
        request_param="request",
    )

    for attr in ["state", "max_age", "client_id"]:
        del areq[attr]

    areq.lax = True
    req = srv.parse_authorization_request(query=areq.to_urlencoded())

    assert req.verify()


def test_request_1():
    srv = Server()
    srv.keyjar = _keyjar()

    areq = (
        "redirect_uri=https%3A%2F%2Fnode-openid-client.dev%2Fcb&request"
        "=eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0"
        ".eyJzdGF0ZSI6ImZvb2JhciIsImlzcyI6Inp2bWk4UGdJbURiOSIsImF1ZCI6I"
        "mh0dHBzOi8vcnAuY2VydGlmaWNhdGlvbi5vcGVuaWQubmV0OjgwODAvbm9kZS1"
        "vcGVuaWQtY2xpZW50L3JwLXJlcXVlc3RfdXJpLXVuc2lnbmVkIiwiY2xpZW50X"
        "2lkIjoienZtaThQZ0ltRGI5In0.&client_id=zvmi8PgImDb9&scope=openid"
        "&response_type=code"
    )

    req = srv.parse_authorization_request(query=areq)

    assert req


def test_request_duplicate_state():
    srv = Server()
    srv.keyjar = _keyjar()

    areq = (
        "redirect_uri=https%3A%2F%2Fnode-openid-client.dev%2Fcb&state=barf"
        "&request"
        "=eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0"
        ".eyJzdGF0ZSI6ImZvb2JhciIsImlzcyI6Inp2bWk4UGdJbURiOSIsImF1ZCI6Imh0dHBzOi8v"
        "cnAuY2VydGlmaWNhdGlvbi5vcGVuaWQubmV0OjgwODAvbm9kZS1vcGVuaWQtY2xpZW50L3JwL"
        "XJlcXVlc3RfdXJpLXVuc2lnbmVkIiwiY2xpZW50X2lkIjoienZtaThQZ0ltRGI5In0.&"
        "client_id=zvmi8PgImDb9&scope=openid&response_type=code"
    )

    req = srv.parse_authorization_request(query=areq)

    assert req["state"] == "foobar"
    assert req["redirect_uri"] == "https://node-openid-client.dev/cb"


def test_do_userinfo_request_no_state_or_token():
    client = Client(CLIENT_ID, client_authn_method=CLIENT_AUTHN_METHOD)

    method = "GET"
    state = ""
    scope = "openid"
    request = "openid"
    kwargs = {"request": request, "userinfo_endpoint": "http://example.com/userinfo"}

    path, body, method, h_args = client.user_info_request(method, state, scope, **kwargs)

    assert path == "http://example.com/userinfo"
    assert h_args == {}
    assert body is None
    assert method == "GET"


def test_do_userinfo_request_token_no_state():
    client = Client(CLIENT_ID, client_authn_method=CLIENT_AUTHN_METHOD)

    method = "GET"
    state = ""
    scope = "openid"
    request = "openid"
    kwargs = {
        "request": request,
        "userinfo_endpoint": "http://example.com/userinfo",
        "token": "abcdefgh",
    }

    path, body, method, h_args = client.user_info_request(method, state, scope, **kwargs)

    assert path == "http://example.com/userinfo"
    assert h_args == {"headers": {"Authorization": "Bearer abcdefgh"}}
    assert method == "GET"
    assert body is None


def test_do_userinfo_request_explicit_token_none():
    client = Client(CLIENT_ID, client_authn_method=CLIENT_AUTHN_METHOD)

    method = "GET"
    state = ""
    scope = "openid"
    request = "openid"
    kwargs = {
        "request": request,
        "userinfo_endpoint": "http://example.com/userinfo",
        "token": None,
    }

    path, body, method, h_args = client.user_info_request(method, state, scope, **kwargs)

    assert path == "http://example.com/userinfo"
    assert h_args == {}
    assert method == "GET"
    assert body is None


def test_do_userinfo_request_with_state():
    client = Client(CLIENT_ID, client_authn_method=CLIENT_AUTHN_METHOD)
    client.grant["foxhound"] = Grant()
    resp = AccessTokenResponse(access_token="access", token_type="Bearer")
    _token = Token(resp)
    client.grant["foxhound"].tokens = [_token]

    method = "GET"
    state = "foxhound"
    scope = "openid"
    request = "openid"
    kwargs = {"request": request, "userinfo_endpoint": "http://example.com/userinfo"}

    path, body, method, h_args = client.user_info_request(method, state, scope, **kwargs)

    assert path == "http://example.com/userinfo"
    assert h_args == {"headers": {"Authorization": "Bearer access"}}
    assert method == "GET"
    assert body is None


def token_callback(endp):
    return "abcdef"


def test_fetch_distributed_claims_with_callback():
    client = Client(CLIENT_ID, client_authn_method=CLIENT_AUTHN_METHOD)

    userinfo = {
        "sub": "foobar",
        "_claim_names": {"shoe_size": "src1"},
        "_claim_sources": {"src1": {"endpoint": "https://bank.example.com/claim_source"}},
    }

    with responses.RequestsMock() as rsps:
        rsps.add(
            rsps.GET,
            "https://bank.example.com/claim_source",
            content_type="application/json",
            json={"shoe_size": 11},
        )
        _ui = client.fetch_distributed_claims(userinfo, token_callback)
        assert rsps._calls[0].request.headers["Authorization"] == "Bearer abcdef"

    assert _ui["shoe_size"] == 11
    assert _ui["sub"] == "foobar"
    assert "_claim_names" not in _ui
    assert "_claim_sources" not in _ui


def test_fetch_distributed_claims_with_no_callback():
    client = Client(CLIENT_ID, client_authn_method=CLIENT_AUTHN_METHOD)

    userinfo = {
        "sub": "foobar",
        "_claim_names": {"shoe_size": "src1"},
        "_claim_sources": {"src1": {"endpoint": "https://bank.example.com/claim_source"}},
    }

    with responses.RequestsMock() as rsps:
        rsps.add(
            rsps.GET,
            "https://bank.example.com/claim_source",
            content_type="application/json",
            json={"shoe_size": 10},
        )
        _ui = client.fetch_distributed_claims(userinfo, callback=None)
        assert "Authorization" not in rsps._calls[0].request.headers.keys()

    assert _ui["shoe_size"] == 10
    assert _ui["sub"] == "foobar"


def test_fetch_distributed_claims_with_explicit_no_token():
    client = Client(CLIENT_ID, client_authn_method=CLIENT_AUTHN_METHOD)

    userinfo = {
        "sub": "foobar",
        "_claim_names": {"shoe_size": "src1"},
        "_claim_sources": {
            "src1": {
                "access_token": None,
                "endpoint": "https://bank.example.com/claim_source",
            }
        },
    }

    with responses.RequestsMock() as rsps:
        rsps.add(
            rsps.GET,
            "https://bank.example.com/claim_source",
            content_type="application/json",
            json={"shoe_size": 10},
        )
        _ui = client.fetch_distributed_claims(userinfo, callback=None)
        assert "Authorization" not in rsps._calls[0].request.headers.keys()

    assert _ui["shoe_size"] == 10
    assert _ui["sub"] == "foobar"


def test_unpack_aggregated_claims():
    client = Client(CLIENT_ID, client_authn_method=CLIENT_AUTHN_METHOD)
    client.keyjar.add_keys("src1", [PROVIDER_KEY])
    userinfo = OpenIDSchema(
        sub="foobar",
        _claim_names={"shoe_size": "src1"},
        _claim_sources={"src1": {"JWT": Message(shoe_size=11).to_jwt([PROVIDER_KEY], "RS256")}},
    )

    assert client.unpack_aggregated_claims(userinfo)["shoe_size"] == 11


def test_unpack_aggregated_claims_wrong_key():
    client = Client(CLIENT_ID, client_authn_method=CLIENT_AUTHN_METHOD)
    client.keyjar.add_keys("src1", [PROVIDER_KEY])
    userinfo = OpenIDSchema(
        sub="foobar",
        _claim_names={"shoe_size": "src1"},
        _claim_sources={"src1": {"JWT": Message(shoe_size=11).to_jwt([RSA_KEY], "RS256")}},
    )

    with pytest.raises((BadSignature, KeyNotFound)):
        client.unpack_aggregated_claims(userinfo)
