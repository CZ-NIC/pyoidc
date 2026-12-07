import base64
import hashlib
import io
import json
import time
from urllib.parse import parse_qs, urlparse

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from oic import jose, rndstr, unreserved
from oic.extension.client import Client
from oic.extension.message import (
    RegistrationRequest,
    TokenIntrospectionRequest,
    TokenIntrospectionResponse,
    TokenRevocationRequest,
)
from oic.extension.proof_of_possesion import NonPoPTokenError, PoPProvider
from oic.extension.provider import Provider
from oic.extension.signed_http_req import SignedHttpRequest
from oic.extension.token import JWTToken
from oic.oauth2.message import (
    AccessTokenRequest,
    AccessTokenResponse,
    AuthorizationRequest,
    AuthorizationResponse,
    ROPCAccessTokenRequest,
    TokenErrorResponse,
)
from oic.utils.authn.authn_context import AuthnBroker
from oic.utils.authn.client import verify_client
from oic.utils.authn.user import UserAuthnMethod
from oic.utils.authz import Implicit
from oic.utils.http_util import Response
from oic.utils.keystore import KeyStore
from oic.utils.sdb import DefaultToken, SessionDB, lv_pack, lv_unpack
from oic.utils.session_backend import DictSessionBackend

CLIENT_CONFIG = {"client_id": "client1", "config": {"issuer": "https://example.com/as"}}

CONSUMER_CONFIG = {
    "authz_page": "/authz",
    "flow_type": "code",
    "scope": [],
    "response_type": "code",
}

ISSUER = "https://connect-op.heroku.com"
SERVER_INFO = {
    "version": "3.0",
    "issuer": ISSUER,
    "authorization_endpoint": "http://localhost:8088/authorization",
    "token_endpoint": "http://localhost:8088/token",
    "flows_supported": ["code", "token", "code token"],
}

CDB = {
    "a1b2c3": {
        "password": "hemligt",
        "client_secret": "drickyoughurt",
        "redirect_uris": [("http://localhost:8087/authz", None)],
        "token_endpoint_auth_method": "client_secret_post",
        "response_types": ["code", "token"],
    },
    "client1": {
        "client_secret": "hemlighet",
        "redirect_uris": [("http://localhost:8087/authz", None)],
        "token_endpoint_auth_method": "client_secret_post",
        "response_types": ["code", "token"],
    },
}

JWKS = {
    "keys": [
        {
            "d": "vT9bnSZ63uIdaVsmZjrbmcvrDZG-_qzVQ1KmrSSC398sLJiyaQKRPkmBRvV"
            "-MGxW1MVPeCkhnSULCRgtqHq"
            "-zQxMeCviSScHTKOuDYJfwMB5qdOE3FkuqPMsEVf6EXYaSd90"
            "-O6GOA88LBCPNR4iKxsrQ6LNkawwiJoPw7muK3TbQk9HzuznF8WDkt72CQFxd4eT"
            "6wJ97xpaIgxZce0oRmFcLYkQ4A0pgVhF42zxJjJDIBj_ZrSl5_qZIgiE76PV4hjH"
            "t9Nv4ZveabObnNbyz9YOiWHiOLdYZGmixHuauM98NK8udMxI6IuOkRypFhJzaQZF"
            "wMroa7ZNZF-mm78VYQ",
            "dp": "wLqivLfMc0FBhGFFRTb6WWzDpVZukcgOEQGb8wW3knmNEpgch699WQ4ZY_ws1xSbv"
            "QZtbx7MaIBXpn3qT1LYZosoP5oHVTAvdg6G8I7zgWyqj-nG4evciuoeAa1Ff52h4-"
            "J1moZ6FF2GelLdjXHoCbjIBjz_VljelSqOk5Sh5HU",
            "dq": "KXIUYNfDxwxv3A_w1t9Ohm92gOs-UJdI3_IVpe4FauCDrJ4mqgsnTisA15KY"
            "-9fCEvKfqG571WK6EKpBcxaRrqSU0ekpBvgJx8o3MGlqXWj-Lw0co8N9_"
            "-fo1rYx_8g-wCRrm5zeA5pYJdwdhOBnmKOqw_GsXJEcYeUod1xkcfU",
            "e": "AQAB",
            "kty": "RSA",
            "n": "wl0DPln-EFLqr_Ftn6A87wEQAUVbpZsUTN2OCEsJV0nhlvmX3GUzyZx5UXdlM3Dz68PfUWCgfx67Il6sURqWVCnjnU-"
            "_gr3GeDyzedj-lZejnBx-lEy_3j6B98SbcDfkJF6saXnPd7_kgilJT1_g-EVI9ifFB1cxZXHCd2WBeRABSCprAlCglF-YmnU"
            "eeDs5K32z2ckVjadF9BG27CO5UfNq0K8jI9Yj_coOhM9dRNrQ9UVZNdQVG-bAIDhB2y2o3ASGwqchHouIxv5YZNGS0SMJL5t"
            "0edh483q1tSWPqBw-ZeryLztOedBBzSuJk7QDmL1B6B7KKUIrlUYJmVsYzw",
            "p": "6MEg5Di_IFiPGKvMFRjyx2t7YAOQ4KfdIkU_Khny1t1eCG5O07omPe_jLU8I5fPaD5F5HhWExLNureHD4K6LB18JPE3"
            "VE8chQROiRSNPZo1-faUvHu-Dy0pr7I-TS8pl_P3vop1KelIbGwXhzPIRKQMqCEKi3tLJt4R_MQ18Dx0",
            "q": "1cZVPpUbf4p5n4cMv_kERCPh3cieMs4aVojgh3feAiJiLwWWL9Pc43oJUekK44aWMnbs68Y4kqXtc52PMtBDzVp0Gjt"
            "0lCY3M7MYRVI4JhtknqvQynMKQ2nKs3VldvVfY2SxyUmnRyEolQUGRA7rRMUyPb4AXhSR7oroRrJD59s",
            "qi": "50PhyaqbLSczhipWiYy149sLsGlx9cX0tnGMswy1JLam7nBvH4"
            "-MWB2oGwD2hmG-YN66q-xXBS9CVDLZZrj1sonRTQPtWE"
            "-zuZqds6_NVlk2Ge4_IAA3TZ9tvIfM5FZVTOQsExu3_LX8FGCspWC1R"
            "-zDqT45Y9bpaCwxekluO7Q",
            "kid": "sign1",
        },
        {
            "k": "YTEyZjBlMDgxMGI4YWU4Y2JjZDFiYTFlZTBjYzljNDU3YWM0ZWNiNzhmNmFlYTNkNTY0NzMzYjE",
            "kty": "oct",
            "use": "sig",
        },
    ]
}


def _eq(l1, l2):
    return set(l1) == set(l2)


def test_lv_pack_unpack():
    lst = ["foo", "kaka", "banan", "jordgubb"]
    s = lv_pack(*lst)
    r = lv_unpack(s)
    assert r == lst


class DummyAuthn(UserAuthnMethod):
    def __init__(self, srv, user, password=None):
        UserAuthnMethod.__init__(self, srv)
        self.user = user
        self.password = password

    def authenticated_as(self, cookie=None, **kwargs):
        if self.password is not None and kwargs.get("password") != self.password:
            return None, 0
        return {"uid": self.user}, time.time()


AUTHN_BROKER = AuthnBroker()
AUTHN_BROKER.add("UNDEFINED", DummyAuthn(None, "username"))
AUTHN_BROKER2 = AuthnBroker()
AUTHN_BROKER2.add("UNDEFINED", DummyAuthn(None, "username", "password"))
# dealing with authorization
AUTHZ = Implicit()


@pytest.fixture
def provider():
    kj = KeyStore()
    kj.add_jwks("", JWKS)

    _sdb = SessionDB(
        "https://example.com/",
        db=DictSessionBackend(),
        code_factory=DefaultToken("supersecret", "verybadpassword", typ="A", lifetime=600),
        token_factory=JWTToken(
            "T",
            keyjar=kj,
            lt_pattern={"code": 3600, "token": 900},
            iss="https://example.com/as",
            sign_alg="RS256",
        ),
        refresh_token_factory=JWTToken(
            "R",
            keyjar=kj,
            lt_pattern={"": 24 * 3600},
            iss="https://example.com/as",
            token_storage={},
        ),
    )
    #  name, sdb, cdb, authn_broker, authz, client_authn,
    return Provider(
        "as",
        _sdb,
        CDB,
        AUTHN_BROKER,
        AUTHZ,
        verify_client,
        baseurl="https://example.com/as",
    )


class TestProvider:
    @pytest.fixture(autouse=True)
    def create_provider(self, provider):
        self.provider = provider

    def test_authorization_endpoint_faulty_redirect_uri(self):
        bib = {
            "state": "id-6da9ca0cc23959f5f33e8becd9b08cae",
            # faulty redirect uri
            "redirect_uri": "http://localhost:8087/cb",
            "response_type": ["code"],
            "client_id": "a1b2c3",
        }

        arq = AuthorizationRequest(**bib)
        resp = self.provider.authorization_endpoint(request=arq.to_urlencoded())
        assert resp.status_code == 400
        msg = json.loads(resp.message)
        assert msg["error"] == "invalid_request"

    def test_authenticated(self):
        client = Client(**CLIENT_CONFIG)
        client.authorization_endpoint = "https://example.com/as"

        sid = rndstr(8)
        args = {
            "redirect_uri": "http://localhost:8087/authz",
            "state": sid,
            "response_type": "code",
        }

        url, body, ht_args, csi = client.request_info(AuthorizationRequest, "GET", request_args=args)

        resp = self.provider.authorization_endpoint(urlparse(url).query)
        assert resp.status_code == 303
        resp = urlparse(resp.message).query
        aresp = client.parse_authz_response(resp)

        assert isinstance(aresp, AuthorizationResponse)
        assert _eq(aresp.keys(), ["state", "code", "client_id", "iss"])
        assert _eq(
            client.grant[sid].keys(),
            ["tokens", "code", "exp_in", "seed", "id_token", "grant_expiration_time"],
        )

    def test_authenticated_token(self):
        client = Client(**CLIENT_CONFIG)
        client.authorization_endpoint = "https://example.com/as"

        sid = rndstr(8)
        args = {
            "redirect_uri": "http://localhost:8087/authz",
            "state": sid,
            "response_type": "token",
        }

        url, body, ht_args, csi = client.request_info(AuthorizationRequest, "GET", request_args=args)

        QUERY_STRING = url.split("?")[1]
        resp = self.provider.authorization_endpoint(QUERY_STRING)
        auth_resp = parse_qs(urlparse(resp.message).fragment)

        assert "access_token" in auth_resp
        assert auth_resp["token_type"][0] == "Bearer"

    def test_token_endpoint(self):
        authreq = AuthorizationRequest(state="state", redirect_uri="http://example.com/authz", client_id="client1")

        _sdb = self.provider.sdb
        sid = _sdb.access_token.key(user="sub", areq=authreq)
        access_grant = _sdb.token_factory["code"](sid=sid)
        _sdb[sid] = {
            "oauth_state": "authz",
            "sub": "sub",
            "authzreq": authreq.to_json(),
            "client_id": "client1",
            "code": access_grant,
            "code_used": False,
            "redirect_uri": "http://example.com/authz",
            "response_type": ["code"],
        }

        # Construct Access token request
        areq = AccessTokenRequest(
            code=access_grant,
            redirect_uri="http://example.com/authz",
            client_id="client1",
            client_secret="hemlighet",
            grant_type="authorization_code",
        )

        resp = self.provider.token_endpoint(request=areq.to_urlencoded())
        atr = AccessTokenResponse().deserialize(resp.message, "json")
        assert _eq(atr.keys(), ["access_token", "token_type"])

    def test_token_endpoint_no_cache(self):
        authreq = AuthorizationRequest(state="state", redirect_uri="http://example.com/authz", client_id="client1")

        _sdb = self.provider.sdb
        sid = _sdb.access_token.key(user="sub", areq=authreq)
        access_grant = _sdb.token_factory["code"](sid=sid)
        _sdb[sid] = {
            "oauth_state": "authz",
            "sub": "sub",
            "authzreq": authreq.to_json(),
            "client_id": "client1",
            "code": access_grant,
            "code_used": False,
            "redirect_uri": "http://example.com/authz",
            "response_type": ["code"],
        }

        # Construct Access token request
        areq = AccessTokenRequest(
            code=access_grant,
            redirect_uri="http://example.com/authz",
            client_id="client1",
            client_secret="hemlighet",
            grant_type="authorization_code",
        )

        resp = self.provider.token_endpoint(request=areq.to_urlencoded())
        assert resp.headers == [
            ("Pragma", "no-cache"),
            ("Cache-Control", "no-store"),
            ("Content-type", "application/json"),
        ]

    def test_token_endpoint_unauth(self):
        authreq = AuthorizationRequest(
            state="state",
            redirect_uri="http://example.com/authz",
            client_id="client1",
            response_type="code",
        )

        _sdb = self.provider.sdb
        sid = _sdb.access_token.key(user="sub", areq=authreq)
        access_grant = _sdb.token_factory["code"](sid=sid)
        _sdb[sid] = {
            "oauth_state": "authz",
            "sub": "sub",
            "authzreq": authreq.to_json(),
            "client_id": "client1",
            "code": access_grant,
            "code_used": False,
            "redirect_uri": "http://example.com/authz",
            "response_type": ["code"],
        }

        # Construct Access token request
        areq = AccessTokenRequest(
            code=access_grant,
            redirect_uri="http://example.com/authz",
            client_id="client2",
            client_secret="hemlighet",
            grant_type="authorization_code",
        )

        resp = self.provider.token_endpoint(request=areq.to_urlencoded())
        atr = TokenErrorResponse().deserialize(resp.message, "json")
        assert _eq(atr.keys(), ["error_description", "error"])

    def test_token_introspection(self):
        authreq = AuthorizationRequest(state="state", redirect_uri="http://example.com/authz", client_id="client1")

        _sdb = self.provider.sdb
        sid = _sdb.access_token.key(user="sub", areq=authreq)
        access_grant = _sdb.token_factory["code"](sid=sid)
        _sdb[sid] = {
            "oauth_state": "authz",
            "sub": "sub",
            "authzreq": authreq.to_json(),
            "client_id": "client1",
            "code": access_grant,
            "code_used": False,
            "redirect_uri": "http://example.com/authz",
            "response_type": ["code"],
        }

        # Construct Access token request
        areq = AccessTokenRequest(
            code=access_grant,
            redirect_uri="http://example.com/authz",
            client_id="client1",
            client_secret="hemlighet",
            grant_type="authorization_code",
        )

        resp = self.provider.token_endpoint(request=areq.to_urlencoded())
        atr = AccessTokenResponse().deserialize(resp.message, "json")
        req = TokenIntrospectionRequest(
            token=atr["access_token"],
            client_id="client1",
            client_secret="hemlighet",
            token_type_hint="access_token",
        )
        resp = self.provider.introspection_endpoint(request=req.to_urlencoded())
        assert resp
        ti_resp = TokenIntrospectionResponse().deserialize(resp.message, "json")
        assert ti_resp["active"] is True

    def test_token_introspection_bad_access_token(self):
        req = TokenIntrospectionRequest(
            token="access_token",
            client_id="client1",
            client_secret="hemlighet",
            token_type_hint="access_token",
        )
        resp = self.provider.introspection_endpoint(request=req.to_urlencoded())
        assert resp
        ti_resp = TokenIntrospectionResponse().deserialize(resp.message, "json")
        assert ti_resp["active"] is False

    def test_token_introspection_bad_token_no_hint(self):
        req = TokenIntrospectionRequest(token="access_token", client_id="client1", client_secret="hemlighet")
        resp = self.provider.introspection_endpoint(request=req.to_urlencoded())
        assert resp
        ti_resp = TokenIntrospectionResponse().deserialize(resp.message, "json")
        assert ti_resp["active"] is False

    def test_token_introspection_missing(self):
        authreq = AuthorizationRequest(state="state", redirect_uri="http://example.com/authz", client_id="client2")

        _sdb = self.provider.sdb
        self.provider.cdb["client2"] = {
            "client_secret": "hemlighet",
            "redirect_uris": [("http://localhost:8087/authz", None)],
            "token_endpoint_auth_method": "client_secret_post",
            "response_types": ["code", "token"],
        }
        sid = _sdb.access_token.key(user="sub", areq=authreq)
        access_grant = _sdb.token_factory["code"](sid=sid)
        _sdb[sid] = {
            "oauth_state": "authz",
            "sub": "sub",
            "authzreq": authreq.to_json(),
            "client_id": "client2",
            "code": access_grant,
            "code_used": False,
            "redirect_uri": "http://example.com/authz",
            "response_type": ["code"],
        }

        # Construct Access token request
        areq = AccessTokenRequest(
            code=access_grant,
            redirect_uri="http://example.com/authz",
            client_id="client2",
            client_secret="hemlighet",
            grant_type="authorization_code",
        )

        resp = self.provider.token_endpoint(request=areq.to_urlencoded())
        atr = AccessTokenResponse().deserialize(resp.message, "json")
        # Delete the client
        del self.provider.cdb["client2"]
        req = TokenIntrospectionRequest(
            token=atr["access_token"],
            client_id="client2",
            client_secret="hemlighet",
            token_type_hint="access_token",
        )
        resp = self.provider.introspection_endpoint(request=req.to_urlencoded())
        assert resp.status_code == 401
        assert ("WWW-Authenticate", 'Basic realm="https://example.com/as", charset="UTF-8"') in resp.headers
        ti_resp = TokenIntrospectionResponse().deserialize(resp.message, "json")
        assert ti_resp["error"] == "invalid_client"

    def test_token_revocation_and_introspection(self):
        authreq = AuthorizationRequest(state="state", redirect_uri="http://example.com/authz", client_id="client1")

        _sdb = self.provider.sdb
        sid = _sdb.access_token.key(user="sub", areq=authreq)
        access_grant = _sdb.token_factory["code"](sid=sid)
        _sdb[sid] = {
            "oauth_state": "authz",
            "sub": "sub",
            "authzreq": authreq.to_json(),
            "client_id": "client1",
            "code": access_grant,
            "code_used": False,
            "redirect_uri": "http://example.com/authz",
            "response_type": ["code"],
        }

        # Construct Access token request
        areq = AccessTokenRequest(
            code=access_grant,
            redirect_uri="http://example.com/authz",
            client_id="client1",
            client_secret="hemlighet",
            grant_type="authorization_code",
        )

        resp = self.provider.token_endpoint(request=areq.to_urlencoded())
        atr = AccessTokenResponse().deserialize(resp.message, "json")

        req = TokenRevocationRequest(
            token=atr["access_token"],
            client_id="client1",
            client_secret="hemlighet",
            token_type_hint="access_token",
        )
        resp = self.provider.revocation_endpoint(request=req.to_urlencoded())
        assert resp.status_code == 200

        req2 = TokenIntrospectionRequest(
            token=atr["access_token"],
            client_id="client1",
            client_secret="hemlighet",
            token_type_hint="access_token",
        )
        resp = self.provider.introspection_endpoint(request=req2.to_urlencoded())
        assert resp
        ti_resp = TokenIntrospectionResponse().deserialize(resp.message, "json")
        assert ti_resp["active"] is False

    def test_password_grant_type_ok(self):
        # Set a not so dummy Authn method and token policy
        self.provider.authn_broker = AUTHN_BROKER2
        self.provider.set_token_policy("client1", {"grant_type": ["password"]})
        areq = ROPCAccessTokenRequest(grant_type="password", username="username", password="password")
        areq["client_id"] = "client1"  # Token endpoint would fill that in based on client_authn
        resp = self.provider.password_grant_type(areq)

        atr = AccessTokenResponse().deserialize(resp.message, "json")
        assert _eq(atr.keys(), ["access_token", "token_type", "refresh_token"])

    def test_password_grant_type_no_authn(self):
        # Set a blank AuthnBroker
        self.provider.authn_broker = AuthnBroker()
        self.provider.set_token_policy("client1", {"grant_type": ["password"]})
        areq = ROPCAccessTokenRequest(grant_type="password", username="username", password="password")
        areq["client_id"] = "client1"  # Token endpoint would fill that in based on client_authn
        resp = self.provider.password_grant_type(areq)

        assert resp.status_code == 400
        atr = TokenErrorResponse().deserialize(resp.message, "json")
        assert atr["error"] == "invalid_grant"

    def test_password_grant_type_bad(self):
        # Set a not so dummy Authn method and token policy
        self.provider.authn_broker = AUTHN_BROKER2
        self.provider.set_token_policy("client1", {"grant_type": ["password"]})
        areq = ROPCAccessTokenRequest(grant_type="password", username="username", password="bad_password")
        areq["client_id"] = "client1"  # Token endpoint would fill that in based on client_authn
        resp = self.provider.password_grant_type(areq)

        assert resp.status_code == 400
        atr = TokenErrorResponse().deserialize(resp.message, "json")
        assert atr["error"] == "invalid_grant"


REDIRECT_URI = "http://example.com/authz"


def _s256(verifier):
    return base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode("ascii")


def _s512(verifier):
    return base64.urlsafe_b64encode(hashlib.sha512(verifier.encode("ascii")).digest()).rstrip(b"=").decode("ascii")


def _assert_error(resp, status_code, error):
    assert isinstance(resp, Response), "expected an error Response, got {!r}".format(resp)
    assert resp.status_code == status_code
    assert json.loads(resp.message)["error"] == error


def _assert_token(resp):
    assert isinstance(resp, Response), "expected a token Response, got {!r}".format(resp)
    assert resp.status_code == 200
    assert "access_token" in json.loads(resp.message)


class _SessionHelper:
    @pytest.fixture(autouse=True)
    def create_provider(self, provider):
        self.provider = provider

    def _make_code(self, **authzreq_extra):
        """Store a session as the authorization endpoint would and return (sid, code).

        The authorization request is stored as raw JSON so tests can inject values
        of any JSON type, as a client could via request objects or repeated params.
        """
        authzreq = {
            "state": "state",
            "redirect_uri": REDIRECT_URI,
            "client_id": "client1",
            "response_type": ["code"],
        }
        authzreq.update(authzreq_extra)

        _sdb = self.provider.sdb
        sid = _sdb.access_token.key(user="sub", areq=AuthorizationRequest(client_id="client1"))
        access_grant = _sdb.token_factory["code"](sid=sid)
        _sdb[sid] = {
            "oauth_state": "authz",
            "sub": "sub",
            "authzreq": json.dumps(authzreq),
            "client_id": "client1",
            "code": access_grant,
            "code_used": False,
            "redirect_uri": REDIRECT_URI,
            "response_type": ["code"],
        }
        return sid, access_grant

    def _token_request(self, code, **extra):
        return AccessTokenRequest(
            code=code,
            redirect_uri=REDIRECT_URI,
            client_id="client1",
            client_secret="hemlighet",
            grant_type="authorization_code",
            **extra,
        )

    def _token(self, code, **extra):
        return self.provider.token_endpoint(request=self._token_request(code, **extra).to_urlencoded())


class TestPKCE(_SessionHelper):
    """PKCE (RFC 7636) handling at the token endpoint of oic.extension.provider.Provider."""

    # --- PKCE bypass and broken success path ---

    def test_challenge_without_verifier_is_rejected(self):
        cv = unreserved(64)
        sid, code = self._make_code(code_challenge=_s256(cv), code_challenge_method="S256")

        resp = self._token(code)

        _assert_error(resp, 400, "invalid_grant")
        assert self.provider.sdb[sid]["code_used"] is False

    def test_challenge_with_correct_verifier_issues_token(self):
        cv = unreserved(64)
        _, code = self._make_code(code_challenge=_s256(cv), code_challenge_method="S256")

        _assert_token(self._token(code, code_verifier=cv))

    def test_challenge_without_method_defaults_to_s256(self):
        # Deliberate deviation from RFC 7636, section 4.3 (which defaults to "plain"):
        # pyoidc does not support "plain" and treats a missing method as S256.
        cv = unreserved(64)
        _, code = self._make_code(code_challenge=_s256(cv))

        _assert_token(self._token(code, code_verifier=cv))

    def test_challenge_s512_with_correct_verifier_issues_token(self):
        cv = unreserved(96)
        _, code = self._make_code(code_challenge=_s512(cv), code_challenge_method="S512")

        _assert_token(self._token(code, code_verifier=cv))

    def test_challenge_with_wrong_verifier_is_rejected(self):
        cv = unreserved(64)
        sid, code = self._make_code(code_challenge=_s256(cv), code_challenge_method="S256")

        resp = self._token(code, code_verifier=unreserved(64))

        _assert_error(resp, 400, "invalid_grant")
        assert self.provider.sdb[sid]["code_used"] is False

    def test_no_challenge_no_verifier_issues_token(self):
        _, code = self._make_code()

        _assert_token(self._token(code))

    def test_verifier_without_challenge_is_rejected(self):
        # RFC 9700, section 2.1.1: PKCE downgrade protection
        _, code = self._make_code()

        _assert_error(self._token(code, code_verifier=unreserved(64)), 400, "invalid_grant")

    def test_challenge_from_authorization_endpoint_is_enforced(self):
        cv = unreserved(64)
        client = Client(**CLIENT_CONFIG)
        client.authorization_endpoint = "https://example.com/as"
        args = {
            "redirect_uri": "http://localhost:8087/authz",
            "state": rndstr(8),
            "response_type": "code",
            "code_challenge": _s256(cv),
            "code_challenge_method": "S256",
        }
        url, _, _, _ = client.request_info(AuthorizationRequest, "GET", request_args=args)
        resp = self.provider.authorization_endpoint(urlparse(url).query)
        assert resp.status_code == 303
        code = parse_qs(urlparse(resp.message).query)["code"][0]
        assert json.loads(self.provider.sdb[code]["authzreq"])["code_challenge"] == _s256(cv)

        areq = AccessTokenRequest(
            code=code,
            redirect_uri="http://localhost:8087/authz",
            client_id="client1",
            client_secret="hemlighet",
            grant_type="authorization_code",
        )
        resp = self.provider.token_endpoint(request=areq.to_urlencoded())

        _assert_error(resp, 400, "invalid_grant")

    @pytest.mark.parametrize(
        "method_query",
        [
            "code_challenge_method=plain",
            "code_challenge_method=unknown",
            "code_challenge_method=s256",
            "code_challenge_method=S256&code_challenge_method=S256",
        ],
        ids=["plain", "unknown", "lowercase", "repeated"],
    )
    def test_unsupported_challenge_method_is_rejected_at_authorization_endpoint(self, method_query):
        # RFC 7636, section 4.4.1: an unsupported transformation must be rejected by the
        # authorization endpoint with an "invalid_request" error, not only at token time.
        client = Client(**CLIENT_CONFIG)
        client.authorization_endpoint = "https://example.com/as"
        state = rndstr(8)
        args = {
            "redirect_uri": "http://localhost:8087/authz",
            "state": state,
            "response_type": "code",
            "code_challenge": _s256(unreserved(64)),
        }
        url, _, _, _ = client.request_info(AuthorizationRequest, "GET", request_args=args)

        resp = self.provider.authorization_endpoint(urlparse(url).query + "&" + method_query)

        assert resp.status_code == 303
        location = urlparse(resp.message)
        assert location.netloc == "localhost:8087"
        params = parse_qs(location.query)
        assert "code" not in params, "authorization code issued despite unsupported code_challenge_method"
        assert params.get("error") == ["invalid_request"]
        assert params.get("state") == [state]

    # --- malformed PKCE values must give 400, not an exception (HTTP 500) ---

    @pytest.mark.parametrize(
        "method",
        ["plain", "unknown", None, ["S256", "S256"], 256],
        ids=["plain", "unknown", "null", "list", "int"],
    )
    def test_unsupported_challenge_method_is_rejected(self, method):
        cv = unreserved(64)
        _, code = self._make_code(code_challenge=_s256(cv), code_challenge_method=method)

        _assert_error(self._token(code, code_verifier=cv), 400, "invalid_grant")

    @pytest.mark.parametrize(
        "verifier",
        ["äöü" * 15, "a" * 42, "a" * 129, "a" * 42 + "!", "a" * 42 + " "],
        ids=["non-ascii", "too-short", "too-long", "bad-char", "space"],
    )
    def test_malformed_verifier_is_rejected(self, verifier):
        _, code = self._make_code(code_challenge=_s256(unreserved(64)), code_challenge_method="S256")

        _assert_error(self._token(code, code_verifier=verifier), 400, "invalid_grant")

    @pytest.mark.parametrize(
        "challenge",
        [None, 123, ["x" * 43], {"a": "b"}, "\ud800" + "a" * 42, "ä" * 43],
        ids=["null", "int", "list", "object", "lone-surrogate", "non-ascii"],
    )
    def test_malformed_challenge_is_rejected(self, challenge):
        _, code = self._make_code(code_challenge=challenge, code_challenge_method="S256")

        _assert_error(self._token(code, code_verifier=unreserved(64)), 400, "invalid_grant")

    def test_repeated_verifier_parameter_is_rejected(self):
        cv = unreserved(64)
        _, code = self._make_code(code_challenge=_s256(cv), code_challenge_method="S256")
        body = self._token_request(code, code_verifier=cv).to_urlencoded() + "&code_verifier=" + cv

        _assert_error(self.provider.token_endpoint(request=body), 400, "invalid_grant")

    @pytest.mark.parametrize("verifier", [12345, ["x" * 43], None], ids=["int", "list", "null"])
    def test_non_string_verifier_in_json_request_is_rejected(self, verifier):
        cv = unreserved(64)
        _, code = self._make_code(code_challenge=_s256(cv), code_challenge_method="S256")
        body = self._token_request(code).to_dict()
        body["code_verifier"] = verifier

        resp = self.provider.token_endpoint(request=json.dumps(body), dtype="json")

        _assert_error(resp, 400, "invalid_grant")


class TestClientBinding(_SessionHelper):
    """A code may only be redeemed by the client it was issued to (RFC 6749, section 4.1.3)."""

    def _token_as_a1b2c3(self, code, **extra):
        areq = AccessTokenRequest(
            code=code,
            redirect_uri=REDIRECT_URI,
            client_id="a1b2c3",
            client_secret="drickyoughurt",
            grant_type="authorization_code",
            **extra,
        )
        return self.provider.token_endpoint(request=areq.to_urlencoded())

    def test_code_issued_to_other_client_is_rejected(self):
        sid, code = self._make_code()  # issued to client1

        _assert_error(self._token_as_a1b2c3(code), 400, "invalid_grant")
        assert self.provider.sdb[sid]["code_used"] is False

    def test_pkce_code_issued_to_other_client_is_rejected(self):
        # Knowing the verifier must not let another client redeem the code
        cv = unreserved(64)
        sid, code = self._make_code(code_challenge=_s256(cv), code_challenge_method="S256")

        _assert_error(self._token_as_a1b2c3(code, code_verifier=cv), 400, "invalid_grant")
        assert self.provider.sdb[sid]["code_used"] is False


def test_load_keys_without_client_secret(provider):
    provider.load_keys(RegistrationRequest(), "public_client", None)
    assert provider.keyjar.keys("public_client") == []


POP_JWK = {
    "kty": "EC",
    "crv": "P-256",
    "x": "18wHLeIgW9wVN6VD1Txgpqy2LszYkMf6J8njVAibvhM",
    "y": "-V4dS4UaLMgP_4fY4j8ir7cl1TXlFdAgcx55o7TkcSA",
}


def _pop_provider() -> PoPProvider:
    kj = KeyStore()
    kj.add_jwks("", JWKS)
    return PoPProvider("pop", {}, {}, None, None, None, None, None, keyjar=kj)


def _access_token(provider: PoPProvider, claims: dict) -> str:
    return jose.create_jwt(claims, jose.select_key(provider.keyjar.keys(""), "RS256", "sign"), "RS256")


def test_pop_provider_client_public_key():
    provider = _pop_provider()
    token = _access_token(provider, {"iss": ISSUER, "cnf": {"jwk": POP_JWK}})

    key = provider._get_client_public_key(token)

    assert isinstance(key, jose.Key)
    assert key.to_dict() == POP_JWK


def test_pop_provider_client_public_key_missing_jwk():
    provider = _pop_provider()
    token = _access_token(provider, {"iss": ISSUER, "cnf": {"kid": "abc"}})

    with pytest.raises(NonPoPTokenError):
        provider._get_client_public_key(token)


def test_pop_provider_client_public_key_invalid_jwk():
    provider = _pop_provider()
    token = _access_token(provider, {"iss": ISSUER, "cnf": {"jwk": {"crv": "P-256"}}})

    with pytest.raises(NonPoPTokenError):
        provider._get_client_public_key(token)


def test_pop_provider_client_public_key_not_signed():
    with pytest.raises(NonPoPTokenError):
        _pop_provider()._get_client_public_key("not a token")


def _pop_client_key() -> jose.Key:
    native = ec.generate_private_key(ec.SECP256R1())
    return jose.key_from_pem(
        native.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
    )


def _pop_userinfo_request(provider: PoPProvider, client_key: jose.Key, sign_key: jose.Key) -> dict:
    token = _access_token(provider, {"iss": ISSUER, "cnf": {"jwk": client_key.to_dict()}})
    provider.access_tokens[token] = "access-token"
    request = {"method": "POST", "host": "example.com", "path": "/userinfo", "query": {}, "body": "a=b"}
    signature = SignedHttpRequest(sign_key).sign(
        "ES256", method="POST", host="example.com", path="/userinfo", body="a=b"
    )
    request["headers"] = {"Authorization": "pop " + token, "Http-Signature": signature}
    return request


def test_pop_provider_userinfo(monkeypatch):
    provider = _pop_provider()
    client_key = _pop_client_key()
    monkeypatch.setattr(provider, "_do_user_info", lambda token, **kwargs: token)

    assert provider.userinfo_endpoint(_pop_userinfo_request(provider, client_key, client_key)) == "access-token"


def test_pop_provider_userinfo_wrong_key():
    provider = _pop_provider()

    resp = provider.userinfo_endpoint(_pop_userinfo_request(provider, _pop_client_key(), _pop_client_key()))

    assert json.loads(resp.message)["error"] == "access_denied"


def test_pop_provider_userinfo_without_body(monkeypatch):
    provider = _pop_provider()
    client_key = _pop_client_key()
    token = _access_token(provider, {"iss": ISSUER, "cnf": {"jwk": client_key.to_dict()}})
    provider.access_tokens[token] = "access-token"
    signature = SignedHttpRequest(client_key).sign("ES256", method="GET", host="example.com", path="/userinfo")
    environ = {
        "REQUEST_METHOD": "GET",
        "HTTP_HOST": "example.com",
        "PATH_INFO": "/userinfo",
        "QUERY_STRING": "",
        "HTTP_AUTHORIZATION": "pop " + token,
        "HTTP_HTTP_SIGNATURE": signature,
    }
    monkeypatch.setattr(provider, "_do_user_info", lambda token, **kwargs: token)

    assert provider.userinfo_endpoint(provider.parse_request(environ)) == "access-token"


@pytest.mark.parametrize(
    "query,body,headers",
    [
        ("access_token=tok", "", {"HTTP_HTTP_SIGNATURE": "sig"}),
        ("", "access_token=tok&http_signature=sig", {}),
        ("", "", {"HTTP_AUTHORIZATION": "pop tok", "HTTP_HTTP_SIGNATURE": "sig"}),
    ],
)
def test_pop_provider_parse_request(query, body, headers):
    environ = {
        "REQUEST_METHOD": "POST" if body else "GET",
        "HTTP_HOST": "example.com",
        "PATH_INFO": "/userinfo",
        "QUERY_STRING": query,
        "CONTENT_TYPE": "application/x-www-form-urlencoded",
        "CONTENT_LENGTH": str(len(body)) if body else "",
        "wsgi.input": io.BytesIO(body.encode()),
        **headers,
    }
    provider = _pop_provider()

    request = provider.parse_request(environ)

    assert request["headers"]["Content-Length"] == environ["CONTENT_LENGTH"]
    assert request.get("body", "") == body
    assert provider._parse_access_token(request) == "tok"
    assert provider._parse_signature(request) == "sig"
