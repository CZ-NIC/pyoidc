import os
from urllib.parse import parse_qs

import pytest

from oic.jose import key_from_pem, key_from_secret
from oic.oauth2.message import Message
from oic.oic.claims_provider import (
    ClaimsClient,
    ClaimsServer,
    UserClaimsRequest,
    UserClaimsResponse,
    UserInfoClaimsRequest,
)
from oic.oic.message import OpenIDSchema
from oic.utils.authn.client import verify_client
from oic.utils.claims import ClaimsMode
from oic.utils.keystore import KeyStore, KeyStoreError
from oic.utils.userinfo import UserInfo

__author__ = "rohe0002"


def _eq(l1, l2):
    return set(l1) == set(l2)


def query_string_compare(query_str1, query_str2):
    return parse_qs(query_str1) == parse_qs(query_str2)


class TestClaimsClient:
    @pytest.fixture(autouse=True)
    def create_claims_client(self):
        self.cc = ClaimsClient(client_id="client_1")
        self.cc.client_secret = "hemlig"
        self.cc.userclaims_endpoint = "https://example.com/claims"  # type: ignore

    def test_construct_UserClaimsRequest(self):
        req = self.cc.construct_UserClaimsRequest(
            request_args={"sub": "norah", "claims_names": ["gender", "birthdate"]}
        )

        assert isinstance(req, UserClaimsRequest)
        assert _eq(req.keys(), ["client_secret", "claims_names", "sub", "client_id"])
        assert req["sub"] == "norah"
        assert req["client_id"] == "client_1"

    def test_verify_keys(self):
        own, issuer = key_from_secret(b"own-secret-own-secret"), key_from_secret(b"claims-secret-claims")
        self.cc.keyjar.add_keys("", [own])
        self.cc.keyjar.add_keys("https://example.com", [issuer])
        keys = self.cc._verify_keys("https://example.com/claims")
        assert keys[0] is issuer
        assert own in keys

    def test_verify_keys_longest_issuer(self):
        short, long = key_from_secret(b"short-secret-short-secret"), key_from_secret(b"long-secret-long-secret")
        self.cc.keyjar.add_keys("https://example.com/safe", [short])
        self.cc.keyjar.add_keys("https://example.com/safe_long_issuer", [long])
        keys = self.cc._verify_keys("https://example.com/safe_long_issuer/claims")
        assert long in keys
        assert short not in keys

    def test_verify_keys_unknown_issuer(self):
        with pytest.raises(KeyStoreError):
            self.cc._verify_keys("https://other.example.com/claims")

    def test_request_info(self):
        request_args = {"sub": "norah", "claims_names": ["gender", "birthdate"]}

        uri, body, headers, ucr = self.cc.request_info(UserClaimsRequest, method="POST", request_args=request_args)
        assert uri == "https://example.com/claims"
        assert query_string_compare(
            body,
            "claims_names=gender+birthdate&sub=norah&client_id=client_1&client_secret=hemlig",
        )


def user_info(oicsrv, userdb, sub, client_id="", user_info_claims=None):
    identity = userdb[sub]
    if user_info_claims:
        result = {}
        for key, restr in user_info_claims["claims"].items():
            try:
                result[key] = identity[key]
            except KeyError as err:
                if restr == {"essential": True}:
                    raise Exception("Missing property '{}'".format(key)) from err
    else:
        result = identity

    return OpenIDSchema(**result)


USERDB = {"diana": {"birthdate": "02/14/2012", "gender": "female"}}


class TestUserClaimsResponse:
    def test_init(self):
        info = user_info(None, USERDB, "diana")

        keys = [key_from_secret(b"hemlig")]
        cresp = UserClaimsResponse(jwt=info.to_jwt(key=keys, algorithm="HS256"), claims_names=list(info.keys()))

        assert _eq(list(cresp.keys()), ["jwt", "claims_names"])
        assert _eq(cresp["claims_names"], ["gender", "birthdate"])
        assert "jwt" in cresp


class TestClaimsServer:
    USER2MODE = {"diana": "aggregate", "upper": "distribute", "babs": "aggregate"}
    CDB = {"client_1": {"client_secret": "hemlig"}}

    @pytest.fixture(autouse=True)
    def create_claims_server(self, keyjar, session_db):
        self.srv = ClaimsServer(
            "pyoicserv",
            session_db,
            TestClaimsServer.CDB,
            UserInfo(USERDB),
            verify_client,
            keyjar=keyjar,
            dist_claims_mode=ClaimsMode(TestClaimsServer.USER2MODE),
        )

    def test_claims_endpoint(self):
        cc = ClaimsClient(client_id="client_1")
        cc.client_secret = "hemlig"
        req = cc.construct_UserClaimsRequest(request_args={"sub": "diana", "claims_names": ["gender", "birthdate"]})

        resp = self.srv.claims_endpoint(req.to_urlencoded(), "")

        ucr = UserClaimsResponse().deserialize(resp.message, "json")
        ucr.verify(keyjar=self.srv.keyjar)

        assert _eq(ucr["claims_names"], ["gender", "birthdate"])
        assert "jwt" in ucr

    def test_claims_endpoint_aggregated_jwt_verifies(self):
        cc = ClaimsClient(client_id="client_1")
        cc.client_secret = "hemlig"
        req = cc.construct_UserClaimsRequest(request_args={"sub": "diana", "claims_names": ["gender", "birthdate"]})

        resp = self.srv.claims_endpoint(req.to_urlencoded(), "")
        ucr = UserClaimsResponse().deserialize(resp.message, "json")

        claims = Message().from_jwt(ucr["jwt"], keyjar=self.srv.keyjar)
        assert claims.jws_header["alg"] == "RS256"
        assert claims["gender"] == "female"
        assert claims["birthdate"] == "02/14/2012"

    def test_client_secret_added_as_signing_key(self):
        keys = self.srv.srvmethod.keyjar.keys("client_1")
        assert [(key.kty, key.use) for key in keys] == [("oct", "sig")]

    def test_claims_info_endpoint(self):
        self.srv.info_store["access_token"] = {
            "sub": "some_sub",
            "gender": "neutral",
            "birthdate": "someday",
            "claims_names": ["gender", "birthdate"],
        }
        req = UserInfoClaimsRequest(access_token="access_token")
        resp = self.srv.claims_info_endpoint(req.to_urlencoded(), "")

        ucr = UserClaimsResponse().deserialize(resp.message, "json")
        ucr.verify()
        assert _eq(ucr["claims_names"], ["gender", "birthdate"])

    @pytest.fixture
    def keyjar(self) -> KeyStore:
        base_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "data/keys"))
        with open(os.path.join(base_path, "rsa.key"), "rb") as f:
            rsakey = key_from_pem(f.read())
        keyjar = KeyStore()
        keyjar.add_secret("client1", b"abcdefghijklmnop", use="sig")
        keyjar.add_keys("client1", [rsakey])
        keyjar.add_keys("", [rsakey])
        return keyjar
