"""PKCE (RFC 7636) with the Consumer classes: begin() sends the code_challenge, complete() the code_verifier."""

import base64
import copy
import hashlib
from urllib.parse import parse_qs, urlparse

import pytest
import responses

from oic.oauth2.consumer import Consumer as OauthConsumer
from oic.oic.consumer import Consumer as OicConsumer
from oic.utils.authn.client import CLIENT_AUTHN_METHOD
from oic.utils.session_backend import DictSessionBackend
from oic.utils.settings import OauthConsumerSettings, OicClientSettings

AUTHORIZATION_ENDPOINT = "https://example.com/authorization"
TOKEN_ENDPOINT = "https://example.com/token"
SERVER_INFO = {
    "issuer": "https://example.com",
    "authorization_endpoint": AUTHORIZATION_ENDPOINT,
    "token_endpoint": TOKEN_ENDPOINT,
}
PKCE_CONFIG = {"code_challenge": {"method": "S256", "length": 64}}


class CopyingSessionBackend(DictSessionBackend):
    """Store a copy of the code verifiers, as a real session database serialises what it saves."""

    def __setitem__(self, key, value):
        if isinstance(value, dict) and "code_verifiers" in value:
            value = {**value, "code_verifiers": copy.deepcopy(value["code_verifiers"])}
        self.storage[key] = value


def _saved_verifiers(session_db):
    """The code verifiers of all saved sessions, as (session key, state) pairs."""
    return [
        (key, state)
        for key, session in session_db.storage.items()
        if isinstance(session, dict)
        for state in session.get("code_verifiers", {})
    ]


def _s256(verifier):
    return base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode("ascii")


def _query(url):
    return {k: v[0] for k, v in parse_qs(urlparse(url).query).items()}


def _add_token_response(rsps, state):
    rsps.add(
        responses.POST,
        TOKEN_ENDPOINT,
        content_type="application/json",
        json={"access_token": "token", "token_type": "Bearer", "state": state},
    )


def _token_request(rsps):
    return {k: v[0] for k, v in parse_qs(rsps.calls[-1].request.body).items()}


class OauthFlow:
    """Drive oic.oauth2.consumer.Consumer through begin() and complete()."""

    settings_cls = OauthConsumerSettings

    def __init__(self, config, settings=None):
        self.config = config
        self.settings = settings

    def consumer(self, session_db):
        return OauthConsumer(
            session_db,
            settings=self.settings,
            client_config={"client_id": "client_1", "config": dict(self.config)},
            server_info=SERVER_INFO,
            authz_page="/authz",
            response_type="code",
            scope=["openid"],
            flow_type="code",
        )

    def begin(self, consumer):
        return consumer.begin("https://rp.example.com", "https://rp.example.com/login")

    def complete(self, consumer, state):
        consumer.complete("code=code&state={}".format(state), state)


class OicFlow:
    """Drive oic.oic.consumer.Consumer through begin(), parse_authz() and complete()."""

    settings_cls = OicClientSettings

    def __init__(self, config, settings=None):
        self.config = config
        self.settings = settings

    def consumer(self, session_db):
        client_config = {
            "client_id": "client_1",
            "client_authn_method": CLIENT_AUTHN_METHOD,
            "config": dict(self.config),
        }
        if self.settings is not None:
            client_config["settings"] = self.settings
        consumer = OicConsumer(
            session_db,
            {"authz_page": "authz", "scope": ["openid"], "response_type": "code"},
            client_config,
            SERVER_INFO,
        )
        consumer.authorization_endpoint = AUTHORIZATION_ENDPOINT
        consumer.token_endpoint = TOKEN_ENDPOINT
        consumer.client_secret = "hemlig"
        return consumer

    def begin(self, consumer):
        return consumer.begin(path="https://rp.example.com")

    def complete(self, consumer, state):
        consumer.parse_authz(query="code=code&state={}".format(state))
        consumer.complete(state)


@pytest.fixture(params=[OauthFlow, OicFlow], ids=["oauth2", "oic"])
def flow_cls(request):
    return request.param


@pytest.fixture
def flow(flow_cls):
    """A Consumer flow with PKCE switched on in the client configuration."""
    return flow_cls(PKCE_CONFIG)


def test_begin_sends_code_challenge(flow):
    consumer = flow.consumer(DictSessionBackend())

    _, location = flow.begin(consumer)

    authz_request = _query(location)
    assert authz_request["code_challenge_method"] == "S256"
    assert "code_challenge" in authz_request


def test_complete_sends_matching_code_verifier(flow):
    consumer = flow.consumer(DictSessionBackend())
    state, location = flow.begin(consumer)

    with responses.RequestsMock() as rsps:
        _add_token_response(rsps, state)
        flow.complete(consumer, state)
        token_request = _token_request(rsps)

    assert _s256(token_request["code_verifier"]) == _query(location)["code_challenge"]


def test_complete_in_another_instance_with_shared_session_db(flow):
    # The Consumers keep their state in the session database, so another instance can complete the flow
    session_db = DictSessionBackend()
    state, location = flow.begin(flow.consumer(session_db))
    other = flow.consumer(session_db)

    with responses.RequestsMock() as rsps:
        _add_token_response(rsps, state)
        flow.complete(other, state)
        token_request = _token_request(rsps)

    assert _s256(token_request["code_verifier"]) == _query(location)["code_challenge"]


def test_no_pkce_without_configuration(flow_cls):
    flow = flow_cls({})
    consumer = flow.consumer(DictSessionBackend())
    state, location = flow.begin(consumer)

    with responses.RequestsMock() as rsps:
        _add_token_response(rsps, state)
        flow.complete(consumer, state)
        token_request = _token_request(rsps)

    assert "code_challenge" not in _query(location)
    assert "code_verifier" not in token_request


def test_session_saves_only_its_own_verifier(flow):
    session_db = CopyingSessionBackend()
    consumer = flow.consumer(session_db)
    first, _ = flow.begin(consumer)
    second, _ = flow.begin(consumer)

    saved = _saved_verifiers(session_db)
    assert sorted(saved) == sorted([(first, first), (second, second)])


def test_verifier_removed_from_session_after_complete(flow):
    session_db = CopyingSessionBackend()
    consumer = flow.consumer(session_db)
    state, _ = flow.begin(consumer)
    assert _saved_verifiers(session_db)

    with responses.RequestsMock() as rsps:
        _add_token_response(rsps, state)
        flow.complete(consumer, state)

    assert _saved_verifiers(session_db) == []


def test_verifier_removed_from_session_after_complete_with_session_state():
    session_db = CopyingSessionBackend()
    flow = OicFlow(PKCE_CONFIG)
    consumer = flow.consumer(session_db)
    state, _ = flow.begin(consumer)
    consumer.parse_authz(query="code=code&state={}".format(state))

    with responses.RequestsMock() as rsps:
        _add_token_response(rsps, state)
        consumer.complete(state, session_state="session_1")

    assert _saved_verifiers(session_db) == []


@pytest.mark.parametrize("code_challenge", [{}, {"method": "S256"}], ids=["empty", "method_only"])
def test_default_code_challenge_settings(flow_cls, code_challenge):
    # An empty code_challenge setting switches PKCE on, with the defaults
    flow = flow_cls({"code_challenge": code_challenge})
    consumer = flow.consumer(DictSessionBackend())
    state, location = flow.begin(consumer)

    with responses.RequestsMock() as rsps:
        _add_token_response(rsps, state)
        flow.complete(consumer, state)
        token_request = _token_request(rsps)

    authz_request = _query(location)
    assert authz_request["code_challenge_method"] == "S256"
    assert _s256(token_request["code_verifier"]) == authz_request["code_challenge"]
    assert len(token_request["code_verifier"]) == 64


@pytest.mark.parametrize("code_challenge", [None, False], ids=["none", "false"])
def test_no_pkce_when_switched_off(flow_cls, code_challenge):
    flow = flow_cls({"code_challenge": code_challenge})
    consumer = flow.consumer(DictSessionBackend())
    state, location = flow.begin(consumer)

    with responses.RequestsMock() as rsps:
        _add_token_response(rsps, state)
        flow.complete(consumer, state)
        token_request = _token_request(rsps)

    assert "code_challenge" not in _query(location)
    assert "code_verifier" not in token_request
    assert _saved_verifiers(consumer.sdb) == []


def test_code_verifier_store_is_used(flow_cls):
    store: dict[str, str] = {}
    flow = flow_cls(PKCE_CONFIG, settings=flow_cls.settings_cls(code_verifier_store=store))
    consumer = flow.consumer(CopyingSessionBackend())
    state, location = flow.begin(consumer)

    assert set(store) == {state}
    # The verifier is in the store, not in the session
    assert _saved_verifiers(consumer.sdb) == []

    with responses.RequestsMock() as rsps:
        _add_token_response(rsps, state)
        flow.complete(consumer, state)
        token_request = _token_request(rsps)

    assert _s256(token_request["code_verifier"]) == _query(location)["code_challenge"]
    assert store == {}


def test_code_verifier_store_shared_between_consumers(flow_cls):
    store: dict[str, str] = {}
    session_db = CopyingSessionBackend()

    def new_flow():
        return flow_cls(PKCE_CONFIG, settings=flow_cls.settings_cls(code_verifier_store=store))

    first = new_flow()
    state, location = first.begin(first.consumer(session_db))
    second = new_flow()

    with responses.RequestsMock() as rsps:
        _add_token_response(rsps, state)
        second.complete(second.consumer(session_db), state)
        token_request = _token_request(rsps)

    assert _s256(token_request["code_verifier"]) == _query(location)["code_challenge"]


def test_session_does_not_contain_the_settings():
    # The settings are configuration, not session data. They may hold the shared verifier store.
    store: dict[str, str] = {}
    flow = OicFlow(PKCE_CONFIG, settings=OicClientSettings(code_verifier_store=store))
    session_db = CopyingSessionBackend()
    state, _ = flow.begin(flow.consumer(session_db))

    assert "settings" not in session_db[state]
