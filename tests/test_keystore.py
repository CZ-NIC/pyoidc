import gzip
import itertools
import json
import logging
import socket
import threading
import time
from pathlib import Path
from typing import Any

import pytest
import requests
import responses
from freezegun import freeze_time

from oic.exception import PyoidcError
from oic.jose import BadSignature, Key, KeyFormatError, key_from_jwk, key_from_pem, key_from_secret, sign, verify
from oic.utils import keystore
from oic.utils.keystore import MAX_JWKS_SIZE, FetchedJWKS, JWKSFetcher, KeyStore, KeyStoreError

BASE_PATH = Path(__file__).parent
ISSUER = "https://op.example.com"
JWKS_URI = "https://op.example.com/jwks"
JWKS0: dict[str, Any] = json.loads((BASE_PATH / "jwks/jwks0.json").read_text())
RSA_KEY = key_from_pem((BASE_PATH / "data/keys/rsa.key").read_bytes())


def _jwk(kid: str, private: bool = False) -> dict[str, Any]:
    return {**RSA_KEY.to_dict(private), "kid": kid}


def _jwks(*kids: str) -> dict[str, Any]:
    return {"keys": [_jwk(kid) for kid in kids]}


def _kids(keys: list[Key]) -> list[str | None]:
    return [key.kid for key in keys]


@pytest.fixture
def no_ca_bundle_env(monkeypatch):
    # requests replaces verify=True with these CA bundle paths before responses records the call
    monkeypatch.delenv("REQUESTS_CA_BUNDLE", raising=False)
    monkeypatch.delenv("CURL_CA_BUNDLE", raising=False)


@pytest.fixture(params=["read1", "iter_content"])
def body_reader(request, monkeypatch):
    if request.param == "iter_content":
        # urllib3 < 2 responses have no read1, so the body is read through iter_content
        build_response = requests.adapters.HTTPAdapter.build_response

        class NoRead1:
            def __init__(self, raw):
                self._raw = raw

            def __getattr__(self, name):
                if name == "read1":
                    raise AttributeError(name)
                return getattr(self._raw, name)

        def build_response_without_read1(adapter, req, resp):
            response = build_response(adapter, req, resp)
            response.raw = NoRead1(response.raw)
            return response

        monkeypatch.setattr(requests.adapters.HTTPAdapter, "build_response", build_response_without_read1)


def _remote_store(**kwargs: Any) -> KeyStore:
    store = KeyStore(**kwargs)
    store.add_jwks_uri(ISSUER, JWKS_URI)
    return store


def test_error_hierarchy():
    assert issubclass(KeyStoreError, PyoidcError)


def test_options_are_keyword_only():
    with pytest.raises(TypeError):
        KeyStore(JWKSFetcher())  # type: ignore[misc]
    with pytest.raises(TypeError):
        JWKSFetcher(False)  # type: ignore[misc]


def test_fetcher_standalone():
    fetcher = JWKSFetcher()
    with responses.RequestsMock() as rsps:
        rsps.add(responses.GET, JWKS_URI, json=_jwks("a"), headers={"ETag": '"v1"'})
        rsps.add(
            responses.GET,
            JWKS_URI,
            status=304,
            match=[responses.matchers.header_matcher({"If-None-Match": '"v1"'})],
        )
        assert fetcher.fetch(JWKS_URI) == FetchedJWKS(_jwks("a")["keys"], '"v1"')
        assert fetcher.fetch(JWKS_URI, '"v1"') is None


def test_fetcher_rejects_insecure_uri():
    with pytest.raises(KeyStoreError, match="https"):
        JWKSFetcher().fetch("http://op.example.com/jwks")


def test_custom_fetcher_used():
    class StaticFetcher(JWKSFetcher):
        def fetch(self, uri: str, etag: str | None = None) -> FetchedJWKS | None:
            return FetchedJWKS(_jwks(uri.rsplit("/", 1)[-1])["keys"], None)

    store = KeyStore(fetcher=StaticFetcher())
    store.add_jwks_uri(ISSUER, "https://op.example.com/static")
    assert _kids(store.keys(ISSUER)) == ["static"]


def test_local_keys_in_input_order():
    store = KeyStore()
    store.add_jwks(ISSUER, {"keys": [_jwk("b"), *JWKS0["keys"], _jwk("a")]})
    assert _kids(store.keys(ISSUER)) == ["b", "abc", "a"]


def test_local_keys_from_json_string_and_key_objects():
    store = KeyStore()
    store.add_jwks(ISSUER, json.dumps(_jwks("a")))
    store.add_keys(ISSUER, [RSA_KEY])
    assert _kids(store.keys(ISSUER)) == ["a", None]


def test_add_keys_skips_duplicates():
    store = KeyStore()
    store.add_jwks(ISSUER, _jwks("a", "b", "a"))
    store.add_jwks(ISSUER, _jwks("a"))
    store.add_keys(ISSUER, [RSA_KEY, RSA_KEY])
    assert _kids(store.keys(ISSUER)) == ["a", "b", None]


def test_add_keys_duplicate_keeps_inactive_state():
    store = KeyStore()
    store.add_jwks(ISSUER, _jwks("a"))
    store.deactivate(ISSUER, "a")
    store.add_jwks(ISSUER, _jwks("a"))
    assert store.keys(ISSUER) == []
    assert _kids(store.keys(ISSUER, include_inactive=True)) == ["a"]


def test_local_jwks_skips_invalid_key(caplog):
    store = KeyStore()
    with caplog.at_level(logging.WARNING, logger="oic.utils.keystore"):
        store.add_jwks(ISSUER, {"keys": [_jwk("a"), {"kty": "RSA"}]})
    assert _kids(store.keys(ISSUER)) == ["a"]
    assert "Skipping key" in caplog.text


def test_jwks_skips_unsupported_key_types_quietly(caplog):
    store = _remote_store()
    jwks = json.loads((BASE_PATH / "jwks/jwks_akp.json").read_text())
    with caplog.at_level(logging.DEBUG, logger="oic.utils.keystore"), responses.RequestsMock() as rsps:
        rsps.add(responses.GET, JWKS_URI, json=jwks)
        store.add_jwks("", jwks)
        store.load_provider_keys("https://rp.example.com", {"jwks": jwks})
        assert _kids(store.keys(ISSUER)) == ["rsa", "ec"]
    assert _kids(store.keys("")) == ["rsa", "ec"]
    assert _kids(store.keys("https://rp.example.com")) == ["rsa", "ec"]
    assert {record.levelno for record in caplog.records} == {logging.DEBUG}
    assert "Unsupported key type: AKP" in caplog.text


@pytest.mark.parametrize("jwks", ["not json", "[]", {"keys": "not a list"}, {}], ids=["json", "array", "keys", "empty"])
def test_bad_local_jwks(jwks):
    store = KeyStore()
    with pytest.raises(KeyFormatError):
        store.add_jwks(ISSUER, jwks)
    assert ISSUER not in store


def test_secret():
    store = KeyStore()
    store.add_secret("", b"s3cr3t")
    keys = store.keys("")
    assert len(keys) == 1
    assert keys[0].kty == "oct"
    assert keys[0].use is None


def test_secret_with_use():
    store = KeyStore()
    store.add_secret("", b"s3cr3t", use="sig")
    assert store.keys("")[0].use == "sig"


def test_secret_with_use_keeps_secret_origin():
    store = KeyStore()
    store.add_secret("", b"s3cr3t", use="enc")
    key = store.keys("")[0]
    assert key.use == "enc"
    assert key.from_secret


def test_secret_rejects_asymmetric_material():
    store = KeyStore()
    with pytest.raises(KeyFormatError):
        store.add_secret("", (BASE_PATH / "data/keys/rsa.key").read_bytes())


def test_secret_replaces_previous_secret():
    store = KeyStore()
    store.add_secret(ISSUER, b"old")
    store.add_secret(ISSUER, b"new")
    assert verify(sign(b"payload", key_from_secret(b"new"), "HS256"), store.keys(ISSUER), ["HS256"]) == b"payload"
    with pytest.raises(BadSignature):
        verify(sign(b"payload", key_from_secret(b"old"), "HS256"), store.keys(ISSUER), ["HS256"])


def test_secret_with_other_use_kept():
    store = KeyStore()
    store.add_secret(ISSUER, b"a", use="sig")
    store.add_secret(ISSUER, b"b", use="enc")
    assert [key.use for key in store.keys(ISSUER)] == ["sig", "enc"]


def test_secret_keeps_jwks_oct_key():
    store = KeyStore()
    store.add_jwks(ISSUER, {"keys": [{**key_from_secret(b"jwks").to_dict(private=True), "kid": "oct"}]})
    store.add_secret(ISSUER, b"secret")
    assert _kids(store.keys(ISSUER)) == ["oct", None]


def test_own_oct_key_from_jwks():
    store = KeyStore()
    store.add_jwks("", {"keys": [{**key_from_secret(b"own").to_dict(private=True), "kid": "oct"}]})
    assert [(key.kid, key.kty) for key in store.keys("")] == [("oct", "oct")]


def test_own_keys_not_mixed_into_issuer():
    store = KeyStore()
    store.add_secret("", b"s3cr3t")
    store.add_jwks(ISSUER, _jwks("a"))
    assert _kids(store.keys(ISSUER)) == ["a"]


def test_unknown_issuer():
    store = KeyStore()
    assert store.keys("https://x") == []
    assert "https://x" not in store
    assert store.key_by_kid("https://x", "a") is None


def test_issuers():
    store = KeyStore()
    store.add_secret("", b"s3cr3t")
    store.add_jwks(ISSUER, _jwks("a"))
    assert store.issuers() == ["", ISSUER]
    assert "" in store
    assert ISSUER in store


@pytest.mark.parametrize("stored,lookup", [(ISSUER + "/", ISSUER), (ISSUER, ISSUER + "/")])
def test_trailing_slash(stored, lookup):
    store = KeyStore()
    store.add_jwks(stored, _jwks("a"))
    assert _kids(store.keys(lookup)) == ["a"]
    assert lookup in store
    store.add_jwks(lookup, _jwks("b"))
    assert store.issuers() == [stored]
    assert _kids(store.keys(stored)) == ["a", "b"]


def test_own_issuer_has_no_slash_variant():
    store = KeyStore()
    store.add_jwks("/", _jwks("a"))
    assert store.keys("") == []
    assert "" not in store


def test_slash_issuer_does_not_resolve_to_own_keys():
    store = KeyStore()
    store.add_secret("", b"s3cr3t")
    assert store.keys("/") == []
    assert "/" not in store
    store.add_jwks("/", _jwks("a"))
    assert len(store.keys("")) == 1
    assert store.issuers() == ["", "/"]


def test_remote_first_use():
    store = _remote_store()
    with responses.RequestsMock() as rsps:
        rsps.add(responses.GET, JWKS_URI, json=_jwks("a", "b"))
        assert _kids(store.keys(ISSUER)) == ["a", "b"]
        assert len(rsps.calls) == 1


def test_remote_after_local_keys():
    store = _remote_store()
    store.add_jwks(ISSUER, _jwks("local"))
    with responses.RequestsMock() as rsps:
        rsps.add(responses.GET, JWKS_URI, json=_jwks("remote"))
        assert _kids(store.keys(ISSUER)) == ["local", "remote"]


def test_remote_cached():
    store = _remote_store()
    with freeze_time("2026-01-01") as frozen, responses.RequestsMock() as rsps:
        rsps.add(responses.GET, JWKS_URI, json=_jwks("a"))
        store.keys(ISSUER)
        frozen.tick(299)
        assert _kids(store.keys(ISSUER)) == ["a"]
        assert len(rsps.calls) == 1


def test_remote_expired_not_modified():
    store = _remote_store()
    with freeze_time("2026-01-01") as frozen, responses.RequestsMock() as rsps:
        rsps.add(responses.GET, JWKS_URI, json=_jwks("a"), headers={"ETag": '"v1"'})
        rsps.add(responses.GET, JWKS_URI, status=304)
        store.keys(ISSUER)
        frozen.tick(301)
        assert _kids(store.keys(ISSUER)) == ["a"]
        assert len(rsps.calls) == 2
        assert "If-None-Match" not in rsps.calls[0].request.headers
        assert rsps.calls[1].request.headers["If-None-Match"] == '"v1"'
        frozen.tick(299)
        store.keys(ISSUER)
        assert len(rsps.calls) == 2


def test_remote_expired_new_content():
    store = _remote_store()
    with freeze_time("2026-01-01") as frozen, responses.RequestsMock() as rsps:
        rsps.add(responses.GET, JWKS_URI, json=_jwks("a"))
        rsps.add(responses.GET, JWKS_URI, json=_jwks("b"))
        store.keys(ISSUER)
        frozen.tick(301)
        assert _kids(store.keys(ISSUER)) == ["b"]


def test_custom_cache_time():
    store = _remote_store(cache_time=10)
    with freeze_time("2026-01-01") as frozen, responses.RequestsMock() as rsps:
        rsps.add(responses.GET, JWKS_URI, json=_jwks("a"))
        rsps.add(responses.GET, JWKS_URI, json=_jwks("b"))
        store.keys(ISSUER)
        frozen.tick(11)
        assert _kids(store.keys(ISSUER)) == ["b"]


@pytest.mark.parametrize(
    "response",
    [{"status": 500}, {"body": requests.ConnectionError("down")}],
    ids=["http-500", "exception"],
)
def test_remote_failure_keeps_keys(response, caplog):
    store = _remote_store()
    with freeze_time("2026-01-01") as frozen, responses.RequestsMock() as rsps:
        rsps.add(responses.GET, JWKS_URI, json=_jwks("a"), headers={"ETag": '"v1"'})
        rsps.add(responses.GET, JWKS_URI, **response)
        rsps.add(responses.GET, JWKS_URI, status=304)
        store.keys(ISSUER)
        frozen.tick(301)
        with caplog.at_level(logging.WARNING, logger="oic.utils.keystore"):
            assert _kids(store.keys(ISSUER)) == ["a"]
        assert len([record for record in caplog.records if record.name == "oic.utils.keystore"]) == 1
        frozen.tick(59)
        assert _kids(store.keys(ISSUER)) == ["a"]
        assert store.key_by_kid(ISSUER, "x") is None
        assert len(rsps.calls) == 2
        frozen.tick(1)
        assert _kids(store.keys(ISSUER)) == ["a"]
        assert rsps.calls[2].request.headers["If-None-Match"] == '"v1"'


@pytest.mark.parametrize(
    "response",
    [{"status": 500}, {"body": requests.ConnectionError("down")}, {"body": "not json"}],
    ids=["http-500", "exception", "malformed"],
)
def test_refresh_failure_raises(response):
    store = _remote_store()
    with responses.RequestsMock() as rsps:
        rsps.add(responses.GET, JWKS_URI, json=_jwks("a"))
        rsps.add(responses.GET, JWKS_URI, **response)
        store.keys(ISSUER)
        with pytest.raises(KeyStoreError):
            store.refresh(ISSUER)
        assert _kids(store.keys(ISSUER)) == ["a"]
        assert len(rsps.calls) == 2


def test_remote_first_fetch_failure(caplog):
    store = _remote_store()
    store.add_jwks(ISSUER, _jwks("local"))
    with responses.RequestsMock() as rsps, caplog.at_level(logging.WARNING, logger="oic.utils.keystore"):
        rsps.add(responses.GET, JWKS_URI, status=500)
        assert _kids(store.keys(ISSUER)) == ["local"]
        assert len(rsps.calls) == 1
    assert len([record for record in caplog.records if record.name == "oic.utils.keystore"]) == 1


def test_failing_source_alongside_others():
    other_uri = "https://other.example.com/jwks"
    store = KeyStore()
    store.add_jwks(ISSUER, _jwks("local"))
    store.add_jwks_uri(ISSUER, JWKS_URI)
    store.add_jwks_uri(ISSUER, other_uri)
    with responses.RequestsMock() as rsps:
        rsps.add(responses.GET, JWKS_URI, status=500)
        rsps.add(responses.GET, other_uri, json=_jwks("other"))
        assert _kids(store.keys(ISSUER)) == ["local", "other"]
        assert store.key_by_kid(ISSUER, "local") is not None
        assert [key["kid"] for key in store.export_jwks(ISSUER)["keys"]] == ["local", "other"]
        with pytest.raises(KeyStoreError):
            store.refresh(ISSUER)
        assert [call.request.url for call in rsps.calls] == [JWKS_URI, other_uri, JWKS_URI, other_uri]


@pytest.mark.parametrize(
    "body",
    ["not json", json.dumps({"no": "keys"}), json.dumps({"keys": "nope"}), json.dumps([1])],
    ids=["not-json", "no-keys", "keys-not-list", "not-object"],
)
def test_remote_malformed_keeps_keys(body):
    store = _remote_store()
    with freeze_time("2026-01-01") as frozen, responses.RequestsMock() as rsps:
        rsps.add(responses.GET, JWKS_URI, json=_jwks("a"), headers={"ETag": '"v1"'})
        rsps.add(responses.GET, JWKS_URI, body=body)
        rsps.add(responses.GET, JWKS_URI, status=304)
        store.keys(ISSUER)
        frozen.tick(301)
        assert _kids(store.keys(ISSUER)) == ["a"]
        frozen.tick(59)
        store.keys(ISSUER)
        assert len(rsps.calls) == 2
        frozen.tick(1)
        assert _kids(store.keys(ISSUER)) == ["a"]
        assert rsps.calls[2].request.headers["If-None-Match"] == '"v1"'


def test_remote_deeply_nested_body_keeps_keys():
    store = _remote_store()
    with freeze_time("2026-01-01") as frozen, responses.RequestsMock() as rsps:
        rsps.add(responses.GET, JWKS_URI, json=_jwks("a"))
        rsps.add(responses.GET, JWKS_URI, body="[" * 100000 + "]" * 100000)
        store.keys(ISSUER)
        frozen.tick(301)
        assert _kids(store.keys(ISSUER)) == ["a"]
        assert len(rsps.calls) == 2


def test_remote_bad_entry_skipped(caplog):
    store = _remote_store()
    with responses.RequestsMock() as rsps, caplog.at_level(logging.WARNING, logger="oic.utils.keystore"):
        rsps.add(responses.GET, JWKS_URI, json={"keys": [_jwk("a"), {"kty": "RSA", "kid": "b"}, "junk"]})
        assert _kids(store.keys(ISSUER)) == ["a"]
    assert len([record for record in caplog.records if record.levelno == logging.WARNING]) == 2


@pytest.mark.usefixtures("body_reader")
def test_remote_oversize_keeps_keys(caplog):
    store = _remote_store()
    with responses.RequestsMock() as rsps, caplog.at_level(logging.WARNING, logger="oic.utils.keystore"):
        rsps.add(responses.GET, JWKS_URI, json=_jwks("a"))
        rsps.add(responses.GET, JWKS_URI, body=b" " * MAX_JWKS_SIZE + json.dumps(_jwks("b")).encode())
        store.keys(ISSUER)
        with pytest.raises(KeyStoreError, match="exceeds"):
            store.refresh(ISSUER)
        assert _kids(store.keys(ISSUER)) == ["a"]
        assert len(rsps.calls) == 2


@pytest.mark.usefixtures("body_reader")
def test_remote_gzip():
    store = _remote_store()
    with responses.RequestsMock() as rsps:
        rsps.add(
            responses.GET,
            JWKS_URI,
            body=gzip.compress(json.dumps(_jwks("a")).encode()),
            headers={"Content-Encoding": "gzip"},
            content_type="application/json",
        )
        assert _kids(store.keys(ISSUER)) == ["a"]


@pytest.mark.usefixtures("body_reader")
def test_remote_gzip_oversize_rejected():
    store = _remote_store()
    with responses.RequestsMock() as rsps:
        rsps.add(
            responses.GET,
            JWKS_URI,
            body=gzip.compress(b" " * MAX_JWKS_SIZE + json.dumps(_jwks("a")).encode()),
            headers={"Content-Encoding": "gzip"},
        )
        with pytest.raises(KeyStoreError, match="exceeds"):
            store.refresh(ISSUER)
        assert store.keys(ISSUER) == []


@pytest.mark.usefixtures("body_reader")
def test_remote_deadline_exceeded(monkeypatch):
    store = _remote_store(fetcher=JWKSFetcher(timeout=(3, 4)))
    clock = itertools.count(step=10)
    monkeypatch.setattr(keystore, "monotonic", lambda: next(clock))
    with responses.RequestsMock() as rsps:
        rsps.add(responses.GET, JWKS_URI, json=_jwks("a"))
        with pytest.raises(KeyStoreError, match="timed out"):
            store.refresh(ISSUER)
        assert store.keys(ISSUER) == []


def test_remote_deadline_slow_drip():
    """A server sending a byte at a time below the read timeout cannot hold the fetch past the deadline."""
    server = socket.create_server(("127.0.0.1", 0))
    stop = threading.Event()

    def drip():
        conn, _ = server.accept()
        with conn:
            conn.recv(4096)
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100000\r\n\r\n")
            for _ in range(50):  # about 5 seconds, then give up
                if stop.wait(0.1):
                    return
                try:
                    conn.sendall(b" ")
                except OSError:
                    return

    thread = threading.Thread(target=drip, daemon=True)
    thread.start()
    store = KeyStore(fetcher=JWKSFetcher(timeout=0.5, allow_insecure_localhost=True))
    store.add_jwks_uri(ISSUER, "http://localhost:{}/jwks".format(server.getsockname()[1]))
    start = time.monotonic()
    try:
        with pytest.raises(KeyStoreError, match="timed out"):
            store.refresh(ISSUER)
    finally:
        stop.set()
        thread.join()
        server.close()
    assert time.monotonic() - start < 2


def test_remote_skips_peer_oct_key(caplog):
    store = _remote_store()
    oct_jwk = {**key_from_secret(b"published").to_dict(private=True), "kid": "oct"}
    with responses.RequestsMock() as rsps, caplog.at_level(logging.WARNING, logger="oic.utils.keystore"):
        rsps.add(responses.GET, JWKS_URI, json={"keys": [_jwk("a"), oct_jwk]})
        assert _kids(store.keys(ISSUER)) == ["a"]
    assert "symmetric" in caplog.text


def test_remote_strips_peer_private_members():
    store = _remote_store()
    with responses.RequestsMock() as rsps:
        rsps.add(responses.GET, JWKS_URI, json={"keys": [{**_jwk("a", private=True), "use": "sig", "alg": "RS256"}]})
        assert [key.to_dict(private=True) for key in store.keys(ISSUER)] == [
            {**_jwk("a"), "use": "sig", "alg": "RS256"}
        ]


def test_key_by_kid():
    store = KeyStore()
    store.add_jwks(ISSUER, _jwks("a", "b"))
    key = store.key_by_kid(ISSUER, "b")
    assert key is not None
    assert key.kid == "b"
    assert store.key_by_kid(ISSUER, "c") is None


def test_key_by_kid_remote_first_use():
    store = _remote_store()
    with responses.RequestsMock() as rsps:
        rsps.add(responses.GET, JWKS_URI, json=_jwks("a"))
        key = store.key_by_kid(ISSUER, "a")
        assert key is not None
        assert key.kid == "a"
        assert store.key_by_kid(ISSUER, "x") is None
        assert len(rsps.calls) == 1


def test_key_by_kid_miss_refetches():
    store = _remote_store()
    with freeze_time("2026-01-01") as frozen, responses.RequestsMock() as rsps:
        rsps.add(responses.GET, JWKS_URI, json=_jwks("a"))
        rsps.add(responses.GET, JWKS_URI, json=_jwks("a", "b"))
        store.keys(ISSUER)
        frozen.tick(61)
        key = store.key_by_kid(ISSUER, "b")
        assert key is not None
        assert key.kid == "b"
        assert len(rsps.calls) == 2


def test_key_by_kid_miss_throttled():
    store = _remote_store()
    with freeze_time("2026-01-01") as frozen, responses.RequestsMock() as rsps:
        rsps.add(responses.GET, JWKS_URI, json=_jwks("a"))
        rsps.add(responses.GET, JWKS_URI, json=_jwks("a"))
        store.keys(ISSUER)
        frozen.tick(61)
        assert store.key_by_kid(ISSUER, "x") is None
        frozen.tick(30)
        assert store.key_by_kid(ISSUER, "y") is None
        assert len(rsps.calls) == 2


def test_key_by_kid_includes_inactive():
    store = KeyStore()
    store.add_jwks(ISSUER, _jwks("a"))
    store.deactivate(ISSUER, "a")
    assert store.key_by_kid(ISSUER, "a") is not None


def test_refresh():
    store = _remote_store()
    with responses.RequestsMock() as rsps:
        rsps.add(responses.GET, JWKS_URI, json=_jwks("a"))
        rsps.add(responses.GET, JWKS_URI, json=_jwks("b"))
        store.keys(ISSUER)
        store.refresh(ISSUER)
        assert _kids(store.keys(ISSUER)) == ["b"]
        assert len(rsps.calls) == 2


def test_refresh_throttled_skips_recent_fetch():
    store = _remote_store()
    with freeze_time("2026-01-01 00:00:00") as frozen, responses.RequestsMock() as rsps:
        rsps.add(responses.GET, JWKS_URI, json=_jwks("a"))
        rsps.add(responses.GET, JWKS_URI, json=_jwks("b"))
        store.keys(ISSUER)
        frozen.tick(59)
        store.refresh(ISSUER, throttled=True)
        assert len(rsps.calls) == 1
        frozen.tick(2)
        store.refresh(ISSUER, throttled=True)
        assert len(rsps.calls) == 2
        assert _kids(store.keys(ISSUER)) == ["b"]


def test_refresh_throttled_fetches_unfetched_source():
    store = _remote_store()
    with responses.RequestsMock() as rsps:
        rsps.add(responses.GET, JWKS_URI, json=_jwks("a"))
        store.refresh(ISSUER, throttled=True)
        assert len(rsps.calls) == 1


def test_refresh_unknown_issuer():
    KeyStore().refresh(ISSUER)


def test_duplicate_jwks_uri():
    store = _remote_store()
    store.load_provider_keys(ISSUER, {"jwks_uri": JWKS_URI})
    with responses.RequestsMock() as rsps:
        rsps.add(responses.GET, JWKS_URI, json=_jwks("a"))
        assert _kids(store.keys(ISSUER)) == ["a"]
        assert len(rsps.calls) == 1


def test_load_provider_keys_prefers_jwks_uri():
    store = KeyStore()
    store.load_provider_keys(ISSUER, {"jwks_uri": JWKS_URI, "jwks": _jwks("inline")})
    with responses.RequestsMock() as rsps:
        rsps.add(responses.GET, JWKS_URI, json=_jwks("remote"))
        assert _kids(store.keys(ISSUER)) == ["remote"]


def test_load_provider_keys_inline_jwks():
    store = KeyStore()
    store.load_provider_keys(ISSUER, {"jwks": _jwks("inline")})
    assert _kids(store.keys(ISSUER)) == ["inline"]


def test_load_provider_keys_inline_jwks_skips_invalid_key():
    store = KeyStore()
    jwks = {"keys": [{"kty": "unknown", "kid": "bad"}, *_jwks("inline")["keys"]]}
    store.load_provider_keys(ISSUER, {"jwks": jwks})
    assert _kids(store.keys(ISSUER)) == ["inline"]


def test_load_provider_keys_inline_jwks_strips_private_members():
    store = KeyStore()
    store.load_provider_keys(ISSUER, {"jwks": {"keys": [{**_jwk("a", private=True), "use": "sig"}]}})
    [key] = store.keys(ISSUER)
    assert "d" not in key.to_dict(private=True)
    assert (key.kid, key.use) == ("a", "sig")


def test_load_provider_keys_inline_jwks_skips_oct_key():
    store = KeyStore()
    oct_jwk = {**key_from_secret(b"published").to_dict(private=True), "kid": "oct"}
    store.load_provider_keys(ISSUER, {"jwks": json.dumps({"keys": [oct_jwk, _jwk("a")]})})
    assert _kids(store.keys(ISSUER)) == ["a"]


def test_load_provider_keys_nothing():
    store = KeyStore()
    store.load_provider_keys(ISSUER, {"issuer": ISSUER})
    assert ISSUER not in store


@pytest.mark.parametrize(
    "kwargs,verify,timeout", [({}, True, 5), ({"verify_ssl": False, "timeout": 7}, False, 7)], ids=["default", "custom"]
)
@pytest.mark.usefixtures("no_ca_bundle_env")
def test_request_arguments(kwargs, verify, timeout):
    store = _remote_store(fetcher=JWKSFetcher(**kwargs))
    with responses.RequestsMock() as rsps:
        rsps.add(responses.GET, JWKS_URI, json=_jwks("a"))
        store.keys(ISSUER)
        assert rsps.calls[0].request.req_kwargs["verify"] is verify
        assert rsps.calls[0].request.req_kwargs["timeout"] == timeout


@pytest.mark.parametrize(
    "uri,verify",
    [
        ("https://localhost:8080/jwks", False),
        ("https://localhost/jwks", False),
        ("https://LOCALHOST/jwks", False),
        ("https://localhost.example.com/jwks", True),
        ("https://op.example.com/localhost/jwks", True),
        ("https://op.example.com/localhost:8080/jwks", True),
        ("http://localhost:8080/jwks", False),
    ],
)
@pytest.mark.usefixtures("no_ca_bundle_env")
def test_localhost(uri, verify):
    store = KeyStore(fetcher=JWKSFetcher(verify_ssl=True, allow_insecure_localhost=True))
    store.add_jwks_uri(ISSUER, uri)
    with responses.RequestsMock() as rsps:
        rsps.add(responses.GET, uri, json=_jwks("a"))
        store.keys(ISSUER)
        assert rsps.calls[0].request.req_kwargs["verify"] is verify


@pytest.mark.parametrize("uri", ["https://localhost:8080/jwks", "https://localhost/jwks"])
@pytest.mark.usefixtures("no_ca_bundle_env")
def test_localhost_verified_by_default(uri):
    store = KeyStore(fetcher=JWKSFetcher(verify_ssl=True))
    store.add_jwks_uri(ISSUER, uri)
    with responses.RequestsMock() as rsps:
        rsps.add(responses.GET, uri, json=_jwks("a"))
        store.keys(ISSUER)
        assert rsps.calls[0].request.req_kwargs["verify"] is True


def test_http_localhost_rejected_by_default():
    store = KeyStore()
    with pytest.raises(KeyStoreError):
        store.add_jwks_uri(ISSUER, "http://localhost:8080/jwks")
    assert ISSUER not in store


@pytest.mark.parametrize(
    "uri",
    [
        "http://op.example.com/jwks",
        "http://op.example.com/localhost/jwks",
        "ftp://op.example.com/jwks",
        "jwks",
        "file://localhost/etc/passwd",
        "ftp://localhost/jwks",
    ],
)
def test_non_https_jwks_uri_rejected(uri):
    store = KeyStore()
    with pytest.raises(KeyStoreError):
        store.add_jwks_uri(ISSUER, uri)
    with pytest.raises(KeyStoreError):
        store.load_provider_keys(ISSUER, {"jwks_uri": uri})
    assert ISSUER not in store


def test_redirect_not_followed():
    store = _remote_store()
    store.add_jwks(ISSUER, _jwks("local"))
    redirect_uri = "http://op.example.com/moved"
    with responses.RequestsMock(assert_all_requests_are_fired=False) as rsps:
        rsps.add(responses.GET, JWKS_URI, status=302, headers={"Location": redirect_uri})
        rsps.add(responses.GET, redirect_uri, json=_jwks("redirected"))
        assert _kids(store.keys(ISSUER)) == ["local"]
        assert [call.request.url for call in rsps.calls] == [JWKS_URI]


def test_rollover():
    store = KeyStore()
    store.add_jwks(ISSUER, _jwks("old", "new"))
    store.deactivate(ISSUER, "old")
    assert _kids(store.keys(ISSUER)) == ["new"]
    assert _kids(store.keys(ISSUER, include_inactive=True)) == ["old", "new"]
    assert [key["kid"] for key in store.export_jwks(ISSUER)["keys"]] == ["new"]


def test_deactivate_by_key():
    store = KeyStore()
    store.add_keys(ISSUER, [key_from_secret(b"old"), key_from_secret(b"new")])
    old, new = store.keys(ISSUER)
    assert old.kid is None
    store.deactivate(ISSUER, old)
    assert store.keys(ISSUER) == [new]
    assert store.keys(ISSUER, include_inactive=True) == [old, new]


def test_deactivate_by_unknown_key():
    store = KeyStore()
    store.add_secret(ISSUER, b"s")
    with pytest.raises(KeyStoreError):
        store.deactivate(ISSUER, key_from_secret(b"s"))


def test_deactivate_remote_key_rejected():
    store = _remote_store()
    with responses.RequestsMock() as rsps:
        rsps.add(responses.GET, JWKS_URI, json=_jwks("a", "b"))
        store.keys(ISSUER)
        with pytest.raises(KeyStoreError):
            store.deactivate(ISSUER, "a")
        assert _kids(store.keys(ISSUER)) == ["a", "b"]


@pytest.mark.parametrize("issuer,kid", [(ISSUER, "x"), ("https://x", "a")])
def test_deactivate_unknown(issuer, kid):
    store = KeyStore()
    store.add_jwks(ISSUER, _jwks("a"))
    with pytest.raises(KeyStoreError):
        store.deactivate(issuer, kid)


def test_deactivate_keeps_first_time():
    store = KeyStore()
    store.add_jwks(ISSUER, _jwks("a"))
    with freeze_time("2026-01-01") as frozen:
        store.deactivate(ISSUER, "a")
        frozen.tick(3700)
        store.deactivate(ISSUER, "a")
        store.remove_inactive(ISSUER, 3600)
    assert store.keys(ISSUER, include_inactive=True) == []


def test_remove_inactive():
    store = KeyStore()
    store.add_jwks(ISSUER, _jwks("old", "recent", "active"))
    with freeze_time("2026-01-01") as frozen:
        store.deactivate(ISSUER, "old")
        frozen.tick(3690)
        store.deactivate(ISSUER, "recent")
        frozen.tick(10)
        store.remove_inactive(ISSUER, 3600)
    assert _kids(store.keys(ISSUER, include_inactive=True)) == ["recent", "active"]


def test_remove_inactive_unknown_issuer():
    KeyStore().remove_inactive(ISSUER, 3600)


def test_public_export():
    store = KeyStore()
    store.add_secret("", b"s3cr3t")
    store.add_jwks("", {"keys": [_jwk("rsa", private=True)]})
    assert store.export_jwks("") == {"keys": [_jwk("rsa")]}


def test_private_export():
    store = KeyStore()
    store.add_secret("", b"s3cr3t")
    store.add_jwks("", {"keys": [_jwk("rsa", private=True)]})
    oct_jwk, rsa_jwk = store.export_jwks("", private=True)["keys"]
    assert oct_jwk["kty"] == "oct"
    assert "k" in oct_jwk
    assert rsa_jwk == _jwk("rsa", private=True)
    assert "d" in rsa_jwk


def test_integration_verify():
    store = KeyStore()
    store.add_jwks("", {"keys": [_jwk("sig", private=True)]})
    store.add_jwks(ISSUER, store.export_jwks(""))
    signing_key = store.key_by_kid("", "sig")
    assert signing_key is not None
    token = sign(b"payload", signing_key, "RS256")
    assert verify(token, store.keys(ISSUER), ["RS256"]) == b"payload"


KEYJAR_DUMP: dict[str, Any] = json.loads((BASE_PATH / "data/keyjar_dump.json").read_text())


def _without(jwk: dict[str, Any], *members: str) -> dict[str, Any]:
    return {member: value for member, value in jwk.items() if member not in members}


def _is_private(key: Key) -> bool:
    return key.kty == "oct" or "d" in key.to_dict(private=True)


def _summary(keys: list[Key]) -> list[dict[str, Any]]:
    return [{"kid": key.kid, "thumbprint": key.thumbprint(), "private": _is_private(key)} for key in keys]


@pytest.mark.parametrize("serialize", [lambda dump: dump, json.dumps], ids=["dict", "json"])
def test_restore_keyjar_dump(serialize):
    store = KeyStore()
    store.restore(serialize(KEYJAR_DUMP["dump"]))
    assert store.issuers() == list(KEYJAR_DUMP["expected"])
    for issuer, expected in KEYJAR_DUMP["expected"].items():
        assert _summary(store.keys(issuer)) == expected
        restored = [key.to_dict(private=True) for key in store.keys(issuer)]
        for jwk, restored_jwk in zip(KEYJAR_DUMP["dump"][issuer], restored, strict=True):
            assert jwk.items() <= restored_jwk.items()


@pytest.mark.parametrize("dump", ["{not json", "[" * 100000 + "]" * 100000], ids=["not-json", "deeply-nested"])
def test_restore_invalid_json(dump):
    with pytest.raises(KeyFormatError):
        KeyStore().restore(dump)


def test_restore_appends():
    store = KeyStore()
    store.add_jwks(ISSUER, _jwks("existing"))
    store.restore(KEYJAR_DUMP["dump"])
    assert _kids(store.keys(ISSUER)) == ["existing", "op-rsa", "op-ec", None]


def test_restore_empty():
    store = KeyStore()
    store.restore({})
    assert store.issuers() == []
    store.restore({ISSUER: []})
    assert ISSUER in store
    assert store.keys(ISSUER) == []


@pytest.mark.parametrize("dump", [[], json.dumps([]), {ISSUER: {"keys": []}}], ids=["list", "json-list", "not-list"])
def test_restore_bad_shape(dump):
    with pytest.raises(KeyFormatError):
        KeyStore().restore(dump)


@pytest.mark.parametrize(
    "bad",
    [
        {"kty": "foo"},
        "junk",
        {**_jwk("a"), "inactive_since": "yesterday"},
        {**_jwk("a"), "inactive_since": True},
        {**_jwk("a"), "inactive_since": float("nan")},
        {**_jwk("a"), "inactive_since": float("inf")},
        {**_without(_jwk("a", private=True), "dp", "dq", "qi"), "p": 5},
    ],
    ids=[
        "kty",
        "not-object",
        "inactive-since",
        "inactive-since-bool",
        "inactive-since-nan",
        "inactive-since-inf",
        "rsa-prime",
    ],
)
def test_restore_bad_key(bad):
    with pytest.raises(KeyFormatError, match=r"Key 1 of issuer 'https://op.example.com'"):
        KeyStore().restore({ISSUER: [_jwk("a"), bad]})


def test_restore_bad_key_leaves_store_unchanged():
    store = KeyStore()
    store.add_jwks(ISSUER, _jwks("existing"))
    with pytest.raises(KeyFormatError):
        store.restore({ISSUER: [_jwk("a")], "https://rp.example.com": [{"kty": "foo"}]})
    assert store.issuers() == [ISSUER]
    assert _kids(store.keys(ISSUER)) == ["existing"]


def test_dump_round_trip():
    store = KeyStore()
    store.add_jwks("", {"keys": [_jwk("rsa", private=True), _jwk("old", private=True)]})
    store.add_secret("", b"s3cr3t")
    store.add_jwks_uri(ISSUER, JWKS_URI)
    with freeze_time("2026-01-01"):
        store.deactivate("", "old")
    dump = store.dump()
    restored = KeyStore()
    restored.restore(json.loads(json.dumps(dump)))
    assert restored.issuers() == [""]
    assert _summary(restored.keys("", include_inactive=True)) == _summary(store.keys("", include_inactive=True))
    assert _kids(restored.keys("")) == ["rsa", None]
    assert restored.dump() == dump
    assert dump[""][1]["inactive_since"] == 1767225600.0
    assert "inactive_since" not in dump[""][0]
    assert "d" in dump[""][0]


def test_dump_round_trip_keeps_oct_origin():
    store = KeyStore()
    store.add_secret("", b"s3cr3t", use="enc")
    store.add_jwks("", {"keys": [{"kty": "oct", "k": "GawgguFyGrWKav7AX4VKUg", "kid": "raw"}]})
    dump = store.dump()
    assert "raw" not in dump[""][0]
    assert dump[""][1]["raw"] is True
    restored = KeyStore()
    restored.restore(json.loads(json.dumps(dump)))
    assert [key.from_secret for key in restored.keys("")] == [True, False]
    assert restored.dump() == dump


def test_restore_unmarked_oct_as_secret():
    store = KeyStore()
    store.restore({ISSUER: [{"kty": "oct", "k": "GawgguFyGrWKav7AX4VKUg", "kid": "a"}]})
    key = store.keys(ISSUER)[0]
    assert key.from_secret
    assert key.kid == "a"


def test_restore_raw_not_boolean():
    with pytest.raises(KeyFormatError):
        KeyStore().restore({ISSUER: [{"kty": "oct", "k": "GawgguFyGrWKav7AX4VKUg", "raw": "yes"}]})


def test_dump_omits_remote_keys():
    store = _remote_store()
    with responses.RequestsMock() as rsps:
        rsps.add(responses.GET, JWKS_URI, json=_jwks("remote"))
        store.keys(ISSUER)
    assert store.dump() == {}


def test_load_jwks_file():
    store = KeyStore()
    store.add_jwks(ISSUER, (BASE_PATH / "jwks/jwks0.json").read_text())
    assert _kids(store.keys(ISSUER)) == ["abc"]


def test_restored_key_interop():
    store = KeyStore()
    store.restore(KEYJAR_DUMP["dump"])
    signing_key = store.key_by_kid("", "rsa-sig")
    assert signing_key is not None
    public_jwk = _without(KEYJAR_DUMP["dump"][""][0], "d", "p", "q")
    token = sign(b"payload", signing_key, "RS256")
    assert verify(token, [key_from_jwk(public_jwk)], ["RS256"]) == b"payload"
