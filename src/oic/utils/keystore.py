"""Per-issuer store of `oic.jose` keys, with remote JWKS fetched by `JWKSFetcher`."""

import base64
import json
import logging
import math
import time
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from time import monotonic
from typing import Any
from urllib.parse import urlparse

import requests

from oic.exception import PyoidcError
from oic.jose import Key, KeyFormatError, UnsupportedKeyType, key_from_jwk, key_from_secret, keys_to_jwks

__all__ = ["FetchedJWKS", "JWKSFetcher", "KeyStore", "KeyStoreError"]

logger = logging.getLogger(__name__)

# Minimal interval between refetches of a remote source after a failed fetch or an unknown kid
REFETCH_INTERVAL = 60
# Maximal size in bytes of a remote JWKS body, a denial-of-service bound: real JWKS hold a handful of keys, and even
# ML-DSA-87 public keys (2592 bytes, a JWK of about 3.6 kB) fit about 290 times
MAX_JWKS_SIZE = 1024 * 1024

# Extra JWK member that carries the inactive state of a dumped key
INACTIVE_SINCE = "inactive_since"
# Extra JWK member that marks a dumped oct key as a raw AES key; an unmarked oct key is restored as a secret
RAW = "raw"


class KeyStoreError(PyoidcError):
    """Key store operation failed."""


@dataclass(frozen=True)
class FetchedJWKS:
    """A fetched remote JWKS: its raw `keys` entries and the response ETag."""

    entries: list[Any]
    etag: str | None


class JWKSFetcher:
    """Fetches remote JWKS over https, bounded in size by `MAX_JWKS_SIZE` and in time by `timeout`.

    Args:
        verify_ssl: Verify TLS certificates, or a path to a CA bundle.
        timeout: Timeout in seconds for requests, as for `requests`; a tuple is (connect, read).
        allow_insecure_localhost: Allow http and skip TLS verification for a URI with hostname `localhost`, even when
            `verify_ssl` is set.
    """

    def __init__(
        self,
        *,
        verify_ssl: bool | str = True,
        timeout: float | tuple[float, float] = 5,
        allow_insecure_localhost: bool = False,
    ) -> None:
        self.verify_ssl = verify_ssl
        self.timeout = timeout
        self.allow_insecure_localhost = allow_insecure_localhost

    def check_uri(self, uri: str) -> None:
        """Raise `KeyStoreError` unless `uri` may be fetched."""
        self._verify_for(uri)

    def fetch(self, uri: str, etag: str | None = None) -> FetchedJWKS | None:
        """Fetch the JWKS at `uri`; return None when `etag` is given and the JWKS is not modified.

        Raises:
            KeyStoreError: The URI is not allowed, the request fails or the response is not a JWKS.
        """
        verify = self._verify_for(uri)
        headers = {"If-None-Match": etag} if etag else {}
        deadline = monotonic() + (sum(self.timeout) if isinstance(self.timeout, tuple) else self.timeout)
        try:
            with requests.get(
                uri, verify=verify, timeout=self.timeout, headers=headers, allow_redirects=False, stream=True
            ) as response:
                if response.status_code == 304:
                    return None
                if response.status_code != 200:
                    raise KeyStoreError(
                        "Fetching JWKS from {} failed, HTTP status {}".format(uri, response.status_code)
                    )
                body = _read_body(response, uri, deadline)
        except requests.RequestException as exc:
            raise KeyStoreError("Fetching JWKS from {} failed: {}".format(uri, exc)) from exc

        try:
            jwks = json.loads(body)
        except (ValueError, RecursionError) as exc:
            raise KeyStoreError("Malformed JWKS from {}".format(uri)) from exc
        entries = jwks.get("keys") if isinstance(jwks, dict) else None
        if not isinstance(entries, list):
            raise KeyStoreError("Malformed JWKS from {}".format(uri))
        return FetchedJWKS(entries, response.headers.get("ETag"))

    def _verify_for(self, uri: str) -> bool | str:
        """Return the TLS verification setting for `uri`, raising `KeyStoreError` unless it may be fetched."""
        parsed = urlparse(uri)
        is_insecure = self.allow_insecure_localhost and parsed.hostname == "localhost"
        if parsed.scheme not in (("http", "https") if is_insecure else ("https",)):
            raise KeyStoreError("JWKS URI {} must use https".format(uri))
        return False if is_insecure else self.verify_ssl


@dataclass
class _Entry:
    key: Key
    inactive_since: float | None = None


@dataclass
class _RemoteSource:
    uri: str
    keys: list[_Entry] = field(default_factory=list)
    etag: str | None = None
    fetched_at: float | None = None
    expires_at: float = 0.0


@dataclass
class _IssuerKeys:
    local: list[_Entry] = field(default_factory=list)
    remote: list[_RemoteSource] = field(default_factory=list)

    def entries(self) -> list[_Entry]:
        return [*self.local, *(entry for source in self.remote for entry in source.keys)]


class KeyStore:
    """Keys per issuer; issuer "" holds own keys.

    Args:
        fetcher: Fetches remote JWKS; a default `JWKSFetcher` when None.
        cache_time: Seconds a fetched remote JWKS is considered fresh.
    """

    def __init__(self, *, fetcher: JWKSFetcher | None = None, cache_time: float = 300) -> None:
        self.fetcher = JWKSFetcher() if fetcher is None else fetcher
        self.cache_time = cache_time
        self._issuers: dict[str, _IssuerKeys] = {}

    def add_keys(self, issuer: str, keys: Iterable[Key]) -> None:
        """Add local keys for `issuer`; a key equal to one already added is skipped, keeping that one's state."""
        local = self._issuer(issuer).local
        for key in keys:
            if all(entry.key != key for entry in local):
                local.append(_Entry(key))

    def add_jwks(self, issuer: str, jwks: dict[str, Any] | str) -> None:
        """Add own or trusted local keys for `issuer` from a JWKS dict or JSON string.

        Symmetric keys and private members are kept; load peer keys with `load_provider_keys` instead. Like remote
        JWKS, entries that fail to load are skipped.

        Raises:
            KeyFormatError: `jwks` is not a JWKS.
        """
        self.add_keys(issuer, _load_entries(_jwks_entries(jwks, issuer), issuer))

    def add_secret(self, issuer: str, secret: bytes, use: str | None = None) -> None:
        """Add a symmetric key for `issuer`, optionally restricted to `use` (`sig` or `enc`).

        It replaces the secrets of `issuer` previously added with the same `use`.
        """
        key = key_from_secret(secret, use)
        issuer_keys = self._issuer(issuer)
        issuer_keys.local = [
            entry for entry in issuer_keys.local if not (entry.key.from_secret and entry.key.use == use)
        ]
        issuer_keys.local.append(_Entry(key))

    def add_jwks_uri(self, issuer: str, uri: str) -> None:
        """Add a remote JWKS source for `issuer`; it is fetched on first use.

        Raises:
            KeyStoreError: The fetcher does not allow `uri`, e.g. it does not use https.
        """
        self.fetcher.check_uri(uri)
        issuer_keys = self._issuer(issuer)
        if any(source.uri == uri for source in issuer_keys.remote):
            return
        issuer_keys.remote.append(_RemoteSource(uri))

    def load_provider_keys(self, issuer: str, metadata: Mapping[str, Any]) -> None:
        """Add peer keys from provider or client metadata; `jwks` is used only when there is no `jwks_uri`.

        Like remote JWKS, symmetric keys are skipped and private members dropped.
        """
        if metadata.get("jwks_uri"):
            self.add_jwks_uri(issuer, metadata["jwks_uri"])
        elif metadata.get("jwks"):
            self.add_keys(issuer, _load_peer_entries(_jwks_entries(metadata["jwks"], issuer), issuer))

    def keys(self, issuer: str = "", include_inactive: bool = False) -> list[Key]:
        """Return keys of `issuer`, refetching expired remote sources; a failed fetch is logged and skipped."""
        issuer_keys = self._find(issuer)
        if issuer_keys is None:
            return []
        now = time.time()
        for source in issuer_keys.remote:
            if source.fetched_at is None or now >= source.expires_at:
                self._fetch_or_warn(source)
        return [entry.key for entry in issuer_keys.entries() if include_inactive or entry.inactive_since is None]

    def key_by_kid(self, issuer: str, kid: str) -> Key | None:
        """Return the key of `issuer` with `kid`, inactive keys included.

        An unknown kid refetches remote sources not fetched in the last `REFETCH_INTERVAL` seconds.
        """
        key = _with_kid(self.keys(issuer, include_inactive=True), kid)
        issuer_keys = self._find(issuer)
        if key is not None or issuer_keys is None:
            return key
        now = time.time()
        stale = [
            source
            for source in issuer_keys.remote
            if source.fetched_at is None or now - source.fetched_at >= REFETCH_INTERVAL
        ]
        if not stale:
            return None
        for source in stale:
            self._fetch_or_warn(source)
        return _with_kid([entry.key for entry in issuer_keys.entries()], kid)

    def refresh(self, issuer: str, throttled: bool = False) -> None:
        """Refetch all remote sources of `issuer`; raise `KeyStoreError` after trying all if any failed.

        With `throttled`, sources fetched in the last `REFETCH_INTERVAL` seconds are skipped.
        """
        issuer_keys = self._find(issuer)
        if issuer_keys is None:
            return
        errors = []
        now = time.time()
        for source in issuer_keys.remote:
            if throttled and source.fetched_at is not None and now - source.fetched_at < REFETCH_INTERVAL:
                continue
            try:
                self._fetch(source)
            except KeyStoreError as exc:
                errors.append(str(exc))
        if errors:
            raise KeyStoreError("; ".join(errors))

    def issuers(self) -> list[str]:
        """Return all known issuers."""
        return list(self._issuers)

    def __contains__(self, issuer: object) -> bool:
        return isinstance(issuer, str) and self._find(issuer) is not None

    def export_jwks(self, issuer: str = "", private: bool = False) -> dict[str, Any]:
        """Export active keys of `issuer` as a JWKS; symmetric keys and private members only when `private`."""
        return keys_to_jwks([key for key in self.keys(issuer) if private or key.kty != "oct"], private)

    def deactivate(self, issuer: str, kid: str | Key) -> None:
        """Mark local keys of `issuer` with `kid` inactive as of now; remote keys follow their JWKS.

        A `Key` instead of a kid matches that stored key itself, so a key without a kid can be deactivated.
        """
        issuer_keys = self._find(issuer)
        entries = [entry for entry in issuer_keys.local if _matches(entry.key, kid)] if issuer_keys else []
        if not entries:
            raise KeyStoreError("No key {} for issuer {}".format(kid.kid if isinstance(kid, Key) else kid, issuer))
        now = time.time()
        for entry in entries:
            if entry.inactive_since is None:
                entry.inactive_since = now

    def remove_inactive(self, issuer: str, older_than: float) -> None:
        """Remove local keys of `issuer` that have been inactive for more than `older_than` seconds."""
        issuer_keys = self._find(issuer)
        if issuer_keys is None:
            return
        now = time.time()
        issuer_keys.local = _active_since(issuer_keys.local, now - older_than)

    def dump(self) -> dict[str, list[dict[str, Any]]]:
        """Return local keys per issuer as private JWKs, for `restore`.

        Remote keys and issuers without local keys are left out; an inactive key has an extra `inactive_since` member
        and an oct key not added as a secret has an extra `raw` member.
        """
        return {
            issuer: [_entry_to_jwk(entry) for entry in issuer_keys.local]
            for issuer, issuer_keys in self._issuers.items()
            if issuer_keys.local
        }

    def restore(self, dump: Mapping[str, Any] | str) -> None:
        """Add local keys from `dump` output or an old `KeyJar.dump()`, as a dict or JSON string.

        Raises:
            KeyFormatError: The dump is malformed or one of its keys fails to load.
        """
        if isinstance(dump, str):
            try:
                dump = json.loads(dump)
            except (ValueError, RecursionError) as exc:
                raise KeyFormatError("Invalid key store dump JSON") from exc
        if not isinstance(dump, Mapping):
            raise KeyFormatError("Key store dump must be an object")
        entries = {}
        for issuer, jwks in dump.items():
            if not isinstance(jwks, list):
                raise KeyFormatError("Keys of issuer {!r} must be a list".format(issuer))
            entries[issuer] = [_entry_from_jwk(issuer, index, jwk) for index, jwk in enumerate(jwks)]
        for issuer, issuer_entries in entries.items():
            self._issuer(issuer).local.extend(issuer_entries)

    def _find(self, issuer: str) -> _IssuerKeys | None:
        """Return keys of `issuer`, tolerating one trailing-slash difference."""
        if issuer in self._issuers or issuer in ("", "/"):
            return self._issuers.get(issuer)
        return self._issuers.get(issuer[:-1] if issuer.endswith("/") else issuer + "/")

    def _issuer(self, issuer: str) -> _IssuerKeys:
        """Return keys of `issuer`, creating them when unknown."""
        issuer_keys = self._find(issuer)
        if issuer_keys is None:
            issuer_keys = self._issuers[issuer] = _IssuerKeys()
        return issuer_keys

    def _fetch_or_warn(self, source: _RemoteSource) -> None:
        try:
            self._fetch(source)
        except KeyStoreError as exc:
            logger.warning("%s", exc)

    def _fetch(self, source: _RemoteSource) -> None:
        """Fetch `source`; on failure keep its keys and ETag, delay retry and raise `KeyStoreError`."""
        now = time.time()
        source.fetched_at = now
        source.expires_at = now + REFETCH_INTERVAL
        fetched = self.fetcher.fetch(source.uri, source.etag)
        if fetched is not None:
            source.keys = [_Entry(key) for key in _load_peer_entries(fetched.entries, source.uri)]
            source.etag = fetched.etag
        source.expires_at = now + self.cache_time


def _read_body(response: requests.Response, uri: str, deadline: float) -> bytes:
    """Read the decoded body of a streamed `response`, bounded by `MAX_JWKS_SIZE` and `deadline`."""
    body = bytearray()
    read1 = getattr(response.raw, "read1", None)  # urllib3 >= 2
    if read1 is not None:
        # Returns as soon as any data arrives, so a server dripping bytes cannot stretch the fetch past `deadline`
        chunks = iter(lambda: read1(64 * 1024, decode_content=True), b"")
    else:
        chunks = response.iter_content(chunk_size=64 * 1024)
    for chunk in chunks:
        body += chunk
        if len(body) > MAX_JWKS_SIZE:
            raise KeyStoreError("JWKS from {} exceeds {} bytes".format(uri, MAX_JWKS_SIZE))
        if monotonic() > deadline:
            raise KeyStoreError("Fetching JWKS from {} timed out".format(uri))
    return bytes(body)


def _jwks_entries(jwks: Mapping[str, Any] | str, issuer: str) -> list[Any]:
    """Return the entries of a JWKS dict or JSON string."""
    if isinstance(jwks, str):
        try:
            jwks = json.loads(jwks)
        except (ValueError, RecursionError) as exc:
            raise KeyFormatError("Invalid JWKS JSON") from exc
    entries = jwks.get("keys") if isinstance(jwks, Mapping) else None
    if not isinstance(entries, list):
        raise KeyFormatError("JWKS of {} must contain a 'keys' list".format(issuer))
    return entries


def _load_peer_entries(entries: list[Any], uri: str) -> list[Key]:
    """Load the public form of asymmetric JWKS entries, skipping symmetric ones and those that fail to load."""
    keys = []
    for key in _load_entries(entries, uri):
        if key.kty == "oct":
            logger.warning("Skipping key from %s: symmetric keys are not accepted from peers", uri)
            continue
        keys.append(key_from_jwk(key.to_dict()))
    return keys


def _load_entries(entries: list[Any], uri: str) -> list[Key]:
    """Load JWKS entries, skipping those that fail to load."""
    keys = []
    for entry in entries:
        try:
            keys.append(key_from_jwk(entry))
        except UnsupportedKeyType as exc:
            # Expected as JWKS gain new key types (e.g. AKP for post-quantum signatures), so not worth a warning
            logger.debug("Skipping key from %s: %s", uri, exc)
        except KeyFormatError as exc:
            logger.warning("Skipping key from %s: %s", uri, exc)
    return keys


def _entry_to_jwk(entry: _Entry) -> dict[str, Any]:
    jwk = entry.key.to_dict(private=True)
    if entry.key.kty == "oct" and not entry.key.from_secret:
        jwk[RAW] = True
    return jwk if entry.inactive_since is None else {**jwk, INACTIVE_SINCE: entry.inactive_since}


def _entry_from_jwk(issuer: str, index: int, jwk: Any) -> _Entry:
    try:
        if not isinstance(jwk, dict):
            raise KeyFormatError("not an object")
        members = dict(jwk)
        inactive_since = members.pop(INACTIVE_SINCE, None)
        if inactive_since is not None and (
            isinstance(inactive_since, bool)
            or not isinstance(inactive_since, (int, float))
            or not math.isfinite(inactive_since)
        ):
            raise KeyFormatError("{} must be a finite number".format(INACTIVE_SINCE))
        raw = members.pop(RAW, False)
        if not isinstance(raw, bool):
            raise KeyFormatError("{} must be a boolean".format(RAW))
        key = key_from_jwk(_with_rsa_crt(members), from_secret=not raw)
    except KeyFormatError as exc:
        raise KeyFormatError("Key {} of issuer {!r} failed to load: {}".format(index, issuer, exc)) from exc
    return _Entry(key, None if inactive_since is None else float(inactive_since))


def _with_rsa_crt(jwk: dict[str, Any]) -> dict[str, Any]:
    """Add the CRT members `dp`, `dq` and `qi` that `KeyJar.dump()` leaves out of RSA private keys."""
    if jwk.get("kty") != "RSA" or not {"d", "p", "q"} <= jwk.keys() or {"dp", "dq", "qi"} & jwk.keys():
        return jwk
    try:
        d, p, q = (_b64_to_int(jwk[member]) for member in ("d", "p", "q"))
        return {**jwk, "dp": _int_to_b64(d % (p - 1)), "dq": _int_to_b64(d % (q - 1)), "qi": _int_to_b64(pow(q, -1, p))}
    except (ValueError, TypeError, ZeroDivisionError) as exc:
        raise KeyFormatError("Invalid RSA private key: {}".format(exc)) from exc


def _b64_to_int(value: str) -> int:
    return int.from_bytes(base64.urlsafe_b64decode(value + "=" * (-len(value) % 4)), "big")


def _int_to_b64(value: int) -> str:
    return base64.urlsafe_b64encode(value.to_bytes(max(1, (value.bit_length() + 7) // 8), "big")).rstrip(b"=").decode()


def _matches(key: Key, kid: str | Key) -> bool:
    return key is kid if isinstance(kid, Key) else key.kid == kid


def _with_kid(keys: list[Key], kid: str) -> Key | None:
    return next((key for key in keys if key.kid == kid), None)


def _active_since(entries: list[_Entry], cutoff: float) -> list[_Entry]:
    return [entry for entry in entries if entry.inactive_since is None or entry.inactive_since >= cutoff]
