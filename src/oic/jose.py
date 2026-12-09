"""The only module that talks to the JOSE backend (joserfc)."""

import json
import math
import warnings
import zlib
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from typing import Any, cast

from cryptography.exceptions import UnsupportedAlgorithm as CryptographyUnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa, x448, x25519
from cryptography.hazmat.primitives.serialization import load_pem_private_key, load_pem_public_key
from joserfc import errors as backend_errors
from joserfc import jws
from joserfc.jwk import ECKey, OctKey, OKPKey, RSAKey

from oic.exception import PyoidcError

__all__ = [
    "ALLOWED_SIGNING_ALGS",
    "BadSignature",
    "JoseError",
    "Key",
    "KeyFormatError",
    "KeyNotFound",
    "UnsupportedAlgorithm",
    "key_from_jwk",
    "key_from_pem",
    "key_from_secret",
    "keys_from_jwks",
    "keys_to_jwks",
    "sign",
    "verify",
]

# Signing algorithm -> (key type, allowed curves; empty means any)
_KEY_REQUIREMENTS: dict[str, tuple[str, tuple[str, ...]]] = {
    "HS256": ("oct", ()),
    "HS384": ("oct", ()),
    "HS512": ("oct", ()),
    "RS256": ("RSA", ()),
    "RS384": ("RSA", ()),
    "RS512": ("RSA", ()),
    "PS256": ("RSA", ()),
    "PS384": ("RSA", ()),
    "PS512": ("RSA", ()),
    "ES256": ("EC", ("P-256",)),
    "ES384": ("EC", ("P-384",)),
    "ES512": ("EC", ("P-521",)),
    "EdDSA": ("OKP", ("Ed25519", "Ed448")),
}
ALLOWED_SIGNING_ALGS: tuple[str, ...] = tuple(_KEY_REQUIREMENTS)

_NONE = "none"

_BackendKey = OctKey | RSAKey | ECKey | OKPKey
_KEY_CLASSES: dict[str, type[_BackendKey]] = {"oct": OctKey, "RSA": RSAKey, "EC": ECKey, "OKP": OKPKey}
_OKP_TYPES = (
    ed25519.Ed25519PrivateKey,
    ed25519.Ed25519PublicKey,
    ed448.Ed448PrivateKey,
    ed448.Ed448PublicKey,
    x25519.X25519PrivateKey,
    x25519.X25519PublicKey,
    x448.X448PrivateKey,
    x448.X448PublicKey,
)
# Prefixes of asymmetric keys that must not be used as HMAC secrets
_ASYMMETRIC_KEY_PREFIXES = (b"-----BEGIN ", b"---- BEGIN ", b"ssh-rsa ", b"ssh-dss ", b"ssh-ed25519 ", b"ecdsa-sha2-")


class JoseError(PyoidcError):
    """Base error for JOSE operations."""


class UnsupportedAlgorithm(JoseError):
    """Algorithm is not allowed or not expected."""


class BadSignature(JoseError):
    """Signature verification failed."""


class KeyNotFound(JoseError):
    """No suitable key for the operation."""


class KeyFormatError(JoseError):
    """Key data cannot be loaded or exported."""


class _Registry(jws.JWSRegistry):
    """JWS registry with raised size limits and `none`-only security warnings."""

    max_header_length = 8 * 1024
    max_signature_length = 2 * 1024
    # joserfc checks the base64url segment; this admits a 1 MiB payload
    max_payload_length = math.ceil(1024 * 1024 * 4 / 3)

    def get_alg(self, name: str) -> jws.JWSAlgModel:
        """Like the base method, but emit the security warning only for `none`."""
        if name not in self.algorithms or name not in (self.allowed or ()):
            raise backend_errors.UnsupportedAlgorithmError(f"Algorithm of '{name}' is not allowed")
        alg = self.algorithms[name]
        if name == _NONE:
            warnings.warn(alg.security_warning or name, backend_errors.SecurityWarning, stacklevel=2)
        return alg


@contextmanager
def _backend(error: type[JoseError] = JoseError) -> Iterator[None]:
    """Translate backend errors to `JoseError` subclasses."""
    try:
        yield
    except backend_errors.UnsupportedAlgorithmError as exc:
        raise UnsupportedAlgorithm(str(exc)) from exc
    except backend_errors.BadSignatureError as exc:
        raise BadSignature(str(exc)) from exc
    except (
        backend_errors.JoseError,
        CryptographyUnsupportedAlgorithm,
        ValueError,
        TypeError,
        AttributeError,
        KeyError,
        zlib.error,
    ) as exc:
        raise error(str(exc)) from exc


@contextmanager
def _importing() -> Iterator[None]:
    """Translate errors to `KeyFormatError` and silence the backend's key-size security warnings."""
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", backend_errors.SecurityWarning)
        with _backend(KeyFormatError):
            yield


def _registry(algs: Sequence[str]) -> _Registry:
    """Return a JWS registry that accepts only `algs`."""
    return _Registry(algorithms=algs, strict_check_header=False)


class Key:
    """A single JSON Web Key; create it with the `key_from_*` loaders."""

    def __init__(self, backend_key: _BackendKey, from_secret: bool = False) -> None:
        self._key = backend_key
        self._from_secret = from_secret

    @property
    def kid(self) -> str | None:
        """Key ID, if any."""
        return self._key.kid

    @property
    def kty(self) -> str:
        """Key type: oct, RSA, EC or OKP."""
        return self._key.key_type

    @property
    def use(self) -> str | None:
        """Intended use (`sig` or `enc`), if any."""
        return cast("str | None", self._key.get("use"))

    @property
    def alg(self) -> str | None:
        """Algorithm the key is restricted to, if any."""
        return self._key.alg

    @property
    def from_secret(self) -> bool:
        """Whether the key is a shared secret, from which AES key wrap keys are derived (OpenID Connect Core 10.2)."""
        return self._from_secret

    def thumbprint(self) -> str:
        """Return the RFC 7638 SHA-256 thumbprint, base64url encoded."""
        return self._key.thumbprint()

    def to_dict(self, private: bool = False) -> dict[str, Any]:
        """Export as a JWK; a public key is exported as public even when `private` is set.

        Raises:
            KeyFormatError: A symmetric key is exported without `private`.
        """
        if isinstance(self._key, OctKey) and not private:
            raise KeyFormatError("Symmetric keys have no public form")
        return dict(self._key.as_dict(private=private and self._key.is_private))

    def to_pem(self, private: bool = False) -> bytes:
        """Export as PEM; a public key is exported as public even when `private` is set."""
        if isinstance(self._key, OctKey):
            raise KeyFormatError("Symmetric keys have no PEM form")
        return self._key.as_pem(private=private and self._key.is_private)


def key_from_jwk(jwk: dict[str, Any], from_secret: bool = False) -> Key:
    """Load a key from a JWK dict; `from_secret` marks an oct key as a shared secret like `key_from_secret`."""
    with _importing():
        key_class = _KEY_CLASSES.get(jwk["kty"])
        if key_class is None:
            raise KeyFormatError("Unsupported key type: {}".format(jwk["kty"]))
        return Key(key_class.import_key(jwk), from_secret and key_class is OctKey)


def key_from_pem(data: bytes, password: bytes | None = None) -> Key:
    """Load an RSA, EC or OKP key from a PEM private or public key."""
    native = _load_pem(data, password)
    with _importing():
        backend_key: _BackendKey
        if isinstance(native, (rsa.RSAPrivateKey, rsa.RSAPublicKey)):
            backend_key = RSAKey.import_key(native)
        elif isinstance(native, (ec.EllipticCurvePrivateKey, ec.EllipticCurvePublicKey)):
            backend_key = ECKey.import_key(native)
        elif isinstance(native, _OKP_TYPES):
            backend_key = OKPKey.import_key(native)
        else:
            raise KeyFormatError("Unsupported PEM key type: {}".format(type(native).__name__))
        # Fail here for keys joserfc cannot express as a JWK (e.g. unsupported curves)
        backend_key.as_dict()
        return Key(backend_key)


def _load_pem(data: bytes, password: bytes | None) -> Any:
    """Load a PEM private key, falling back to a public key."""
    try:
        return load_pem_private_key(data, password)
    except (ValueError, TypeError, CryptographyUnsupportedAlgorithm):
        pass
    try:
        return load_pem_public_key(data)
    except (ValueError, TypeError, CryptographyUnsupportedAlgorithm) as exc:
        raise KeyFormatError("Invalid PEM key") from exc


def key_from_secret(secret: bytes, use: str | None = None) -> Key:
    """Load a symmetric key from raw secret bytes, optionally restricted to `use`; asymmetric material is rejected.

    AES key wrap keys are derived from the secret as `sha256(secret)[:n]` (OpenID Connect Core 10.2).
    """
    if secret.lstrip().startswith(_ASYMMETRIC_KEY_PREFIXES):
        raise KeyFormatError("Asymmetric key material must not be used as a secret")
    with _importing():
        backend_key = OctKey.import_key(secret, None if use is None else {"use": use})
        # joserfc validates parameters lazily; fail here on an invalid `use`
        backend_key.as_dict()
        return Key(backend_key, from_secret=True)


def keys_from_jwks(jwks: dict[str, Any] | str) -> list[Key]:
    """Load all keys from a JWKS dict or JSON string."""
    if isinstance(jwks, str):
        try:
            jwks = json.loads(jwks)
        except ValueError as exc:
            raise KeyFormatError("Invalid JWKS JSON") from exc
    entries = jwks.get("keys") if isinstance(jwks, dict) else None
    if not isinstance(entries, list):
        raise KeyFormatError("JWKS must contain a 'keys' list")
    return [key_from_jwk(entry) for entry in entries]


def keys_to_jwks(keys: Sequence[Key], private: bool = False) -> dict[str, Any]:
    """Export keys as a JWKS dict; see `Key.to_dict`.

    Raises:
        KeyFormatError: Any key is symmetric and `private` is not set.
    """
    return {"keys": [key.to_dict(private) for key in keys]}


def sign(
    payload: bytes,
    key: Key | None,
    alg: str,
    headers: Mapping[str, Any] | None = None,
    allow_none: bool = False,
) -> str:
    """Create a compact JWS.

    Args:
        payload: Bytes to sign.
        key: Signing key; must be None for `alg=none`.
        alg: Algorithm from `ALLOWED_SIGNING_ALGS`, or "none" together with `allow_none`.
        headers: Extra protected header members; `alg` and the key's `kid` take precedence.
        allow_none: Permit an unsigned token.
    """
    if alg == _NONE:
        if not allow_none:
            raise UnsupportedAlgorithm("alg=none is not allowed")
        if key is not None:
            raise JoseError("alg=none must not be used with a key")
    elif alg not in ALLOWED_SIGNING_ALGS:
        raise UnsupportedAlgorithm("Algorithm {} is not allowed".format(alg))
    elif key is None:
        raise JoseError("Algorithm {} requires a key".format(alg))
    elif not _is_suitable(key, alg, "sign"):
        raise KeyNotFound("Key is not suitable for signing with {}".format(alg))

    protected = {**(headers or {}), "alg": alg}
    if key is not None and key.kid is not None:
        protected["kid"] = key.kid
    with _backend():
        return jws.serialize_compact(protected, payload, None if key is None else key._key, registry=_registry([alg]))


def verify(
    token: str,
    keys: Sequence[Key],
    algs: Sequence[str] | None = None,
    allow_none: bool = False,
) -> bytes:
    """Verify a compact JWS and return its payload.

    Args:
        token: Compact JWS.
        keys: Candidate verification keys; the header `kid` picks one, otherwise suitable keys are tried in turn.
        algs: Expected algorithms, a non-empty subset of `ALLOWED_SIGNING_ALGS`; defaults to all of them.
        allow_none: Accept an unsigned token; ignored when `algs` is given.
    """
    allowed = _expected(algs, ALLOWED_SIGNING_ALGS)
    if algs is None and allow_none:
        allowed += (_NONE,)
    registry = _registry(allowed)

    with _backend():
        header = jws.extract_compact(token.encode(), registry=registry).headers()
        alg = header["alg"]
        if alg not in allowed:
            raise UnsupportedAlgorithm("Algorithm {} is not allowed".format(alg))
        if alg == _NONE:
            return jws.deserialize_compact(token, None, registry=registry).payload

        kid = header.get("kid")
        candidates = [key for key in keys if (kid is None or key.kid == kid) and _is_suitable(key, alg, "verify")]
        if not candidates:
            raise KeyNotFound("No suitable key for alg={} kid={}".format(alg, kid))
        for key in candidates:
            try:
                return jws.deserialize_compact(token, key._key, registry=registry).payload
            except backend_errors.BadSignatureError:
                continue
    raise BadSignature("Signature verification failed")


def _is_suitable(key: Key, alg: str, operation: str) -> bool:
    """Return whether `key` may be used for `operation` with `alg`."""
    kty, curves = _KEY_REQUIREMENTS[alg]
    key_ops = key._key.get("key_ops")
    return (
        key.kty == kty
        and (not curves or key._key.get("crv") in curves)
        and key.use != "enc"
        and key.alg in (None, alg)
        and (key_ops is None or operation in key_ops)
    )


def _expected(names: Sequence[str] | None, allowed: tuple[str, ...]) -> tuple[str, ...]:
    """Return `names` if it is a non-empty subset of `allowed`, or `allowed` when `names` is None."""
    if names is None:
        return allowed
    if not names or any(name not in allowed for name in names):
        raise UnsupportedAlgorithm("Expected algorithms {} are not allowed".format(list(names)))
    return tuple(names)
