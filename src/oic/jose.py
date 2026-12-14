"""The only module that talks to the JOSE backend (joserfc)."""

import base64
import hashlib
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
from joserfc import jwe, jws
from joserfc.jwa import JWEAlgModel
from joserfc.jwk import ECKey, OctKey, OKPKey, RSAKey
from joserfc.jwt import JWTClaimsRegistry
from joserfc.util import json_b64decode

from oic.exception import PyoidcError

__all__ = [
    "ALLOWED_ENCRYPTION_ALGS",
    "ALLOWED_ENCRYPTION_ENCS",
    "ALLOWED_SIGNING_ALGS",
    "BadSignature",
    "DecryptionError",
    "ExpiredToken",
    "InvalidClaim",
    "JoseError",
    "Key",
    "KeyFormatError",
    "KeyNotFound",
    "UnsupportedAlgorithm",
    "UnsupportedKeyType",
    "create_jwt",
    "decrypt",
    "encrypt",
    "key_from_jwk",
    "key_from_native",
    "key_from_pem",
    "key_from_secret",
    "keys_from_jwks",
    "keys_to_jwks",
    "left_hash",
    "peek",
    "select_key",
    "sign",
    "verify",
    "verify_jwt",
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

_RSA1_5 = "RSA1_5"
_ECDH_CURVES = ("P-256", "P-384", "P-521", "X25519", "X448")
# Key management algorithm -> (key types, allowed curves; empty means any, encrypt operation, decrypt operation)
_ENCRYPTION_KEY_REQUIREMENTS: dict[str, tuple[tuple[str, ...], tuple[str, ...], str, str]] = {
    _RSA1_5: (("RSA",), (), "encrypt", "decrypt"),
    "RSA-OAEP": (("RSA",), (), "encrypt", "decrypt"),
    "RSA-OAEP-256": (("RSA",), (), "encrypt", "decrypt"),
    "A128KW": (("oct",), (), "wrapKey", "unwrapKey"),
    "A192KW": (("oct",), (), "wrapKey", "unwrapKey"),
    "A256KW": (("oct",), (), "wrapKey", "unwrapKey"),
    "ECDH-ES": (("EC", "OKP"), _ECDH_CURVES, "deriveKey", "deriveKey"),
    "ECDH-ES+A128KW": (("EC", "OKP"), _ECDH_CURVES, "deriveKey", "deriveKey"),
    "ECDH-ES+A192KW": (("EC", "OKP"), _ECDH_CURVES, "deriveKey", "deriveKey"),
    "ECDH-ES+A256KW": (("EC", "OKP"), _ECDH_CURVES, "deriveKey", "deriveKey"),
}
ALLOWED_ENCRYPTION_ALGS: tuple[str, ...] = tuple(alg for alg in _ENCRYPTION_KEY_REQUIREMENTS if alg != _RSA1_5)
ALLOWED_ENCRYPTION_ENCS: tuple[str, ...] = (
    "A128CBC-HS256",
    "A192CBC-HS384",
    "A256CBC-HS512",
    "A128GCM",
    "A192GCM",
    "A256GCM",
)
# AES key wrap algorithm -> length of the key derived from a secret (OpenID Connect Core 10.2)
_KEY_WRAP_LENGTHS = {"A128KW": 16, "A192KW": 24, "A256KW": 32}
_ZIP = "DEF"
# Also the single message for every RSA1_5 decryption failure, so errors are no padding oracle
_DECRYPTION_FAILED = "Decryption failed"
# Hash size of an algorithm -> hash function for `left_hash`
_LEFT_HASHES = {"256": hashlib.sha256, "384": hashlib.sha384, "512": hashlib.sha512}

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
_NATIVE_PRIVATE_TYPES = (
    rsa.RSAPrivateKey,
    ec.EllipticCurvePrivateKey,
    ed25519.Ed25519PrivateKey,
    ed448.Ed448PrivateKey,
    x25519.X25519PrivateKey,
    x448.X448PrivateKey,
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


class UnsupportedKeyType(KeyFormatError):
    """JWK `kty` is not supported; a JWKS consumer should skip such keys (RFC 7517, Section 5)."""


class DecryptionError(JoseError):
    """Decryption failed."""


class InvalidClaim(JoseError):
    """JWT claims are malformed or not valid now."""


class ExpiredToken(InvalidClaim):
    """JWT has expired."""


class _Registry(jws.JWSRegistry):
    """JWS registry with raised size limits and `none`-only security warnings."""

    max_header_length = 8 * 1024
    # joserfc checks the base64url segment; this admits ML-DSA-87 signatures (4627 bytes, 6170 encoded, FIPS 204)
    # ahead of joserfc support for ML-DSA (authlib/joserfc#129)
    max_signature_length = 8 * 1024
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


class _JWERegistry(jwe.JWERegistry):
    """JWE registry with raised size limits and `RSA1_5`-only security warnings."""

    max_protected_header_length = 8 * 1024
    max_encrypted_key_length = 2 * 1024
    # joserfc checks the base64url segment; this admits a 1 MiB ciphertext
    max_ciphertext_length = math.ceil(1024 * 1024 * 4 / 3)

    def get_alg(self, name: str) -> JWEAlgModel:
        """Like the base method, but emit the security warning only for `RSA1_5`."""
        if name not in self.algorithms["alg"] or name not in (self.allowed or ()):
            raise backend_errors.UnsupportedAlgorithmError(f"Algorithm of '{name}' is not allowed")
        alg = self.algorithms["alg"][name]
        if name == _RSA1_5:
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

    def __eq__(self, other: object) -> bool:
        """Keys are equal when their JWK members, private ones included, and secret origin are equal."""
        if not isinstance(other, Key):
            return NotImplemented
        return self._from_secret == other._from_secret and self._key.dict_value == other._key.dict_value

    def __hash__(self) -> int:
        return hash(self.thumbprint())

    def thumbprint(self) -> str:
        """Return the RFC 7638 SHA-256 thumbprint, base64url encoded."""
        return self._key.thumbprint()

    def to_dict(self, private: bool = False) -> dict[str, Any]:
        """Export as a JWK; a public key is exported as public even when `private` is set.

        Raises:
            KeyFormatError: A symmetric key is exported without `private`, or a key from `key_from_native` with it.
        """
        if isinstance(self._key, OctKey) and not private:
            raise KeyFormatError("Symmetric keys have no public form")
        self._check_exportable(private)
        return dict(self._key.as_dict(private=private and self._key.is_private))

    def to_pem(self, private: bool = False) -> bytes:
        """Export as PEM; a public key is exported as public even when `private` is set.

        Raises:
            KeyFormatError: The key is symmetric, or from `key_from_native` and exported with `private`.
        """
        if isinstance(self._key, OctKey):
            raise KeyFormatError("Symmetric keys have no PEM form")
        self._check_exportable(private)
        return self._key.as_pem(private=private and self._key.is_private)

    def _check_exportable(self, private: bool) -> None:
        """Refuse a private export of a key whose JWK holds only the public half (see `key_from_native`)."""
        asymmetric_private = self._key.is_private and not isinstance(self._key, OctKey)
        if private and asymmetric_private and "d" not in self._key.dict_value:
            raise KeyFormatError("Private key material is not exportable")


def key_from_jwk(jwk: dict[str, Any], from_secret: bool = False) -> Key:
    """Load a key from a JWK dict; `from_secret` marks an oct key as a shared secret like `key_from_secret`."""
    with _importing():
        key_class = _KEY_CLASSES.get(jwk["kty"])
        if key_class is None:
            raise UnsupportedKeyType("Unsupported key type: {}".format(jwk["kty"]))
        return Key(key_class.import_key(jwk), from_secret and key_class is OctKey)


def key_from_pem(data: bytes, password: bytes | None = None) -> Key:
    """Load an RSA, EC or OKP key from a PEM private or public key."""
    native = _load_pem(data, password)
    with _importing():
        backend_key = _native_key_class(native).import_key(native)
        # Fail here for keys joserfc cannot express as a JWK (e.g. unsupported curves)
        backend_key.as_dict()
        return Key(backend_key)


def key_from_native(private_key: Any, kid: str | None = None, use: str | None = None, alg: str | None = None) -> Key:
    """Load an RSA, EC or OKP key from a `cryptography` private key object, optionally with `kid`, `use` and `alg`.

    `alg` restricts the key to one signing or key management algorithm, e.g. the only mechanism an HSM permits for
    it; it must fit the key type, curve and `use`.

    The private half is never read: only the object's `public_key()` and its signing, decryption or key exchange
    methods are called. This admits keys whose private material cannot be extracted, such as keys in a hardware
    security module exposed through PKCS#11 as `cryptography` key objects. For the same reason, such a key cannot be
    exported with `private`.
    """
    if not isinstance(private_key, _NATIVE_PRIVATE_TYPES):
        raise KeyFormatError("Expected a cryptography private key, got {}".format(type(private_key).__name__))
    # Each backend class accepts only its own key types; `_native_key_class` pairs them at runtime
    native = cast(Any, private_key)
    key_class = _native_key_class(native)
    members = {name: value for name, value in (("kid", kid), ("use", use), ("alg", alg)) if value is not None}
    with _importing():
        # joserfc takes the given JWK as the key's dict form instead of exporting the private numbers
        public = key_class.import_key(native.public_key()).as_dict()
        key = Key(key_class(native, {**public, **members}))
    if alg is not None and not _fits(key, alg):
        raise KeyFormatError("Algorithm {} does not fit this key".format(alg))
    return key


def _fits(key: Key, alg: str) -> bool:
    """Return whether the private `key` can sign or decrypt with `alg`."""
    if alg in _KEY_REQUIREMENTS:
        return _is_suitable(key, alg, "sign")
    if alg in _ENCRYPTION_KEY_REQUIREMENTS:
        return _is_suitable_for_encryption(key, alg, decrypting=True)
    return False


def _native_key_class(native: Any) -> type[RSAKey | ECKey | OKPKey]:
    """Return the backend key class holding a `cryptography` key object."""
    if isinstance(native, (rsa.RSAPrivateKey, rsa.RSAPublicKey)):
        return RSAKey
    if isinstance(native, (ec.EllipticCurvePrivateKey, ec.EllipticCurvePublicKey)):
        return ECKey
    if isinstance(native, _OKP_TYPES):
        return OKPKey
    raise KeyFormatError("Unsupported key type: {}".format(type(native).__name__))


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
    """Load all keys from a JWKS dict or JSON string, skipping keys with an unsupported `kty` (RFC 7517, Section 5).

    Raises:
        KeyFormatError: `jwks` is not a JWKS, or a key of a supported type fails to load.
    """
    if isinstance(jwks, str):
        try:
            jwks = json.loads(jwks)
        except ValueError as exc:
            raise KeyFormatError("Invalid JWKS JSON") from exc
    entries = jwks.get("keys") if isinstance(jwks, dict) else None
    if not isinstance(entries, list):
        raise KeyFormatError("JWKS must contain a 'keys' list")
    keys = []
    for entry in entries:
        try:
            keys.append(key_from_jwk(entry))
        except UnsupportedKeyType:
            continue
    return keys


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


def encrypt(
    plaintext: bytes,
    key: Key,
    alg: str,
    enc: str,
    headers: Mapping[str, Any] | None = None,
    allow_rsa1_5: bool = False,
) -> str:
    """Create a compact JWE.

    Args:
        plaintext: Bytes to encrypt.
        key: Recipient key; only its public part is used.
        alg: Key management algorithm from `ALLOWED_ENCRYPTION_ALGS`, or "RSA1_5" together with `allow_rsa1_5`.
        enc: Content encryption algorithm from `ALLOWED_ENCRYPTION_ENCS`.
        headers: Extra protected header members such as `zip` or `cty`; `alg`, `enc` and the key's `kid` take
            precedence.
        allow_rsa1_5: Permit `RSA1_5`.
    """
    if alg not in ALLOWED_ENCRYPTION_ALGS and not (alg == _RSA1_5 and allow_rsa1_5):
        raise UnsupportedAlgorithm("Algorithm {} is not allowed".format(alg))
    if enc not in ALLOWED_ENCRYPTION_ENCS:
        raise UnsupportedAlgorithm("Encryption {} is not allowed".format(enc))
    if not _is_suitable_for_encryption(key, alg, decrypting=False):
        raise KeyNotFound("Key is not suitable for encrypting with {}".format(alg))

    protected = {**(headers or {}), "alg": alg, "enc": enc}
    if key.kid is not None:
        protected["kid"] = key.kid
    with _backend():
        return jwe.encrypt_compact(
            protected, plaintext, _encryption_key(key, alg), registry=_jwe_registry((alg,), (enc,))
        )


def decrypt(
    token: str,
    keys: Sequence[Key],
    algs: Sequence[str] | None = None,
    encs: Sequence[str] | None = None,
    allow_rsa1_5: bool = False,
) -> bytes:
    """Decrypt a compact JWE and return its plaintext.

    Args:
        token: Compact JWE.
        keys: Candidate decryption keys; the header `kid` picks one, otherwise suitable keys are tried in turn.
        algs: Expected key management algorithms, a non-empty subset of `ALLOWED_ENCRYPTION_ALGS` (plus `RSA1_5`
            with `allow_rsa1_5`); defaults to all.
        encs: Expected content encryption algorithms, a non-empty subset of `ALLOWED_ENCRYPTION_ENCS`; defaults to
            all.
        allow_rsa1_5: Accept `RSA1_5`, also as a member of `algs`.
    """
    supported_algs = ALLOWED_ENCRYPTION_ALGS + ((_RSA1_5,) if allow_rsa1_5 else ())
    allowed_algs = _expected(algs, supported_algs)
    allowed_encs = _expected(encs, ALLOWED_ENCRYPTION_ENCS)
    registry = _jwe_registry(allowed_algs, allowed_encs)

    with _backend():
        header = _jwe_header(token, registry)
    alg, enc = header.get("alg"), header.get("enc")
    if alg not in allowed_algs or enc not in allowed_encs:
        raise UnsupportedAlgorithm("Algorithm {} with encryption {} is not allowed".format(alg, enc))

    kid = header.get("kid")
    epk = header.get("epk")
    crv = epk.get("crv") if isinstance(epk, dict) else None
    candidates = [
        key
        for key in keys
        if (kid is None or key.kid == kid) and _is_suitable_for_encryption(key, alg, decrypting=True, crv=crv)
    ]
    if not candidates:
        raise KeyNotFound("No suitable key for alg={} kid={}".format(alg, kid))
    try:
        return _decrypt_with(token, candidates, alg, registry)
    except JoseError:
        if alg != _RSA1_5:
            raise
        raise DecryptionError(_DECRYPTION_FAILED) from None


def _decrypt_with(token: str, keys: Sequence[Key], alg: str, registry: _JWERegistry) -> bytes:
    """Decrypt `token` with the first of `keys` that fits."""
    with _backend():
        for key in keys:
            try:
                plaintext = jwe.decrypt_compact(token, _encryption_key(key, alg), registry=registry).plaintext
            except (backend_errors.DecodeError, backend_errors.InvalidKeyLengthError):
                continue
            return cast(bytes, plaintext)
    raise DecryptionError(_DECRYPTION_FAILED)


def _encryption_key(key: Key, alg: str) -> _BackendKey:
    """Return the backend key for `alg`; an AES key wrap key is derived from a secret as `sha256(secret)[:n]`."""
    length = _KEY_WRAP_LENGTHS.get(alg)
    if length is None or not key.from_secret or not isinstance(key._key, OctKey):
        return key._key
    derived = hashlib.sha256(key._key.raw_value).digest()[:length]
    return OctKey(derived, derived)


def _jwe_registry(algs: Sequence[str], encs: Sequence[str]) -> _JWERegistry:
    """Return a JWE registry that accepts only `algs`, `encs` and DEFLATE compression."""
    return _JWERegistry(algorithms=[*algs, *encs, _ZIP], strict_check_header=False)


def _jwe_header(token: str, registry: _JWERegistry) -> dict[str, Any]:
    """Return the protected header of a compact JWE."""
    segments = token.encode().split(b".")
    if len(segments) != 5:
        raise JoseError("Invalid JWE")
    registry.validate_protected_header_size(segments[0])
    header = json_b64decode(segments[0])
    if not isinstance(header, dict):
        raise JoseError("Invalid JWE header")
    return header


def _is_suitable_for_encryption(key: Key, alg: str, decrypting: bool, crv: str | None = None) -> bool:
    """Return whether `key` may be used to encrypt or decrypt with `alg`; `crv` is the curve of the sender's key."""
    ktys, curves, encrypt_op, decrypt_op = _ENCRYPTION_KEY_REQUIREMENTS[alg]
    key_crv = key._key.get("crv")
    key_ops = key._key.get("key_ops")
    return (
        key.kty in ktys
        and (not curves or (key_crv in curves and crv in (None, key_crv)))
        and key.use != "sig"
        and key.alg in (None, alg)
        and (key_ops is None or (decrypt_op if decrypting else encrypt_op) in key_ops)
        and (not decrypting or key._key.is_private)
    )


def create_jwt(
    claims: Mapping[str, Any],
    key: Key | None,
    alg: str,
    headers: Mapping[str, Any] | None = None,
    allow_none: bool = False,
) -> str:
    """Create a JWT signed as a compact JWS; arguments other than `claims` are as for `sign`."""
    try:
        payload = json.dumps(dict(claims), separators=(",", ":"), allow_nan=False).encode()
    except (TypeError, ValueError) as exc:
        raise InvalidClaim("JWT claims are not JSON serializable") from exc
    return sign(payload, key, alg, headers, allow_none)


def verify_jwt(
    token: str,
    keys: Sequence[Key],
    algs: Sequence[str] | None = None,
    allow_none: bool = False,
    leeway: int = 0,
    now: int | None = None,
) -> dict[str, Any]:
    """Verify a JWT signed as a compact JWS and return its claims; `exp`, `nbf` and `iat` are checked when present.

    Args:
        token: Compact JWS.
        keys: Candidate verification keys.
        algs: Expected signing algorithms.
        allow_none: Accept an unsigned token; ignored when `algs` is given.
        leeway: Allowed clock skew in seconds.
        now: Current time as a Unix timestamp; defaults to the system clock.
    """
    payload = verify(token, keys, algs, allow_none)
    try:
        claims = json.loads(payload, parse_constant=_reject_json_constant)
    except ValueError as exc:
        raise InvalidClaim("JWT claims are not valid JSON") from exc
    if not isinstance(claims, dict):
        raise InvalidClaim("JWT claims must be a JSON object")
    try:
        JWTClaimsRegistry(now=now, leeway=leeway).validate(claims)
    except backend_errors.ExpiredTokenError as exc:
        raise ExpiredToken(str(exc)) from exc
    except backend_errors.ClaimError as exc:
        raise InvalidClaim(str(exc)) from exc
    return claims


def _expected(names: Sequence[str] | None, allowed: tuple[str, ...]) -> tuple[str, ...]:
    """Return `names` if it is a non-empty subset of `allowed`, or `allowed` when `names` is None."""
    if names is None:
        return allowed
    if not names or any(name not in allowed for name in names):
        raise UnsupportedAlgorithm("Expected algorithms {} are not allowed".format(list(names)))
    return tuple(names)


def _reject_json_constant(name: str) -> Any:
    """Reject the non-standard JSON constants `NaN`, `Infinity` and `-Infinity`."""
    raise ValueError("Invalid JSON constant {}".format(name))


def peek(token: str) -> tuple[dict[str, Any], dict[str, Any] | None]:
    """Return the protected header and the claims of a compact JWS or JWE without verifying or decrypting it.

    The claims are None for a JWE.

    Raises:
        JoseError: The token is neither a compact JWS with a JSON object payload nor a compact JWE.
    """
    segments = token.split(".")
    if len(segments) not in (3, 5):
        raise JoseError("Not a compact JWS or JWE")
    header = _json_segment(segments[0])
    if not isinstance(header.get("alg"), str):
        raise JoseError("Header has no algorithm")
    return header, None if len(segments) == 5 else _json_segment(segments[1])


def _json_segment(segment: str) -> dict[str, Any]:
    """Decode a base64url segment holding a JSON object."""
    try:
        value = json.loads(base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4)))
    except (ValueError, RecursionError) as exc:
        raise JoseError("Invalid token segment") from exc
    if not isinstance(value, dict):
        raise JoseError("Token segment is not a JSON object")
    return value


def left_hash(value: str | bytes, alg: str) -> str:
    """Return the base64url encoded left half of the hash of `value` used for `at_hash` and `c_hash`.

    Args:
        value: Access token or code.
        alg: Signing algorithm of the ID token; `EdDSA` uses SHA-512.
    """
    if alg not in ALLOWED_SIGNING_ALGS:
        raise UnsupportedAlgorithm("Algorithm {} has no hash".format(alg))
    digest = _LEFT_HASHES["512" if alg == "EdDSA" else alg[-3:]](
        value.encode() if isinstance(value, str) else value
    ).digest()
    return base64.urlsafe_b64encode(digest[: len(digest) // 2]).rstrip(b"=").decode()


def select_key(keys: Sequence[Key], alg: str, operation: str) -> Key | None:
    """Return the first of `keys` suitable for `operation` with `alg`, or None.

    Args:
        keys: Candidate keys.
        alg: Signing algorithm for `sign` and `verify`, key management algorithm for `encrypt` and `decrypt`.
        operation: One of `sign`, `verify`, `encrypt` or `decrypt`; `sign` and `decrypt` need a private key.
    """
    if operation in ("sign", "verify") and alg in _KEY_REQUIREMENTS:
        return next(
            (
                key
                for key in keys
                if _is_suitable(key, alg, operation) and (operation == "verify" or key._key.is_private)
            ),
            None,
        )
    if operation in ("encrypt", "decrypt") and alg in _ENCRYPTION_KEY_REQUIREMENTS:
        decrypting = operation == "decrypt"
        return next((key for key in keys if _is_suitable_for_encryption(key, alg, decrypting)), None)
    return None
