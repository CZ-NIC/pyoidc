"""Settings for oic objects.

.. CAUTION::
    This part is under development.
    Most of the configuration options are being converted from keyword arguments to settings class.
    Using the settings class is optional for now, but will become a necessity later on.

In order to configure some objects in PyOIDC, you need a settings object.
If you need to add some settings, make sure that you settings class inherits from the appropriate class in this module.

The settings make use of `pydantic-settings <https://docs.pydantic.dev/usage/settings/>`_ library.
It is possible to instance them directly or use environment values to fill the settings.
"""

import json
import re
from collections.abc import MutableMapping
from typing import Annotated, Any

import requests
from pydantic import InstanceOf, field_validator
from pydantic_settings import BaseSettings, NoDecode

_SCHEME_PATTERN = re.compile(r"[a-z0-9+.\-*?\[\]!]+")


class PyoidcSettings(BaseSettings):
    """Main class for all settings shared among consumer and client."""

    verify_ssl: bool | str = True
    """
    Control TLS server certificate validation:

    * If set to True the certificate is validated against the global settings,
    * If set to False, no validation is performed.
    * If set to a filename this is used as a certificate bundle in openssl format.
    * If set to a directory name this is used as a CA directory in the openssl format.
    """
    client_cert: None | str | tuple[str, str] = None
    """
    Local cert to use as client side certificate.
    Can be a single file (containing the private key and the certificate) or a tuple of both file's path.
    """
    timeout: float | tuple[float, float] = 5
    """
    Timeout for requests library.
    Can be specified either as a single float or as a tuple of floats.
    For more details, refer to ``requests`` documentation.
    """
    allow_rsa1_5: bool = False
    """
    Allow the ``RSA1_5`` JWE key management algorithm, which is insecure and disabled by default.
    Providers advertise it only when enabled.
    """


class ClientSettings(PyoidcSettings):
    """Base settings for consumer shared among OAuth 2.0 and OpenID Connect."""

    requests_session: requests.Session | None = None
    """Instance of `requests.Session` with configuration options."""
    code_verifier_store: Annotated[InstanceOf[MutableMapping] | None, NoDecode] = None
    """
    Where to keep the PKCE code verifiers between the authorization and the access token request, keyed by state.

    Any mutable mapping, e.g. a thin wrapper around a database or cache, so that another client instance (or process)
    can send the access token request. The client only reads, writes and deletes single entries.
    If not set, each client keeps its verifiers in its own in-memory dict.
    This is a live object, so it cannot be set from the environment.
    """
    webfinger_allow_private_hosts: bool = False
    """
    Allow WebFinger discovery against hosts that resolve to non-public (loopback, private, link-local, reserved, ...)
    addresses. This applies to the WebFinger endpoint, every redirect and the discovered issuer.
    Only enable this when discovering providers on a private network and the identifiers are trusted,
    as it otherwise allows server-side request forgery.
    """


class OauthClientSettings(ClientSettings):
    """Specific settings for OAuth 2.0 consumer."""


class OicClientSettings(OauthClientSettings):
    """Settings for OpenID Connect Client."""


class OauthConsumerSettings(OauthClientSettings):
    """Settings for OAuth 2.0 client."""


class ServerSettings(PyoidcSettings):
    """Base settings for server shared among OAuth 2.0 and OpenID Connect."""


class OauthServerSettings(ServerSettings):
    """Specific settings for OAuth 2.0 server."""


class OicServerSettings(OauthServerSettings):
    """Specific settings for OpenID Connect server."""


class OauthProviderSettings(OauthServerSettings):
    """Specific settings for OAuth 2.0 provider."""

    capabilities: dict[str, Any] | None = None
    """
    Custom server capabilities dictionary overriding ``provider_features()`` defaults.

    Passed to the provider configuration message class during provider initialization
    after validating against ``verify_capabilities()``.
    """


class OicProviderSettings(OicServerSettings, OauthProviderSettings):
    """Specific settings for OpenID Connect provider."""

    native_redirect_schemes: Annotated[list[str], NoDecode] = []
    """
    Extra URI schemes that native clients may register, besides the reverse-domain schemes (containing a ``.``)
    recommended by RFC 8252.
    Entries are :mod:`fnmatch` patterns, for example ``"myapp"`` or ``"ms-*"``, matched case-insensitively.
    ``"*"`` allows any custom scheme (the behaviour before RFC 8252 was enforced).
    Forbidden schemes (e.g. ``javascript``, ``data`` or ``mailto``) are never allowed.
    Entries are lowercased, and must be bare schemes (no ``:`` or ``/``).
    The environment variable ``NATIVE_REDIRECT_SCHEMES`` takes a JSON list or a comma-separated string.
    """

    @field_validator("native_redirect_schemes", mode="before")
    @classmethod
    def _parse_native_redirect_schemes(cls, value: Any) -> Any:
        """Accept a JSON list or a comma-separated string, normalize and validate the entries."""
        if isinstance(value, str):
            stripped = value.strip()
            if stripped.startswith("["):
                try:
                    value = json.loads(stripped)
                except ValueError as err:
                    raise ValueError("native_redirect_schemes is not a valid JSON list") from err
            else:
                value = stripped.split(",")
        if not isinstance(value, (list, tuple)):
            return value
        result: list[str] = []
        for item in value:
            if not isinstance(item, str):
                raise ValueError("native_redirect_schemes entries must be strings")
            scheme = item.strip().lower()
            if not scheme:
                continue
            if not _SCHEME_PATTERN.fullmatch(scheme):
                raise ValueError(
                    "Invalid native_redirect_schemes entry {!r}: expected a bare scheme or pattern without "
                    "':' or '/'".format(item)
                )
            result.append(scheme)
        return result
