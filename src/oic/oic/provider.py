import hashlib
import hmac
import ipaddress
import json
import logging
import os
import socket
import time
import unicodedata
import uuid
import warnings
from collections.abc import Sequence
from fnmatch import fnmatchcase
from functools import cmp_to_key
from http.cookies import SimpleCookie
from typing import Any
from urllib.parse import ParseResult, parse_qs, unquote, urlencode, urljoin, urlparse, urlsplit

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from requests import RequestException

from oic import jose, rndstr
from oic.exception import FailedAuthentication, InvalidRequest, MessageException, NotForMe, ParameterError, UnSupported
from oic.oauth2 import compact, error_response, redirect_authz_error
from oic.oauth2.base import PBase
from oic.oauth2.exception import CapabilitiesMisMatch, VerificationError
from oic.oauth2.message import Message, MissingSigningKey, by_schema
from oic.oauth2.provider import DELIM, STR, Endpoint
from oic.oauth2.provider import Provider as AProvider
from oic.oic import PREFERENCE2PROVIDER, PROVIDER_DEFAULT, Server, claims_match, scope2claims
from oic.oic.message import (
    BACK_CHANNEL_LOGOUT_EVENT,
    SCOPE2CLAIMS,
    AccessTokenResponse,
    AuthorizationResponse,
    Claims,
    ClientRegistrationErrorResponse,
    IdToken,
    OIDCMessageFactory,
    OpenIDRequest,
    OpenIDSchema,
)
from oic.utils import sort_sign_alg
from oic.utils.http_util import (
    OAUTH2_NOCACHE_HEADERS,
    BadRequest,
    CookieDealer,
    Created,
    Response,
    SeeOther,
)
from oic.utils.jwt import JWT
from oic.utils.keystore import KeyStore
from oic.utils.sanitize import sanitize
from oic.utils.sdb import AccessCodeUsed, ExpiredToken, WrongClient, WrongTokenType, session_get
from oic.utils.session_backend import AuthnEvent
from oic.utils.settings import OicProviderSettings
from oic.utils.template_render import render_template
from oic.utils.time_util import utc_time_sans_frac

__author__ = "rohe0002"

logger = logging.getLogger(__name__)

SWD_ISSUER = "http://openid.net/specs/connect/1.0/issuer"


# Schemes that must never be registered, not even as a native client "custom scheme".
# No setting can override this list.
FORBIDDEN_SCHEMES = (
    # Script execution and local content
    "javascript",
    "data",
    "vbscript",
    "file",
    # Browser-internal schemes
    "about",
    "blob",
    "filesystem",
    "view-source",
    "jar",
    # Windows protocol handlers with a history of exploitation (e.g. Follina CVE-2022-30190)
    "ms-msdt",
    "search-ms",
    "search",
    "ms-officecmd",
    # Network shares, may leak NTLM credentials
    "smb",
    "ldap",
    # Non-callback communication schemes
    "mailto",
    "tel",
    "sms",
    "mms",
    "callto",
    "facetime",
    "facetime-audio",
    "sip",
    "sips",
    "xmpp",
    "im",
    "irc",
    # Legacy network protocols
    "ftp",
    "news",
    "nntp",
    "telnet",
    "gopher",
    # Browser and extension internals
    "chrome",
    "chrome-extension",
    "moz-extension",
    "resource",
)


def _is_loopback_host(host: str | None, include_unspecified: bool = False) -> bool:
    """Check whether `host` names the local machine.

    Covers `localhost` and `*.localhost` names (with an optional trailing dot), loopback IPv4/IPv6 addresses
    including IPv4-mapped IPv6 and the shorthand IPv4 forms accepted by browsers (e.g. `127.1`, `2130706433`).

    :param host: Hostname as returned by `urlparse` (lowercase, without IPv6 brackets)
    :param include_unspecified: Also treat the unspecified address (`0.0.0.0`, `::`) as local
    :return: True if the host is local
    """
    if not host:
        return False
    host = host.rstrip(".")
    if host == "localhost" or host.endswith(".localhost"):
        return True
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        try:
            ip = ipaddress.IPv4Address(socket.inet_aton(host))
        except OSError:
            return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return ip.is_loopback or (include_unspecified and ip.is_unspecified)


def _is_forbidden_char(c: str) -> bool:
    """Whitespace, ASCII/C1 control characters and invisible format characters (Unicode category Cf)."""
    return c.isspace() or ord(c) < 0x20 or 0x7F <= ord(c) <= 0x9F or unicodedata.category(c) == "Cf"


def _parse_registered_uri(
    uri: str,
    client_type: str,
    exc_cls: type[Exception],
    name: str,
    native_schemes: Sequence[str] = (),
) -> ParseResult:
    """Parse and check a registered (post logout) redirect URI.

    Checks that the URI is a well formed absolute URI without whitespace, that http(s) URIs have a host and
    a valid port, and that the scheme is acceptable for the client type: web clients may only use http(s),
    native clients may also use custom schemes. A custom scheme is rejected if it is in `FORBIDDEN_SCHEMES`,
    otherwise accepted if it contains a "." (RFC 8252 reverse-domain form) or matches one of `native_schemes`.

    :param uri: The URI to check
    :param client_type: `web` or `native`
    :param exc_cls: Exception class to raise on failure
    :param name: Parameter name used in error messages
    :param native_schemes: `fnmatch` patterns of extra custom schemes allowed for native clients
    :return: Parsed URI
    :raises: exc_cls
    """
    if not isinstance(uri, str) or any(_is_forbidden_char(c) for c in uri):
        raise exc_cls("{} must not contain whitespace, control or invisible characters".format(name))
    try:
        p = urlparse(uri)
        p.port  # noqa: B018 # raises ValueError for an invalid port
    except ValueError as err:
        raise exc_cls("{} is not a valid URI".format(name)) from err
    if not p.scheme:
        raise exc_cls("{} must be an absolute URI".format(name))
    if p.scheme in ["http", "https"]:
        if not p.hostname:
            raise exc_cls("{} must contain a host".format(name))
    elif client_type != "native":
        raise exc_cls("{} must use http or https".format(name))
    elif p.scheme in FORBIDDEN_SCHEMES:
        raise exc_cls("{} must not use the {} scheme".format(name, p.scheme))
    elif "." not in p.scheme and not any(fnmatchcase(p.scheme, pattern.lower()) for pattern in native_schemes):
        raise exc_cls(
            "{} custom scheme {} must contain a '.' (RFC 8252) or be allowed by the native_redirect_schemes "
            "setting".format(name, p.scheme)
        )
    return p


def _proper_path(path: str) -> str:
    """Clean up the path specification so it looks like "./" <path> "/"."""
    if path.startswith("/"):
        path = ".{}".format(path)
    elif path.startswith(".") and not path.startswith("./"):
        path = path.lstrip(".")
        if path.startswith("/"):
            path = ".{}".format(path)
    elif not path.startswith("./"):
        path = "./{}".format(path)

    if not path.endswith("/"):
        path += "/"

    return path


def _load_or_create_rsa_key(vault_path: str) -> jose.Key:
    """Load the private RSA key `pyoidc` from `vault_path`; create and store it with its public key when missing."""
    filename = os.path.join(vault_path, "pyoidc")
    try:
        with open(filename, "rb") as f:
            return jose.key_from_pem(f.read())
    except FileNotFoundError:
        pass

    native = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = native.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()
    )
    os.makedirs(vault_path, exist_ok=True)
    with os.fdopen(os.open(filename, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
        f.write(pem)
    with open("{}.pub".format(filename), "wb") as f:
        f.write(
            native.public_key().public_bytes(
                serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
            )
        )
    return jose.key_from_pem(pem)


def _same_kind(key: jose.Key, other: jose.Key) -> bool:
    """Return whether `key` has the type and usage of `other`, and for EC keys also its curve."""
    if key.kty != other.kty or key.use != other.use:
        return False
    return key.kty != "EC" or key.to_dict().get("crv") == other.to_dict().get("crv")


class InvalidRedirectURIError(Exception):
    pass


class InvalidSectorIdentifier(Exception):
    pass


class InvalidPostLogoutUri(Exception):
    """Raised when the post_logout_redirect_uris are not valid."""


def devnull(txt):
    pass


def do_authorization(user):
    return ""


def secret(seed, sid):
    msg = "{}{}{}".format(time.time(), rndstr(10), sid).encode("utf-8")
    csum = hmac.new(seed, msg, hashlib.sha224)
    return csum.hexdigest()


def code_token_response(**kwargs):
    _areq = kwargs["areq"]
    _scode = kwargs["scode"]
    _sdb = kwargs["sdb"]

    aresp = AuthorizationResponse()

    for key in ["state", "nonce", "scope"]:
        try:
            aresp[key] = _areq[key]
        except KeyError:
            pass

    aresp["code"] = _scode

    _dic = _sdb.upgrade_to_token(_scode, issue_refresh=False)
    for prop in AccessTokenResponse.c_param.keys():
        try:
            aresp[prop] = _dic[prop]
        except KeyError:
            pass

    return aresp


def location_url(response_type, redirect_uri, query):
    if response_type in [["code"], ["token"], ["none"]]:
        return "{}?{}".format(redirect_uri, query)
    else:
        return "{}#{}".format(redirect_uri, query)


def construct_uri(item):
    (base_url, query) = item
    if query:
        return "{}?{}".format(base_url, urlencode(query))
    else:
        return base_url


class AuthorizationEndpoint(Endpoint):
    etype = "authorization"
    url = "authorization"


class TokenEndpoint(Endpoint):
    etype = "token"
    url = "token"


class UserinfoEndpoint(Endpoint):
    etype = "userinfo"
    url = "userinfo"


class RegistrationEndpoint(Endpoint):
    etype = "registration"
    url = "registration"


class EndSessionEndpoint(Endpoint):
    etype = "end_session"
    url = "end_session"


RESPONSE_TYPES_SUPPORTED = [
    ["code"],
    ["token"],
    ["id_token"],
    ["code", "token"],
    ["code", "id_token"],
    ["id_token", "token"],
    ["code", "token", "id_token"],
    ["none"],
]

CAPABILITIES = {
    "response_types_supported": [" ".join(x) for x in RESPONSE_TYPES_SUPPORTED],
    "token_endpoint_auth_methods_supported": [
        "client_secret_post",
        "client_secret_basic",
        "client_secret_jwt",
        "private_key_jwt",
    ],
    "response_modes_supported": ["query", "fragment", "form_post"],
    "subject_types_supported": ["public", "pairwise"],
    "grant_types_supported": [
        "authorization_code",
        "implicit",
        "urn:ietf:params:oauth:grant-type:jwt-bearer",
        "refresh_token",
    ],
    "claim_types_supported": ["normal", "aggregated", "distributed"],
    "claims_parameter_supported": True,
    "request_parameter_supported": True,
    "request_uri_parameter_supported": True,
}


class Provider(AProvider):
    def __init__(
        self,
        name,
        sdb,
        cdb,
        authn_broker,
        userinfo,
        authz,
        client_authn,
        symkey=None,
        urlmap=None,
        keyjar=None,
        hostname="",
        template_lookup=None,
        template=None,
        verify_ssl=None,
        capabilities=None,
        schema=OpenIDSchema,
        jwks_uri="",
        jwks_name="",
        baseurl=None,
        client_cert=None,
        extra_claims=None,
        template_renderer=render_template,
        extra_scope_dict=None,
        message_factory=OIDCMessageFactory,
        post_logout_page=None,
        self_signing_alg="RS256",
        logout_path="",
        settings: OicProviderSettings | None = None,
    ):
        self.settings = settings or OicProviderSettings()
        if verify_ssl is not None:
            warnings.warn(
                "`verify_ssl` is deprecated, please use `settings` instead if you need to set a non-default value.",
                DeprecationWarning,
                stacklevel=2,
            )
            self.settings.verify_ssl = verify_ssl
        if client_cert is not None:
            warnings.warn(
                "`client_cert` is deprecated, please use `settings` instead if you need to set a non-default value.",
                DeprecationWarning,
                stacklevel=2,
            )
            self.settings.client_cert = client_cert
        if capabilities is not None:
            warnings.warn(
                "`capabilities` is deprecated, please use `settings` instead if you need to set a non-default value.",
                DeprecationWarning,
                stacklevel=2,
            )
            self.settings.capabilities = capabilities

        # This has to be defined before calling super()
        self.extra_claims = extra_claims
        self.extra_scope_dict = extra_scope_dict
        # Now we can call super()
        AProvider.__init__(
            self,
            name,
            sdb,
            cdb,
            authn_broker,
            authz,
            client_authn,
            symkey,
            urlmap,
            message_factory=message_factory,
            jwks_uri=jwks_uri,
            settings=self.settings,
        )
        # Should be a OIC Server not an OAuth2 server
        self.server = Server(keyjar=keyjar, message_factory=message_factory, settings=self.settings)
        # Same keyjar
        self.keyjar: KeyStore = self.server.keyjar

        self.endp.extend([UserinfoEndpoint, RegistrationEndpoint, EndSessionEndpoint])

        self.userinfo = userinfo
        self.template_renderer = template_renderer
        self.baseurl = baseurl or name
        self.cookie_name = "pyoidc"
        self.seed = b""
        self.sso_ttl = 0
        self.test_mode = False

        # Local filename
        self.jwks_name = jwks_name

        self.authn_as = None
        self.preferred_id_type = "public"
        self.hostname = hostname or socket.gethostname()

        self.force_jws = {"request_object": False, "id_token": False, "userinfo": False}

        self.jwx_def: dict[str, dict[str, str]] = {}

        self.build_jwx_def()

        self.kid: dict[str, dict[str, str]] = {"sig": {}, "enc": {}}

        # Allow custom schema (inheriting from OpenIDSchema) to be used -
        # additional attributes
        self.schema = schema

        # Logout connected attributes
        self.httpc = PBase(keyjar=self.keyjar, settings=self.settings)
        self.post_logout_page = post_logout_page
        self.signing_alg = self_signing_alg
        self.logout_path = logout_path
        self.logout_verify_url = ""

    @property
    def default_capabilities(self):
        """Define default capabilities for implementation."""
        return CAPABILITIES

    def build_jwx_def(self):
        self.jwx_def = {}

        for _typ in ["signing_alg", "encryption_alg", "encryption_enc"]:
            self.jwx_def[_typ] = {}
            for item in ["id_token", "userinfo"]:
                cap_param = "{}_{}_values_supported".format(item, _typ)
                try:
                    self.jwx_def[_typ][item] = self.capabilities[cap_param][0]
                except KeyError:
                    self.jwx_def[_typ][item] = ""

    def set_mode(self, mode):
        """Prepare OP based on parameters that govern how this OP will behave.

        :param mode:
        :return:
        """
        # Is there a signing algorithm I should use
        try:
            self.jwx_def["signing_alg"]["id_token"] = mode["sign"]
            self.jwx_def["signing_alg"]["userinfo"] = mode["sign"]
        except KeyError:
            pass
        else:
            # make sure id_token_signed_response_alg is set in client register
            # response. This will make it happen in match_preferences()
            for val in PREFERENCE2PROVIDER.values():
                if val.endswith("signing_alg_values_supported"):
                    self.capabilities[val] = [mode["sign"]]

        # Is there a encryption algorithm I should use
        try:
            _enc_alg = mode["enc_alg"]
        except KeyError:
            pass
        else:
            # make sure id_token_signed_response_alg is set in client register
            # response. This will make it happen in match_preferences()
            for val in PREFERENCE2PROVIDER.values():
                if val.endswith("encryption_alg_values_supported"):
                    self.capabilities[val] = [_enc_alg]

        # Is there a encryption enc algorithm I should use
        try:
            _enc_enc = mode["enc_enc"]
        except KeyError:
            pass
        else:
            # make sure id_token_signed_response_alg is set in client register
            # response. This will make it happen in match_preferences()
            for val in PREFERENCE2PROVIDER.values():
                if val.endswith("encryption_enc_values_supported"):
                    self.capabilities[val] = [_enc_enc]

    def id_token_as_signed_jwt(
        self,
        session,
        loa="2",
        alg="",
        code=None,
        access_token=None,
        user_info=None,
        auth_time=0,
        exp=None,
        extra_claims=None,
        **kwargs,
    ):
        if alg == "":
            alg = self.jwx_def["signing_alg"]["id_token"]

        if alg:
            logger.debug("Signing alg: %s", alg)
        else:
            alg = "none"

        _idt = self.server.make_id_token(
            session,
            loa,
            self.name,
            alg,
            code,
            access_token,
            user_info,
            auth_time,
            exp,
            extra_claims,
        )

        try:
            ckey = kwargs["keys"]
        except KeyError:
            try:
                _keyjar = kwargs["keyjar"]
            except KeyError:
                _keyjar = self.keyjar

            logger.debug("id_token: %s", sanitize(_idt.to_dict()))
            # My signing key if its RS*, can use client secret if HS*
            if alg.startswith("HS"):
                logger.debug("client_id: %s", session["client_id"])
                ckey = _keyjar.keys(session["client_id"])
                if jose.select_key(ckey, alg, "sign") is None:  # create a new key
                    _secret = self.cdb[session["client_id"]]["client_secret"]
                    ckey = [jose.key_from_secret(_secret.encode())]
            else:
                ckey = _keyjar.keys("")

        _signed_jwt = _idt.to_jwt(key=ckey, algorithm=alg, allow_none=alg == "none")

        return _signed_jwt

    def _parse_openid_request(self, request, **kwargs):
        kwargs.setdefault("allow_rsa1_5", self.settings.allow_rsa1_5)
        return OpenIDRequest().from_jwt(request, keyjar=self.keyjar, **kwargs)

    def _parse_id_token(self, id_token, redirect_uri):
        try:
            return IdToken().from_jwt(id_token, keyjar=self.keyjar, allow_rsa1_5=self.settings.allow_rsa1_5)
        except Exception as err:
            logger.error("Faulty id_token: %s", id_token)
            logger.error("Exception: %s", (err.__class__.__name__,))
            id_token = IdToken().from_jwt(id_token, verify=False)
            logger.error("IdToken: %s", id_token.to_dict())
            return redirect_authz_error("invalid_id_token_object", redirect_uri)

    @staticmethod
    def get_sector_id(redirect_uri, client_info):
        """Pick the sector id given a number of factors.

        :param redirect_uri: The redirect_uri used
        :param client_info: Information provided by the client in the client registration
        :return: A sector_id or None
        """
        _redirect_uri = unquote(redirect_uri)

        part = urlparse(_redirect_uri)
        if part.fragment:
            raise ValueError
        _base = part._replace(query="").geturl()

        sid = ""
        try:
            if _base in client_info["si_redirects"]:
                sid = client_info["sector_id"]
        except KeyError:
            try:
                uit = client_info["subject_type"]
                if uit == "pairwise":
                    sid = _base
            except KeyError:
                pass

        return sid

    def _verify_client(self, areq, aud):
        if areq["client_id"] in aud:
            return True
        else:
            return False

    def required_user(self, areq):
        req_user = ""
        try:
            _req = areq["request"]
        except KeyError:
            _req = areq

        if "id_token_hint" in _req:
            try:
                req_user = _req["id_token_hint"]["sub"]
                aud = _req["id_token_hint"]["aud"]
            except (KeyError, TypeError):
                # A signed jwt, should verify signature if I can
                jso = jose.peek(str(_req["id_token_hint"]))[1] or {}
                req_user = jso["sub"]
                aud = jso["aud"]

            if not self._verify_client(areq, aud):
                req_user = ""

        return req_user

    def is_session_revoked(self, request="", cookie=None):
        areq = parse_qs(request)
        authn, _ = self.pick_auth(areq)
        identity, _ts = authn.authenticated_as(cookie)
        return self.sdb.is_revoke_uid(identity["uid"])

    def verify_endpoint(self, request="", cookie=None, **kwargs):
        """Verify endpoint.

        :param request:
        :param cookie:
        :param kwargs:
        :return:
        """
        logger.debug("verify request: %s", sanitize(request))

        if isinstance(request, dict):
            _req = request
        else:
            _req = compact(parse_qs(request))

        try:
            areq = Message().from_urlencoded(_req["query"])
        except KeyError:
            areq = _req

        logger.debug("REQ: %s", sanitize(areq))
        try:
            authn, acr = self.pick_auth(areq, "exact")
        except Exception as err:
            logger.exception("%s", sanitize(err))
            raise

        kwargs["cookie"] = cookie
        return authn.verify(request=_req, **kwargs)

    def setup_session(self, areq, authn_event, cinfo):
        try:
            oidc_req = areq["request"]
        except KeyError:
            oidc_req = None

        sid = self.sdb.create_authz_session(authn_event, areq, oidreq=oidc_req)
        kwargs = {}
        for param in ["sector_id", "subject_type"]:
            try:
                kwargs[param] = cinfo[param]
            except KeyError:
                pass

        self.sdb.do_sub(sid, cinfo["client_salt"], **kwargs)
        return sid

    def match_sp_sep(self, first, second):
        one = [set(v.split(" ")) for v in first]
        other = [set(v.split(" ")) for v in second]
        if not any(rt in one for rt in other):
            return False
        return True

    def filter_request(self, req):  # noqa:C901 # was 18
        _cap = self.capabilities

        before = req.to_dict()

        if "claims" in req:
            if _cap["claims_parameter_supported"]:
                if _cap["claims_supported"]:
                    for part in ["userinfo", "id_token"]:
                        if part in req["claims"]:
                            _keys = list(req["claims"][part].keys())
                            for c in _keys:
                                if c not in _cap["claims_supported"]:
                                    del req["claims"][part][c]
            else:
                del req["claims"]

        if "scope" in req:
            _scopes = [s for s in req["scope"] if s in _cap["scopes_supported"]]
            req["scope"] = _scopes

        if "request" in req:
            if _cap["request_parameter_supported"] is False:
                raise InvalidRequest("Contains unsupported request parameter")

        if "request_uri" in req:
            if _cap["request_uri_parameter_supported"] is False:
                raise InvalidRequest("Contains unsupported request parameter")

        if "response_mode" in req:
            if req["response_mode"] not in _cap["response_modes_supported"]:
                raise InvalidRequest("Contains unsupported response mode")

        if "response_type" in req:
            if not self.match_sp_sep([" ".join(req["response_type"])], _cap["response_types_supported"]):
                raise InvalidRequest("Contains unsupported response type")

        if before != req.to_dict():
            msg = "Request modified from %s to %s"
            logger.warning(msg, before, req.to_dict())

        return req

    def auth_init(self, request):
        """Overriden since the filter_request can throw an InvalidRequest."""
        try:
            info = super().auth_init(request)
        except InvalidRequest as err:
            return error_response("invalid_request", "{}".format(err))
        if isinstance(info, Response):
            return info

        # An unsigned request object is accepted only from a client registered for it
        areq = info["areq"]
        if (areq.jws_header or {}).get("alg") == "none":
            if self.cdb[str(areq["client_id"])].get("request_object_signing_alg") != "none":
                return error_response("invalid_request_object", "Unsigned request object is not allowed")
        return info

    def authorization_endpoint(self, request="", cookie=None, **kwargs):
        """Authorize the client.

        :param request: The client request
        """
        info = self.auth_init(request)
        if isinstance(info, Response):
            return info

        areq = info["areq"]
        logger.info("authorization_request: %s", sanitize(areq.to_dict()))

        _cid = areq["client_id"]
        cinfo = self.cdb[str(_cid)]
        if _cid not in self.keyjar:
            self.recuperate_keys(_cid, cinfo)

        req_user = self.required_user(areq)
        if req_user:
            sids = self.sdb.get__by_sub(req_user)
            if sids:
                # anyone will do
                authn_event = self.sdb.get_authentication_event(sids[-1])
                # Is the authentication event to be regarded as valid ?
                if authn_event.valid():
                    sid = self.setup_session(areq, authn_event, cinfo)
                    return self.authz_part2(authn_event.uid, areq, sid, cookie=cookie)

            kwargs["req_user"] = req_user

        authnres = self.do_auth(info["areq"], info["redirect_uri"], cinfo, request, cookie, **kwargs)

        if isinstance(authnres, Response):
            return authnres

        logger.debug("- authenticated -")
        logger.debug("AREQ keys: %s", list(areq.keys()))

        sid = self.setup_session(areq, authnres["authn_event"], cinfo)
        return self.authz_part2(authnres["user"], areq, sid, cookie=cookie)

    def authz_part2(self, user, areq, sid, **kwargs):
        result = self._complete_authz(user, areq, sid, **kwargs)
        if isinstance(result, Response):
            return result
        else:
            aresp, headers, redirect_uri, fragment_enc = result

        if "check_session_iframe" in self.capabilities:
            salt = rndstr()
            authn_event = self.sdb.get_authentication_event(sid)  # use the last session
            state = str(authn_event.authn_time)
            aresp["session_state"] = self._compute_session_state(state, salt, areq["client_id"], redirect_uri)
            headers.append(self.write_session_cookie(state, http_only=False, same_site="None"))

        # as per the mix-up draft don't add iss and client_id if they are
        # already in the id_token.
        if "id_token" not in aresp:
            aresp["iss"] = self.name

        aresp["client_id"] = areq["client_id"]

        if self.events:
            self.events.store("protocol response", aresp)

        response = sanitize(aresp.to_dict())
        logger.info("authorization response: %s", response)

        location = aresp.request(redirect_uri, fragment_enc)
        msg = "Redirected to: '%s' :: %s"
        logger.debug(msg, sanitize(location), type(location))

        return SeeOther(str(location), headers=headers)

    def userinfo_in_id_token_claims(self, session):
        """Put userinfo claims in the id token.

        :param session:
        :return:
        """
        itc = self.server.id_token_claims(session)
        if not itc:
            return None

        _claims = by_schema(self.schema, **itc)

        if _claims:
            return self._collect_user_info(session, _claims)
        else:
            return None

    def recuperate_keys(self, cid: str, client_info: dict[str, str]) -> None:
        """Try to recuperate lost keys."""
        msg = "Lost keys for %s trying to recuperate!"
        logger.warning(msg, cid)

        # Add client secret as a symmetric key
        self.keyjar.add_secret(cid, client_info["client_secret"].encode())
        # Try to renew from jwks or jwks_uri
        if client_info.get("jwks_uri") is None and client_info.get("jwks") is None:
            logger.warning("No keys to recover.")
        else:
            self.keyjar.load_provider_keys(cid, client_info)

    def encrypt(self, payload, client_info, cid, val_type="id_token", cty=""):
        """Handle the encryption of a payload.

        Shouldn't get here unless there are encrypt parameters in client info

        :param payload: The information to be encrypted
        :param client_info: Client information
        :param cid: Client id
        :return: The encrypted information as a JWT
        """
        try:
            alg = client_info["{}_encrypted_response_alg".format(val_type)]
        except KeyError:
            logger.warning("%s NOT defined means no encryption", val_type)
            return payload
        else:
            try:
                enc = client_info["{}_encrypted_response_enc".format(val_type)]
            except KeyError as err:  # if not defined-> A128CBC-HS256 (default)
                logger.warning("undefined parameter: %s", err)
                logger.info("using default")
                enc = "A128CBC-HS256"

        logger.debug("alg=%s, enc=%s, val_type=%s", alg, enc, val_type)
        if cid not in self.keyjar:
            self.recuperate_keys(cid, client_info)
        # use the clients public key for encryption
        key = jose.select_key(self.keyjar.keys(cid), alg, "encrypt")
        if key is None:
            raise jose.KeyNotFound("No encryption key for alg={}".format(alg))
        headers = {"cty": cty} if cty else None
        return jose.encrypt(payload.encode(), key, alg, enc, headers, allow_rsa1_5=self.settings.allow_rsa1_5)

    def sign_encrypt_id_token(self, sinfo, client_info, areq, code=None, access_token=None, user_info=None):
        """Sign and or encrypt a IDToken.

        :param sinfo: Session information
        :param client_info: Client information
        :param areq: The request
        :param code: Access grant
        :param access_token: Access Token
        :param user_info: User information
        :return: IDToken instance
        """
        try:
            alg = client_info["id_token_signed_response_alg"]
        except KeyError:
            try:
                alg = self.jwx_def["signing_alg"]["id_token"]
            except KeyError:
                alg = PROVIDER_DEFAULT["id_token_signed_response_alg"]
            else:
                if not alg:
                    alg = PROVIDER_DEFAULT["id_token_signed_response_alg"]

        _authn_event = AuthnEvent.from_json(sinfo["authn_event"])
        id_token = self.id_token_as_signed_jwt(
            sinfo,
            loa=_authn_event.authn_info,
            alg=alg,
            code=code,
            access_token=access_token,
            user_info=user_info,
            auth_time=_authn_event.authn_time,
        )

        # Then encrypt
        if "id_token_encrypted_response_alg" in client_info:
            id_token = self.encrypt(id_token, client_info, areq["client_id"], "id_token", "JWT")

        return id_token

    def code_grant_type(self, areq):
        """Token authorization using Code Grant.

        RFC6749 section 4.1
        """
        _sdb = self.sdb
        _log_debug = logger.debug

        client_info = self.cdb[str(areq["client_id"])]

        try:
            _access_code = areq["code"].replace(" ", "+")
        except KeyError:  # Missing code parameter - absolutely fatal
            return error_response("invalid_request", descr="Missing code")

        # assert that the code is valid
        if self.sdb.is_revoked(_access_code):
            return error_response("invalid_grant", descr="Token is revoked")

        # Session might not exist or _access_code malformed
        try:
            _info = _sdb[_access_code]
        except KeyError:
            return error_response("invalid_grant", descr="Code is invalid")

        resp = self.check_pkce(_info, areq)
        if resp is not None:
            return resp

        # If redirect_uri was in the initial authorization request verify that it is here as well
        # Mismatch would raise in oic.oauth2.provider.Provider.token_endpoint
        if "redirect_uri" in _info and "redirect_uri" not in areq:
            return error_response("invalid_request", descr="Missing redirect_uri")

        _log_debug("All checks OK")

        issue_refresh = False
        permissions = _info.get("permission", ["offline_access"]) or ["offline_access"]
        if "offline_access" in _info["scope"] and "offline_access" in permissions:
            issue_refresh = True

        try:
            _tinfo = _sdb.upgrade_to_token(_access_code, issue_refresh=issue_refresh)
        except AccessCodeUsed as err:
            logger.error("%s", err)
            # Should revoke the token issued to this access code
            _sdb.revoke_all_tokens(_access_code)
            return error_response("invalid_grant", descr="Access Code already used")

        if "openid" in _info["scope"]:
            userinfo = self.userinfo_in_id_token_claims(_info)
            try:
                _idtoken = self.sign_encrypt_id_token(_info, client_info, areq, user_info=userinfo)
            except jose.JoseError as err:
                logger.warning("%s", err)
                return error_response("invalid_request", descr="Could not sign/encrypt id_token")

            _sdb.update_by_token(_access_code, "id_token", _idtoken)

        # Refresh the _tinfo
        _tinfo = _sdb[_access_code]

        _log_debug("_tinfo: {}".format(sanitize(_tinfo)))

        response_cls = self.server.message_factory.get_response_type("token_endpoint")
        atr = response_cls(**by_schema(response_cls, **_tinfo))

        logger.info("access_token_response: %s", sanitize(atr.to_dict()))

        return Response(atr.to_json(), content="application/json", headers=OAUTH2_NOCACHE_HEADERS)

    def refresh_token_grant_type(self, areq):
        """Token refresh.

        RFC6749 section 6
        """
        _sdb = self.sdb
        _log_debug = logger.debug

        client_id = str(areq["client_id"])
        client_info = self.cdb[client_id]

        rtoken = areq["refresh_token"]
        try:
            _info = _sdb.refresh_token(rtoken, client_id=client_id)
        except ExpiredToken:
            return error_response("invalid_grant", descr="Refresh token is expired")
        except WrongTokenType:
            return error_response("invalid_grant", descr="Not a refresh token")
        except WrongClient:
            logger.error("Refresh token was issued to another client")
            return error_response("invalid_grant", descr="Invalid refresh token")

        if "openid" in _info["scope"] and "authn_event" in _info:
            userinfo = self.userinfo_in_id_token_claims(_info)
            try:
                _idtoken = self.sign_encrypt_id_token(_info, client_info, areq, user_info=userinfo)
            except jose.JoseError as err:
                logger.warning("%s", err)
                return error_response("invalid_request", descr="Could not sign/encrypt id_token")

            sid = _sdb.access_token.get_key(_info["access_token"])
            _sdb.update(sid, "id_token", _idtoken)

        _log_debug("_info: {}".format(sanitize(_info)))

        response_cls = self.server.message_factory.get_response_type("token_endpoint")
        atr = response_cls(**by_schema(response_cls, **_info))

        logger.info("access_token_response: %s", sanitize(atr.to_dict()))

        return Response(atr.to_json(), content="application/json", headers=OAUTH2_NOCACHE_HEADERS)

    def client_credentials_grant_type(self, areq):
        """Token authorization using client credentials.

        RFC6749 section 4.4
        """
        # Not supported in OpenID Connect
        return error_response("unsupported_grant_type", descr="Unsupported grant_type")

    def password_grant_type(self, areq):
        """Token authorization using Resource owner password credentials.

        RFC6749 section 4.3
        """
        # Not supported in OpenID Connect
        return error_response("unsupported_grant_type", descr="Unsupported grant_type")

    def _collect_user_info(self, session, userinfo_claims=None):
        """Collect information about a user.

        This can happen in two cases, either when constructing an IdToken or
        when returning user info through the UserInfo endpoint

        :param session: Session information
        :param userinfo_claims: user info claims
        :return: User info
        """
        if userinfo_claims is None:
            uic = scope2claims(session["scope"], extra_scope_dict=self.extra_scope_dict)

            # Get only keys allowed by user and update the dict if such info
            # is stored in session
            perm_set = session.get("permission")
            if perm_set:
                uic = {key: uic[key] for key in uic if key in perm_set}

            if "oidreq" in session:
                uic = self.server.update_claims(session, "oidreq", "userinfo", uic)
            else:
                uic = self.server.update_claims(session, "authzreq", "userinfo", uic)
            if uic:
                userinfo_claims = Claims(**uic)
            else:
                userinfo_claims = None

            logger.debug("userinfo_claim: %s", sanitize(userinfo_claims.to_dict()))

        logger.debug("Session info: %s", sanitize(session))

        if "authn_event" in session:
            uid = AuthnEvent.from_json(session["authn_event"]).uid
        else:
            uid = session["uid"]

        info = self.userinfo(uid, session["client_id"], userinfo_claims)

        if "sub" in userinfo_claims:
            if not claims_match(session["sub"], userinfo_claims["sub"]):
                raise FailedAuthentication("Unmatched sub claim")

        info["sub"] = session["sub"]
        logger.debug("user_info_response: %s", info)

        return info

    def signed_userinfo(self, client_info, userinfo, session):
        """Create a JWS with the userinfo as payload.

        :param client_info: Client registration information
        :param userinfo: An OpenIDSchema instance
        :param session: Session information
        :return: A JWS containing the userinfo as a JWT
        """
        try:
            algo = client_info["userinfo_signed_response_alg"]
        except KeyError:  # Fall back to default
            algo = self.jwx_def["signing_alg"]["userinfo"]

        if algo == "none":
            key: list[jose.Key] = []
        else:
            if algo.startswith("HS"):
                key = self.keyjar.keys(client_info["client_id"])
            else:
                # Use my key for signing
                key = self.keyjar.keys("")
            if jose.select_key(key, algo, "sign") is None:
                return error_response("invalid_request", descr="Missing signing key")

        jinfo = userinfo.to_jwt(key, algo, allow_none=algo == "none")
        if "userinfo_encrypted_response_alg" in client_info:
            # encrypt with clients public key
            jinfo = self.encrypt(jinfo, client_info, session["client_id"], "userinfo", "JWT")
        return jinfo

    def userinfo_endpoint(self, request="", **kwargs):
        """Endpoint for collecting the UserInfo.

        :param request: The request in a string format or as a dictionary
        """
        logger.debug("userinfo_endpoint: request=%s, kwargs=%s", request, kwargs)

        try:
            _token = self._parse_access_token(request, **kwargs)
        except ParameterError:
            return self.invalid_token_response(error=None)
        return self._do_user_info(_token, **kwargs)

    def _parse_access_token(self, request, **kwargs):
        if not request or "access_token" not in request:
            _token = kwargs.get("authn", "") or ""
            if not _token.startswith("Bearer "):
                raise ParameterError("Token is missing or malformed")
            _token = _token[len("Bearer ") :]
            logger.debug("Bearer token %s chars", len(_token))
        else:
            args = {"data": request}
            if isinstance(request, dict):
                args["sformat"] = "dict"
            uireq = self.server.parse_user_info_request(**args)
            logger.debug("user_info_request: %s", sanitize(uireq))
            _token = uireq["access_token"].replace(" ", "+")

        return _token

    def _do_user_info(self, token, **kwargs):
        try:
            _log_debug = kwargs["logger"].debug
        except KeyError:
            _log_debug = logger.debug

        _sdb = self.sdb
        # should be an access token
        try:
            typ, key = _sdb.access_token.type_and_key(token)
        except Exception:
            return self.invalid_token_response(descr="Invalid Token")

        _log_debug("access_token type: '{}'".format(typ))

        if typ != "T":
            logger.error("Wrong token type: %s", typ)
            return self.invalid_token_response(descr="Wrong type of token")

        if _sdb.access_token.is_expired(token):
            return self.invalid_token_response(descr="Token is expired")

        if _sdb.is_revoked(key):
            return self.invalid_token_response(descr="Token is revoked")
        session = _sdb[key]

        # Scope can translate to userinfo_claims

        info = self.schema(**self._collect_user_info(session))

        # Should I return a JSON or a JWT ?
        _cinfo = self.cdb.get(session["client_id"])
        if _cinfo is None:
            return error_response("unauthorized_client", descr="Unknown client")
        try:
            if "userinfo_signed_response_alg" in _cinfo:
                # Will also encrypt if defined in cinfo
                jinfo = self.signed_userinfo(_cinfo, info, session)
                if isinstance(jinfo, Response):
                    return jinfo
                content_type = "application/jwt"
            elif "userinfo_encrypted_response_alg" in _cinfo:
                jinfo = info.to_json()
                jinfo = self.encrypt(jinfo, _cinfo, session["client_id"], "userinfo", "")
                content_type = "application/jwt"
            else:
                jinfo = info.to_json()
                content_type = "application/json"
        except jose.UnsupportedAlgorithm as err:
            return error_response(
                "invalid_request",
                descr="Not supported algorithm: {}".format(err),
            )
        except jose.JoseError:
            return error_response("invalid_request", descr="Could not encrypt")

        return Response(jinfo, content=content_type)

    def check_session_endpoint(self, request, **kwargs):
        try:
            _log_info = kwargs["logger"].info
        except KeyError:
            _log_info = logger.info

        if not request:
            _tok = kwargs["authn"]
            if not _tok:
                return error_response("invalid_request", descr="Illegal token")

        if self.test_mode:
            _log_info("check_session_request: {}".format(sanitize(request)))
        idt = self.server.parse_check_session_request(query=request)
        if self.test_mode:
            _log_info("check_session_response: {}".format(idt.to_dict()))

        return Response(idt.to_json(), content="application/json")

    @staticmethod
    def _verify_url(url, urlset):
        part = urlparse(url)

        for reg, _ in urlset:
            _part = urlparse(reg)
            if part.scheme == _part.scheme and part.netloc == _part.netloc:
                return True

        return False

    def match_client_request(self, request):
        for _pref, _prov in PREFERENCE2PROVIDER.items():
            if _pref in request:
                if _pref == "response_types":
                    if not self.match_sp_sep(request[_pref], self.capabilities[_prov]):
                        raise CapabilitiesMisMatch(_pref)
                else:
                    if isinstance(request[_pref], str):
                        if request[_pref] not in self.capabilities[_prov]:
                            raise CapabilitiesMisMatch(_pref)
                    else:
                        if not set(request[_pref]).issubset(set(self.capabilities[_prov])):
                            raise CapabilitiesMisMatch(_pref)

    def do_client_registration(self, request, client_id, ignore=None):  # noqa: C901 # was 24
        if ignore is None:
            ignore = []

        _cinfo = self.cdb[client_id].copy()
        logger.debug("_cinfo: %s", sanitize(_cinfo))

        for key, val in request.items():
            if key not in ignore:
                _cinfo[key] = val

        if "post_logout_redirect_uris" in request:
            try:
                plruri = self._verify_post_logout_uri(request)
            except InvalidPostLogoutUri as err:
                error = ClientRegistrationErrorResponse(
                    error="invalid_configuration_parameter", error_description=str(err)
                )
                return Response(
                    error.to_json(),
                    content="application/json",
                    status_code=400,
                )
            _cinfo["post_logout_redirect_uris"] = plruri

        if "redirect_uris" in request:
            try:
                ruri = self.verify_redirect_uris(request)
                _cinfo["redirect_uris"] = ruri
            except InvalidRedirectURIError as e:
                error = ClientRegistrationErrorResponse(error="invalid_redirect_uri", error_description=str(e))
                return Response(error.to_json(), content="application/json", status_code=400)

        if "sector_identifier_uri" in request:
            try:
                (
                    _cinfo["si_redirects"],
                    _cinfo["sector_id"],
                ) = self._verify_sector_identifier(request)
            except InvalidSectorIdentifier as err:
                return error_response("invalid_configuration_parameter", descr=str(err))
        elif "redirect_uris" in request and len(request["redirect_uris"]) > 1:
            # check that the hostnames are the same
            host = ""
            for url in request["redirect_uris"]:
                part = urlparse(url)
                _host = part.netloc.split(":")[0]
                if not host:
                    host = _host
                else:
                    if host != _host:
                        return error_response(
                            "invalid_configuration_parameter",
                            descr="'sector_identifier_uri' must be registered",
                        )

        for item in ["policy_uri", "logo_uri", "tos_uri"]:
            if item in request:
                if self._verify_url(request[item], _cinfo["redirect_uris"]):
                    _cinfo[item] = request[item]
                else:
                    return error_response(
                        "invalid_configuration_parameter",
                        descr="{} pointed to illegal URL".format(item),
                    )

        # Do I have the necessary keys
        for item in ["id_token_signed_response_alg", "userinfo_signed_response_alg"]:
            if item in request:
                _alg = request[item]
                if _alg in self.capabilities[PREFERENCE2PROVIDER[item]]:
                    # do I have a key for this alg, symmetric keys come from the client secret
                    if _alg != "none" and not _alg.startswith("HS"):
                        if jose.select_key(self.keyjar.keys(""), _alg, "sign") is None:
                            del _cinfo[item]

        try:
            self.keyjar.load_provider_keys(client_id, request)
        except Exception as err:
            logger.error("Failed to load client keys: %s", sanitize(request.to_dict()))
            logger.error("%s", err)
            logger.debug("Verify SSL: %s", self.keyjar.fetcher.verify_ssl)
            # The exception text (e.g. from fetching jwks_uri) stays in the log
            error = ClientRegistrationErrorResponse(
                error="invalid_configuration_parameter", error_description="Could not load the client keys"
            )
            return BadRequest(error.to_json(), content="application/json")

        return _cinfo

    def verify_redirect_uris(self, registration_request):
        native_schemes: list[str] = getattr(self.settings, "native_redirect_schemes", [])
        verified_redirect_uris: list[tuple[str, dict[str, list[str]] | None]] = []
        try:
            client_type = registration_request["application_type"]
        except KeyError:  # default
            client_type = "web"

        if client_type == "web":
            try:
                if registration_request["response_types"] == ["code"]:
                    must_https = False
                else:  # one has to be implicit or hybrid
                    must_https = True
            except KeyError:
                must_https = True
        else:
            must_https = False

        for uri in registration_request["redirect_uris"]:
            p = _parse_registered_uri(uri, client_type, InvalidRedirectURIError, "redirect_uri", native_schemes)
            if client_type == "native":
                if p.scheme not in ["http", "https"]:  # Custom scheme
                    pass
                elif p.scheme == "http" and _is_loopback_host(p.hostname):
                    pass
                else:
                    logger.error(
                        "InvalidRedirectURI: scheme:%s, hostname:%s",
                        p.scheme,
                        p.hostname,
                    )
                    raise InvalidRedirectURIError("Redirect_uri must use custom scheme or http and localhost")
            elif must_https and p.scheme != "https":
                raise InvalidRedirectURIError("None https redirect_uri not allowed")
            elif must_https and _is_loopback_host(p.hostname, include_unspecified=True):
                raise InvalidRedirectURIError("redirect_uri must not use localhost for implicit or hybrid flow")
            if p.fragment:
                raise InvalidRedirectURIError("redirect_uri contains fragment")

            query = p.query if p.query else None
            base = p._replace(query="").geturl()
            if query:
                verified_redirect_uris.append((base, parse_qs(query)))
            else:
                verified_redirect_uris.append((base, None))

        return verified_redirect_uris

    def _verify_post_logout_uri(self, request):
        """Verify correct format of post_logout_redirect_uris."""
        plruri: list[tuple[str, dict[str, list[str]] | None]] = []
        client_type = request["application_type"] if "application_type" in request else "web"
        native_schemes: list[str] = getattr(self.settings, "native_redirect_schemes", [])
        for uri in request["post_logout_redirect_uris"]:
            part = _parse_registered_uri(
                uri, client_type, InvalidPostLogoutUri, "post_logout_redirect_uris", native_schemes
            )
            if part.fragment:
                raise InvalidPostLogoutUri("post_logout_redirect_uris contains fragment")
            query = part.query if part.query else None
            base = part._replace(query="").geturl()
            if query:
                plruri.append((base, parse_qs(query)))
            else:
                plruri.append((base, None))
        return plruri

    def _verify_sector_identifier(self, request):
        """Verify `sector_identifier_uri` is reachable and that it contains `redirect_uri`s.

        :param request: Provider registration request
        :return: si_redirects, sector_id
        :raises: InvalidSectorIdentifier
        """
        si_url = request["sector_identifier_uri"]
        try:
            res = self.server.http_request(si_url)
        except RequestException as err:
            logger.error("%s", err)
            res = None

        if not res:
            raise InvalidSectorIdentifier("Couldn't open sector_identifier_uri")

        logger.debug("sector_identifier_uri => %s", sanitize(res.text))

        try:
            si_redirects = json.loads(res.text)
        except ValueError as err:
            raise InvalidSectorIdentifier("Error deserializing sector_identifier_uri content") from err

        if "redirect_uris" in request:
            logger.debug("redirect_uris: %s", request["redirect_uris"])
            for uri in request["redirect_uris"]:
                if uri not in si_redirects:
                    raise InvalidSectorIdentifier("redirect_uri missing from sector_identifiers")

        return si_redirects, si_url

    @staticmethod
    def comb_uri(args):
        for param in ["redirect_uris", "post_logout_redirect_uris"]:
            if param not in args:
                continue

            val = []
            for base, query_dict in args[param]:
                if query_dict:
                    query_string = urlencode([(key, v) for key in query_dict for v in query_dict[key]])
                    val.append("{}?{}".format(base, query_string))
                else:
                    val.append(base)

            args[param] = val

    def create_registration(self, authn=None, request=None, **kwargs):
        logger.debug("@registration_endpoint: <<%s>>", sanitize(request))

        request_cls = self.server.message_factory.get_request_type("registration_endpoint")
        try:
            request = request_cls().deserialize(request, "json")
        except MessageException:
            request = request_cls().deserialize(request)

        logger.info("registration_request:%s", sanitize(request.to_dict()))

        result = self.client_registration_setup(request)
        if isinstance(result, Response):
            return result

        return Created(
            result.to_json(),
            content="application/json",
            headers=[("Cache-Control", "no-store")],
        )

    @staticmethod
    def client_secret_expiration_time():
        """Return client_secret expiration time.

        Split for easy customization.
        """
        return utc_time_sans_frac() + 86400

    def client_registration_setup(self, request):
        try:
            request.verify()
        except MessageException as err:
            if "type" not in request:
                return error_response("invalid_type", descr="{}".format(err))
            else:
                return error_response("invalid_configuration_parameter", descr="{}".format(err))

        request.rm_blanks()
        try:
            self.match_client_request(request)
        except CapabilitiesMisMatch as err:
            return error_response("invalid_request", descr="Don't support proposed {}".format(err))

        # create new id och secret
        client_id = rndstr(12)
        while client_id in self.cdb:
            client_id = rndstr(12)

        client_secret = secret(self.seed, client_id)

        _rat = rndstr(32)
        reg_enp = ""
        for endp in self.endp:
            if endp.etype == "registration":
                reg_enp = urljoin(self.baseurl, endp.url)
                break

        self.cdb[client_id] = {
            "client_id": client_id,
            "client_secret": client_secret,
            "registration_access_token": _rat,
            "registration_client_uri": "{}?client_id={}".format(reg_enp, client_id),
            "client_secret_expires_at": self.client_secret_expiration_time(),
            "client_id_issued_at": utc_time_sans_frac(),
            "client_salt": rndstr(8),
        }

        _cinfo = self.do_client_registration(
            request,
            client_id,
            ignore=["redirect_uris", "policy_uri", "logo_uri", "tos_uri"],
        )
        if isinstance(_cinfo, Response):
            return _cinfo

        response_cls = self.server.message_factory.get_response_type("registration_endpoint")
        args = {k: v for k, v in _cinfo.items() if k in response_cls.c_param}

        self.comb_uri(args)
        response = response_cls(**args)

        # Add the client_secret as a symmetric key to the keyjar
        if client_secret:
            self.keyjar.add_secret(client_id, str(client_secret).encode())

        self.cdb[client_id] = _cinfo

        try:
            self.cdb.sync()
        except AttributeError:  # Not all databases can be sync'ed
            pass

        logger.info("registration_response: %s", sanitize(response.to_dict()))

        return response

    def registration_endpoint(self, request, authn=None, method="POST", **kwargs):
        if method.lower() == "post":
            return self.create_registration(authn, request, **kwargs)
        elif method.lower() == "get":
            return self.read_registration(authn, request, **kwargs)
        elif method.lower() == "put":
            return self.alter_registration(authn, request, **kwargs)
        elif method.lower() == "delete":
            return self.delete_registration(authn, request, **kwargs)
        return error_response("Unsupported method", descr="Unsupported HTTP method")

    def read_registration(self, authn, request, **kwargs):
        """Read all information this server has on a client.

        Authorization is done by using the access token that was return as
        part of the client registration result.

        :param authn: The Authorization HTTP header
        :param request: The query part of the URL
        :param kwargs: Any other arguments
        :return:
        """
        logger.debug("authn: %s, request: %s", sanitize(authn), sanitize(request))

        # verify the access token, has to be key into the client information
        # database.
        if not authn.startswith("Bearer "):
            return self.invalid_token_response(error=None)
        token = authn[len("Bearer ") :]

        # Get client_id from request
        _info = parse_qs(request)
        cid = _info.get("client_id")
        if cid is None:
            return error_response("invalid_request", descr="Missing client_id")
        client_id = cid[0]

        cdb_entry = self.cdb.get(client_id)
        if cdb_entry is None:
            return self.invalid_token_response()
        reg_token = cdb_entry.get("registration_access_token", "")
        if not hmac.compare_digest(reg_token.encode(), token.encode()):
            return self.invalid_token_response()

        logger.debug("Client '%s' reads client info", client_id)
        response_cls = self.server.message_factory.get_response_type("registration_endpoint")
        args = {k: v for k, v in self.cdb[client_id].items() if k in response_cls.c_param}

        self.comb_uri(args)
        response = response_cls(**args)

        return Response(
            response.to_json(),
            content="application/json",
            headers=[("Cache-Control", "no-store")],
        )

    def alter_registration(self, authn, request, **kwargs):
        """Alter the client info on server side.

        :param authn: Authorization HTTP header
        :param request: Query part of the request
        :return: Response with updated client info
        """
        return error_response(
            "Unsupported operation",
            descr="Altering of the registration is not supported",
            status_code=403,
        )

    def delete_registration(self, authn, request, **kwargs):
        """Delete the client info on server side.

        :param authn: Authorization HTTP header
        :param request: Query part of the request
        :return: Response with updated client info
        """
        return error_response(
            "Unsupported operation",
            descr="Deletion of the registration is not supported",
            status_code=403,
        )

    def provider_features(self, provider_config=None):
        """Specify what the server capabilities are.

        :return: ProviderConfigurationResponse instance
        """
        _provider_info = super().provider_features(provider_config=provider_config)

        # Parse scopes - override the base class
        _scopes = list(SCOPE2CLAIMS.keys())
        if self.extra_scope_dict is not None:
            _scopes.extend(self.extra_scope_dict.keys())
        # Remove duplicates if any
        _provider_info["scopes_supported"] = list(set(_scopes))

        # Add claims
        _claims: list[str] = []
        for _cl in SCOPE2CLAIMS.values():
            _claims.extend(_cl)
        if self.extra_claims is not None:
            _claims.extend(self.extra_claims)
        if self.extra_scope_dict is not None:
            for _ex_claim in self.extra_scope_dict.values():
                _claims.extend(_ex_claim)
        # Remove duplicates if any
        _provider_info["claims_supported"] = list(set(_claims))

        # Sort order RS, ES, HS, PS
        sign_algs = sorted([*jose.ALLOWED_SIGNING_ALGS, "none"], key=cmp_to_key(sort_sign_alg))

        # Add signing alg values
        for typ in ["userinfo", "id_token", "request_object"]:
            _provider_info["{}_signing_alg_values_supported".format(typ)] = sign_algs

        # Add encryption alg values
        algs = [*jose.ALLOWED_ENCRYPTION_ALGS, *(["RSA1_5"] if self.settings.allow_rsa1_5 else [])]
        for typ in ["userinfo", "id_token", "request_object"]:
            _provider_info["{}_encryption_alg_values_supported".format(typ)] = algs

        # Add encryption enc values
        encs = list(jose.ALLOWED_ENCRYPTION_ENCS)
        for typ in ["userinfo", "id_token", "request_object"]:
            _provider_info["{}_encryption_enc_values_supported".format(typ)] = encs

        # Add acr_values
        if self.authn_broker:
            acr_values = self.authn_broker.getAcrValuesString()
            if acr_values is not None:
                _provider_info["acr_values_supported"] = acr_values

        return _provider_info

    def discovery_endpoint(self, request, handle=None, **kwargs):
        _log_debug = logger.debug

        _log_debug("@discovery_endpoint")

        request = self.server.message_factory.get_request_type("discovery_endpoint")().deserialize(
            request, "urlencoded"
        )
        _log_debug("discovery_request:{}".format(sanitize(request.to_dict())))

        if request["service"] != SWD_ISSUER:
            return BadRequest("Unsupported service")

        # verify that the principal is one of mine

        _response = self.server.message_factory.get_response_type("discovery_endpoint")(locations=[self.baseurl])

        _log_debug("discovery_response:{}".format(sanitize(_response.to_dict())))

        headers = [("Cache-Control", "no-store")]
        (key, timestamp) = handle
        if key.startswith(STR) and key.endswith(STR):
            cookie = self.cookie_func(key, self.cookie_name, "disc", self.sso_ttl)
            headers.append(cookie)

        return Response(_response.to_json(), content="application/json", headers=headers)

    def aresp_check(self, aresp, areq):
        # Use of the nonce is REQUIRED for all requests where an ID Token is
        # returned directly from the Authorization Endpoint
        if "id_token" in aresp and "nonce" not in areq:
            return error_response("invalid_request", "Missing nonce value")
        return None

    def response_mode(self, areq, fragment_enc, **kwargs):
        resp = super().response_mode(areq, fragment_enc, **kwargs)

        if resp is None and areq["response_mode"] == "form_post":
            context = {
                "action": kwargs["redirect_uri"],
                "inputs": kwargs["aresp"].to_dict(),
            }
            return Response(self.template_renderer("form_post", context), headers=kwargs["headers"])
        return None

    def create_authn_response(self, areq, sid):  # noqa: C901 # was 18
        # create the response
        aresp = self.server.message_factory.get_response_type("authorization_endpoint")()
        try:
            aresp["state"] = areq["state"]
        except KeyError:
            pass

        if "response_type" in areq and areq["response_type"] == ["none"]:
            fragment_enc = False
        else:
            _sinfo = self.sdb[sid]

            try:
                aresp["scope"] = areq["scope"]
            except KeyError:
                pass

            rtype = set(areq["response_type"][:])
            if len(rtype) == 1 and "code" in rtype:
                fragment_enc = False
            else:
                fragment_enc = True

            if "code" in areq["response_type"]:
                _code = aresp["code"] = self.sdb[sid]["code"]
                rtype.remove("code")
            else:
                self.sdb.update(sid, "code", None)
                _code = None

            if "token" in rtype:
                _dic = self.sdb.upgrade_to_token(issue_refresh=False, key=sid)

                logger.debug("_dic: %s", sanitize(_dic))
                for key, val in _dic.items():
                    if key in aresp.parameters() and val is not None:
                        aresp[key] = val

                rtype.remove("token")

            try:
                _access_token = aresp["access_token"]
            except KeyError:
                _access_token = None

            if "id_token" in areq["response_type"]:
                user_info = self.userinfo_in_id_token_claims(_sinfo)
                if areq["response_type"] == ["id_token"]:
                    #  scopes should be returned here
                    info = self._collect_user_info(_sinfo)
                    if user_info is None:
                        user_info = info
                    else:
                        user_info.update(info)

                client_info = self.cdb[str(areq["client_id"])]

                hargs: dict[str, str] = {}
                rt_set = set(areq["response_type"])
                if {"code", "id_token", "token"}.issubset(rt_set):
                    hargs = {"code": _code, "access_token": _access_token}
                elif {"code", "id_token"}.issubset(rt_set):
                    hargs = {"code": _code}
                elif {"id_token", "token"}.issubset(rt_set):
                    hargs = {"access_token": _access_token}

                # or 'code id_token'
                try:
                    id_token = self.sign_encrypt_id_token(_sinfo, client_info, areq, user_info=user_info, **hargs)
                except jose.JoseError as err:
                    logger.warning("%s", err)
                    return error_response("invalid_request", descr="Could not sign/encrypt id_token")

                aresp["id_token"] = id_token
                _sinfo["id_token"] = id_token
                rtype.remove("id_token")

            if len(rtype):
                raise UnSupported("unsupported_response_type", list(rtype))

        return aresp, fragment_enc

    def key_setup(self, local_path, vault="keys", sig=None, enc=None):
        """Prepare keys for presentation.

        :param local_path: The path to where the JWKs should be stored
        :param vault: Where the private key will be stored
        :param sig: Key for signature
        :param enc: Key for encryption
        :return: A URL the RP can use to download the key.
        """
        part = urlsplit(self.baseurl)
        local_path = _proper_path("{}/{}".format(part.path.removesuffix("/"), local_path))
        os.makedirs(local_path, exist_ok=True)

        uses = [use for use, spec in (("sig", sig), ("enc", enc)) if spec is not None and spec["alg"].upper() == "RSA"]
        if uses:
            rsa_key = _load_or_create_rsa_key(_proper_path(vault))
            jwk = rsa_key.to_dict(private=True)
            self.keyjar.add_keys(
                "",
                [
                    jose.key_from_jwk({**jwk, "use": use, "kid": "{}-{}".format(rsa_key.thumbprint(), use)})
                    for use in uses
                ],
            )

        export_filename = os.path.join(local_path, "jwks")
        with open(export_filename, "w") as f:
            f.write(json.dumps(self.keyjar.export_jwks("")))

        self.jwks_uri = "{}://{}{}".format(part.scheme, part.netloc, export_filename[1:])

    def endsession_endpoint(self, request="", **kwargs):
        """Endpoint for EndSession.

        :param request:
        :param kwargs:
        :return: Either a Response instance or a tuple (Response, args)
        """
        return self.end_session_endpoint(request, **kwargs)

    def do_key_rollover(self, jwks, kid_template):
        """Handle key roll-over.

        Import new keys and inactivating the ones in the keyjar that are of the same type and usage.

        :param jwks: A JWKS
        :param kid_template: Key ID template
        """
        new_keys = [
            key if key.kid else jose.key_from_jwk({**key.to_dict(private=True), "kid": key.thumbprint()})
            for key in jose.keys_from_jwks(jwks)
        ]

        for k in new_keys:
            if k.use in self.kid and k.kid:
                self.kid[k.use][k.kty] = k.kid

            # find the old keys for this key type, usage and curve and mark them as inactive
            for key in self.keyjar.keys(""):
                if _same_kind(key, k):
                    self.keyjar.deactivate("", key)

        self.keyjar.add_keys("", new_keys)

        if self.jwks_name:
            # print to the jwks file
            with open(self.jwks_name, "w") as f:
                f.write(json.dumps(self.keyjar.export_jwks("")))

    def remove_inactive_keys(self, more_then: int = 3600):
        """Remove all keys that has been inactive 'more_then' seconds.

        :param more_then: An integer (default = 3600 seconds == 1 hour)
        """
        self.keyjar.remove_inactive("", more_then)

    def get_by_sub_and_(self, sub: str, key: str, val: Any) -> str | None:
        """Get a session ID based on subject ID and an attribute value pair.

        Matches sessions based on a subject identifier (sub) and
        one other claim (key) having value (val).

        :param sub: The subject identifier
        :param key: A claim in the session information
        :param val: A value
        :return: A session ID
        """
        for sid in self.sdb.get_by_sub(sub):
            try:
                if self.sdb[sid][key] == val:
                    return sid
            except KeyError:
                continue
        return None

    # Below are LOGOUT related methods

    def verify_post_logout_redirect_uri(self, esreq: Message, client_id: str) -> str | None:
        """Verify a post logout URI.

        :param esreq: End session request
        :param client_id: The Client ID
        :return: The post logout URI if it was OK otherwise None
        """
        try:
            redirect_uri = esreq["post_logout_redirect_uri"]
        except KeyError:
            logger.debug("Missing post_logout_redirect_uri parameter")
            return None

        try:
            accepted_urls = self.cdb[client_id]["post_logout_redirect_uris"]
            if self._verify_url(redirect_uri, accepted_urls):
                return redirect_uri
        except Exception as exc:
            msg = "An error occurred while verifying redirect URI: %s"
            logger.debug(msg, exc)

        return None

    def let_user_verify_logout(
        self,
        uid: str,
        esr: Message,
        cookie: list[tuple[str, str]] | None,
        redirect_uri: str | None,
    ) -> Response:
        """Show a page to the user, that asks whether logout should be performed.

        :param uid: User ID
        :param esr: EndSessionRequest instance
        :param cookie: A cookie
        :param redirect_uri: URL
        :return: Response instance
        """
        if cookie:
            headers = cookie
        else:
            headers = []

        self.sdb.set_verify_logout(uid)

        if redirect_uri is not None:
            redirect = redirect_uri
        else:
            redirect = "/"
        try:
            tmp_id_token_hint = esr["id_token_hint"]
        except KeyError:
            tmp_id_token_hint = ""  # nosec

        context = {
            "id_token_hint": tmp_id_token_hint,
            "post_logout_redirect_uri": esr["post_logout_redirect_uri"],
            "key": self.sdb.get_verify_logout(uid),
            "redirect": redirect,
            "action": "/" + EndSessionEndpoint("").etype,
        }
        return Response(self.template_renderer("verify_logout", context), headers=headers)

    def _get_uid_from_cookie(
        self, cookie: str | SimpleCookie | None
    ) -> tuple[CookieDealer | None, str | None, str | None]:
        """Get cookie_dealer, client_id and uid from cookie.

        :param cookie: Received cookie
        :return: Tuple containing CookieDealer instance, client ID and User ID
        """
        if cookie is None:
            return None, None, None

        cookie_dealer = CookieDealer(srv=self)
        client_id = uid = None

        _cval = cookie_dealer.get_cookie_value(cookie, self.sso_cookie_name)
        if _cval:
            (value, _ts, typ) = _cval
            if typ == "sso":
                uid, client_id = value.split(DELIM)

        return cookie_dealer, client_id, uid

    def do_back_channel_logout(self, cinfo: dict, sub: str, sid: str) -> tuple[str, str] | None:
        """Prepare information to be used to do a back-channel logout.

        :param cinfo: Client information
        :param sub: Subject identifier
        :param sid: The Issuer ID
        :return: Tuple with logout URI and signed logout token
        """
        try:
            back_channel_logout_uri = cinfo["backchannel_logout_uri"]
        except KeyError:
            return None

        # always include sub and sid so I don't check for
        # backchannel_logout_session_required

        payload = {
            "sub": sub,
            "sid": sid,
            "events": {BACK_CHANNEL_LOGOUT_EVENT: {}},
            "jti": uuid.uuid4().hex,
        }

        try:
            alg = cinfo["id_token_signed_response_alg"]
        except KeyError:
            alg = self.capabilities["id_token_signing_alg_values_supported"][0]

        _jws = JWT(self.keyjar, iss=self.name, lifetime=86400, sign_alg=alg)
        sjwt = _jws.pack(aud=cinfo["client_id"], **payload)

        return back_channel_logout_uri, sjwt

    def clean_sessions(self, usids: list[str]):
        """Remove Session IDs from the session DB.

        :param usids: List of session IDs
        """
        _sdb = self.sdb
        # Clean out all sessions
        for sid in usids:
            del _sdb[sid]

    def logout_info_for_all_clients(self, uid: str | None = "", sid: str | None = "") -> dict:
        """Collect information necessary to logout one user from all clients he/she has been using.

        One of uid and sid MUST be provided. If uid is provided sid is ignored.
        NO changes are made to the session DB.
        No logout is actually performed
        :param uid: User ID
        :param sid: Session ID
        :return: Dictionary with logout information
        """
        if not uid:
            if not sid:
                raise ParameterError("One of uid and sid MUST be provided")
            else:
                uid = self.sdb.get_uid_by_sid(sid)

        # Find all the session IDs this user has gotten
        usids = session_get(self.sdb, "uid", uid)
        # Find all RPs this user has logged it from
        _client_sid = {}
        for usid in usids:
            _client_sid[self.sdb[usid]["client_id"]] = usid

        # Front-/Backchannel logout ?
        _cdb = self.cdb
        _iss = self.name
        bc_logouts = {}
        fc_iframes = {}
        for _cid, _csid in _client_sid.items():
            if "backchannel_logout_uri" in _cdb[_cid]:
                _sub = self.sdb[_csid]["sub"]
                bc_logouts[_cid] = self.do_back_channel_logout(_cdb[_cid], _sub, _csid)
            if "frontchannel_logout_uri" in _cdb[_cid]:
                # Construct an IFrame
                fc_iframes[_cid] = self.do_front_channel_logout_iframe(_cdb[_cid], _iss, _csid)

        return {"back_channel": bc_logouts, "front_channel": fc_iframes}

    def logout_info_for_one_client(self, session_id: str, client_id: str) -> dict:
        """Collect information necessary to log out from client.

        Note that if a client has both back channel and front channel logout registered both
        will be handled.
        :param session_id: Session ID
        :param client_id: Client ID
        :return: Dictionary with back_channel and front_channel logout info.
        """
        logout_spec: dict[str, dict[str, None | str | tuple[str, str]]] = {
            "back_channel": {},  # back-channel logout information
            "front_channel": {},  # front-channel logout information
        }

        if "backchannel_logout_uri" in self.cdb[client_id]:
            _subject_id = self.sdb[session_id]["sub"]
            logout_spec["back_channel"] = {
                client_id: self.do_back_channel_logout(self.cdb[client_id], _subject_id, session_id)
            }
        elif "frontchannel_logout_uri" in self.cdb[client_id]:
            # Construct an IFrame
            _iframe = self.do_front_channel_logout_iframe(self.cdb[client_id], self.name, session_id)
            logout_spec["front_channel"] = {client_id: _iframe}

        return logout_spec

    def end_session_endpoint(  # noqa: C901 # was 25
        self,
        request: str = "",
        cookie: str | SimpleCookie | None = None,
        **kwargs,
    ) -> Response:
        """Handle a RP initiated Logout request.

        :param request: The logout request
        :param cookie:
        :param kwargs:
        :return: Returns a dictionary with one key 'sjwt' and the value
            being a signed JWT token with session information.
        """
        _req = self.server.message_factory.get_request_type("endsession_endpoint")
        esr = _req().from_urlencoded(request)

        logger.debug("End session request: %s", sanitize(esr.to_dict()))

        if self.events:
            self.events.store("protocol request", esr)

        # 2 ways of find out client ID and user. Either through a cookie
        # or using the id_token_hint. If I get information from both make sure they match
        _, client_id, uid = self._get_uid_from_cookie(cookie)

        if uid is not None:
            client_ids = self.sdb.get_client_ids_for_uid(uid)
            if client_id not in client_ids:
                return error_response("invalid_request", "Wrong user")

        sid = ""

        if "id_token_hint" in esr:
            try:
                id_token_hint = IdToken().from_jwt(
                    esr["id_token_hint"], keyjar=self.keyjar, verify=True, allow_rsa1_5=self.settings.allow_rsa1_5
                )
            except (jose.JoseError, MessageException, MissingSigningKey) as err:
                logger.warning("Verification error on id_token_hint: %s", err)
                return error_response("invalid_request", "Bad Id Token hint")
            far_away = 86400 * 30  # 30 days

            if client_id:
                args = {"client_id": client_id}
            else:
                args = {}

            try:
                id_token_hint.verify(iss=self.name, skew=far_away, nonce_storage_time=far_away, **args)
            except (VerificationError, NotForMe) as err:
                logger.warning("Verification error on id_token_hint: %s", err)
                return error_response("invalid_request", "Bad Id Token hint")

            sub = id_token_hint["sub"]

            if uid is not None:
                # verify that 'sub' are bound to 'uid'
                if self.sdb.get_uid_by_sub(sub) != uid:
                    return error_response("invalid_request", "Wrong user")
            else:
                uid = self.sdb.get_uid_by_sub(sub)

            if client_id is None:
                if len(id_token_hint["aud"]) == 1:
                    client_id = id_token_hint["aud"][0]
                else:
                    client_id = id_token_hint["azp"]

            sids = session_get(self.sdb, "sub", sub)

            matching_client_id = False
            for sid in sids:
                if self.sdb[sid]["client_id"] == client_id:
                    matching_client_id = True
                    break

            if not matching_client_id:
                return error_response("invalid_request", "Could not find a matching client ID")

        if not client_id:
            return error_response("invalid_request", "Could not find client ID")
        if client_id not in self.cdb:
            return error_response("invalid_request", "Unknown client")

        if "post_logout_redirect_uri" in esr:
            redirect_uri = self.verify_post_logout_redirect_uri(esr, client_id)
            if not redirect_uri:
                msg = "Post logout redirect URI verification failed!"
                return error_response("invalid_request", msg)
        else:  # If only one registered use that one
            try:
                _ruri = self.cdb[client_id]["post_logout_redirect_uris"]
            except KeyError:
                if self.post_logout_page is None:
                    logger.warning("No post logout page configured for %s", client_id)
                    return error_response("server_error", "Have no post logout page configured")
                else:
                    redirect_uri = self.post_logout_page
            else:
                if len(_ruri) == 1:
                    _base, _query = _ruri[0]
                    if _query:
                        query_string = urlencode([(key, v) for key in _query for v in _query[key]])
                        redirect_uri = "{}?{}".format(_base, query_string)
                    else:
                        redirect_uri = _base
                else:
                    return error_response(
                        "invalid_request",
                        descr="Missing post_logout_redirect_uri and more then one post_logout_redirect_uris",
                    )

        # redirect user to OP logout verification page
        payload = {
            "uid": uid,
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "sid": sid,
        }
        if "state" in esr:
            payload["state"] = esr["state"]

        if self.events:
            self.events.store("object args", "{}".format(payload))

        # From me to me
        _jws = JWT(self.keyjar, iss=self.name, lifetime=86400, sign_alg=self.signing_alg)
        sjwt = _jws.pack(aud=[self.name], **payload)

        location = "{}?{}".format(self.logout_verify_url, urlencode({"sjwt": sjwt}))
        return SeeOther(location)

    def unpack_signed_jwt(self, sjwt: str):
        """Will unpack a signed JWT."""
        verifier = JWT(self.keyjar)
        try:
            return verifier.unpack(sjwt)
        except Exception as err:
            raise ValueError(err) from err

    def do_verified_logout(self, sid: str, client_id: str, alla: bool = False, **kwargs) -> dict | dict[str, list]:
        """Perform back channel logout and prepares the information needed for front channel logout.

        :param sid: Session ID
        :param client_id: Client ID
        :param alla: Whether logout should be attempted from all clients or just one specific client.
        :param kwargs:
        :return:
        """
        if alla:
            uid = self.sdb.get_uid_by_sid(sid)
            logout_spec = self.logout_info_for_all_clients(uid)
            # Find all the session IDs this user has gotten
            sids = session_get(self.sdb, "uid", uid)
        else:
            logout_spec = self.logout_info_for_one_client(session_id=sid, client_id=client_id)
            sids = [sid]

        if self.events:
            self.events.store("object args", "{}".format(logout_spec))

        if not logout_spec["back_channel"] and not logout_spec["front_channel"]:
            # kill cookies
            kaka1 = self.write_session_cookie("removed", http_only=False, same_site="None")
            kaka2 = self.cookie_func("", typ="sso", cookie_name=self.sso_cookie_name, kill=True)
            return {"cookie": [kaka1, kaka2]}

        # take care of Back channel logout first
        if logout_spec["back_channel"]:
            failed = []
            headers = {"Content-Type": "application/x-www-form-urlencoded"}
            for _cid, spec in logout_spec["back_channel"].items():
                _url, sjwt = spec
                logger.info("logging out from %s at %s", _cid, _url)

                try:
                    resp = self.httpc.http_request(
                        _url,
                        "POST",
                        data="logout_token={}".format(sjwt),
                        headers=headers,
                    )
                except Exception as err:
                    # Can't be more specific because I don't know which http client are used
                    logger.error("failed to logout from %s", _cid)
                    if self.events:
                        self.events.store("exception", "{}: {}".format(_cid, str(err)))
                    failed.append(_cid)
                    continue

                if resp.status_code < 300:
                    logger.info("Logged out from %s", _cid)
                else:
                    _errstr = "failed to logout from {}".format(_cid)
                    if self.events:
                        self.events.store("fault", _errstr)
                    logger.error(_errstr)
                    failed.append(_cid)
            # If no back-channel logout worked and there is no front-channel logout
            # regard this as a failure.
            if len(failed) == len(logout_spec["back_channel"]):
                if not logout_spec["front_channel"]:
                    return {}

        # kill cookies
        kaka1 = self.write_session_cookie("removed", http_only=False, same_site="None")
        kaka2 = self.cookie_func("", typ="sso", cookie_name=self.sso_cookie_name, kill=True)
        res = {"cookie": [kaka1, kaka2]}

        if logout_spec["front_channel"]:
            for _cid in logout_spec["front_channel"].keys():
                logger.info("Adding logout iframe for %s", _cid)
            res["iframe"] = list(logout_spec["front_channel"].values())

        # Clean out all sessions
        self.clean_sessions(sids)

        return res

    @staticmethod
    def do_front_channel_logout_iframe(client_info: dict, issuer: str, session_id: str) -> str | None:
        """Construct a front channel logout IFrame.

        :param client_info: Client info
        :param issuer: Issuer ID
        :param session_id: Session ID
        :return: HTML IFrame string
        """
        try:
            frontchannel_logout_uri = client_info["frontchannel_logout_uri"]
        except KeyError:
            return None

        try:
            flsr = client_info["frontchannel_logout_session_required"]
        except KeyError:
            flsr = False

        if flsr:
            _query = {"iss": issuer, "sid": session_id}
            if "?" in frontchannel_logout_uri:
                p = urlparse(frontchannel_logout_uri)
                _args = {k: v[0] for k, v in parse_qs(p.query).items()}
                _args.update(_query)
                _query = _args
                _np = p._replace(query="")
                frontchannel_logout_uri = _np.geturl()

            _iframe = '<iframe src="{}?{}">'.format(frontchannel_logout_uri, urlencode(_query))
        else:
            _iframe = '<iframe src="{}">'.format(frontchannel_logout_uri)

        return _iframe
