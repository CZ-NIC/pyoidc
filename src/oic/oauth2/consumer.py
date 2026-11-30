import hashlib
import logging
import time
import warnings

from oic import rndstr
from oic.exception import AuthzError, PyoidcError
from oic.oauth2 import Client, Grant
from oic.oauth2.message import (
    AccessTokenRequest,
    AccessTokenResponse,
    AuthorizationRequest,
    AuthorizationResponse,
    Message,
)
from oic.utils import http_util
from oic.utils.sanitize import sanitize
from oic.utils.settings import OauthConsumerSettings

__author__ = "rohe0002"

ENDPOINTS = [
    "authorization_endpoint",
    "token_endpoint",
    "userinfo_endpoint",
    "check_id_endpoint",
    "registration_endpoint",
    "token_revokation_endpoint",
]

logger = logging.getLogger(__name__)


def stateID(url, seed):
    """Create hash of the time + server path + a seed makes an unique SID for each session.

    :param url: The base URL for this site
    :return: The hex version of the digest
    """
    # Seed may be bytes or unicode
    try:
        seed = seed.encode()
    except AttributeError:
        pass

    # Mostly cargo cult, we could just use rndstr(16)
    ident = hashlib.new("sha256")
    ident.update(repr(time.time()).encode())
    ident.update(url.encode())
    ident.update(seed)
    # Mix in some randomness, as time.time() does not have enough
    # accuracy on all platforms to make this unique for identical
    # seeds and urls.
    # The accuracy can be pretty bad, around 20ms, unless one uses
    # one of the high precision timers (e.g. py3 timeit.default_timer())
    # that use stuff like the performance counters in the CPU.
    # But even that can and does break on VMs, where the performance counters
    # are virtualized too, so better play safe than sorry here.
    ident.update(rndstr(8).encode())
    return ident.hexdigest()


def factory(kaka, sdb, client_id, **kwargs):
    """Return the right Consumer instance dependent on what's in the cookie.

    :param kaka: The cookie
    :param sdb: The session database
    :param kwargs: The Consumer configuration arguments
    :return: Consumer instance or None
    """
    part = http_util.cookie_parts(client_id, kaka)
    if part is None:
        return None

    cons = Consumer(sdb, **kwargs)
    cons.restore(part[0])
    http_util.parse_cookie(client_id, cons.seed, kaka)
    return cons


class UnknownState(PyoidcError):
    pass


class TokenError(PyoidcError):
    pass


class ConfigurationError(PyoidcError):
    pass


class MissingAuthenticationInfo(PyoidcError):
    pass


class Consumer(Client):
    """An OAuth2 consumer implementation."""

    def __init__(
        self,
        session_db,
        client_config=None,
        server_info=None,
        authz_page="",
        response_type="",
        scope="",
        flow_type="",
        password=None,
        settings=None,
    ):
        """Initialize a Consumer instance.

        Keyword Args:
            settings:
                Instance of :class:`OauthConsumerSettings` with configuration options.
                Currently used settings are:
                 - verify_ssl
                 - client_cert
                 - timeout
            session_db: Where info are kept about sessions acts like a dictionary
            client_config: Keyword arguments for :class:`oic.oauth2.Client`, e.g. ``client_id`` and ``config``.
                The keys ``verify_ssl``, ``client_cert`` and ``timeout`` are deprecated, use ``settings`` instead.
            server_info: Information about the server
            authz_page: Path to page after authorization - used in redirect_uri.
            response_type: Requested response_type.
            scope: Requested scope string.
            flow_type: Used flow type.
            password: Used client password (if used).
        """
        self.settings = settings or OauthConsumerSettings()
        if client_config is None:
            client_config = {}
        if "verify_ssl" in client_config:
            warnings.warn(
                "Setting `verify_ssl` in `client_config` is deprecated, please use `settings` instead if you need "
                "to set a non-default value.",
                DeprecationWarning,
                stacklevel=2,
            )
            self.settings.verify_ssl = client_config.pop("verify_ssl")
        if "client_cert" in client_config:
            warnings.warn(
                "Setting `client_cert` in `client_config` is deprecated, please use `settings` instead if you need "
                "to set a non-default value.",
                DeprecationWarning,
                stacklevel=2,
            )
            self.settings.client_cert = client_config.pop("client_cert")
        if "timeout" in client_config:
            warnings.warn(
                "Setting `timeout` in `client_config` is deprecated, please use `settings` instead if you need "
                "to set a non-default value.",
                DeprecationWarning,
                stacklevel=2,
            )
            self.settings.timeout = client_config.pop("timeout")

        Client.__init__(self, settings=self.settings, **client_config)

        self.authz_page = authz_page
        self.response_type = response_type
        self.scope = scope
        self.flow_type = flow_type
        self.password = password

        if server_info:
            for endpoint in ENDPOINTS:
                try:
                    setattr(self, endpoint, server_info[endpoint])
                except KeyError:
                    setattr(self, endpoint, None)
        else:
            for endpoint in ENDPOINTS:
                setattr(self, endpoint, None)

        self.sdb = session_db
        self.seed = rndstr().encode("utf-8")
        self._request = None

    def update(self, sid):
        """Update the instance variables from something stored in the session database.

        Will not overwrite something that's already there.
        Except for the grant dictionary !!

        :param sid: Session identifier
        """
        for key, val in self.sdb[sid].items():
            if key == "code_verifiers":
                self._update_code_verifier(sid, val)
                continue
            _val = getattr(self, key)
            if not _val and val:
                setattr(self, key, val)
            elif key == "grant" and val:
                _tmp = {}
                for state, info in _val.items():
                    try:
                        info.join(val[state])
                    except KeyError:
                        pass

                    _tmp[state] = info
                setattr(self, key, _tmp)

        return self

    def restore(self, sid):
        """Restore the instance variables from something stored in the session database.

        :param sid: Session identifier
        """
        for key, val in self.sdb[sid].items():
            if key == "code_verifiers":
                self._update_code_verifier(sid, val)
                continue
            setattr(self, key, val)

    def _backup(self, sid):
        """Store dynamic instance variable values in the session store under a session identifier.

        :param sid: Session identifier
        """
        res = {
            "grant": self.grant,
            "seed": self.seed,
            "redirect_uris": self.redirect_uris,
        }

        for endpoint in ENDPOINTS:
            res[endpoint] = getattr(self, endpoint, None)

        # A store from the settings is shared already, only the in-memory one needs saving
        if self._own_code_verifier_store and sid in self.code_verifiers:
            res["code_verifiers"] = {sid: self.code_verifiers[sid]}

        self.sdb[sid] = res

    def begin(self, baseurl, request, response_type="", **kwargs):
        """Begin the OAuth2 flow.

        :param baseurl: The RPs base
        :param request: The Authorization query
        :param response_type: The response type the AS should use.  Default 'code'.
        :return: A URL to which the user should be redirected
        """
        logger.debug("- begin -")

        # Store the request and the redirect uri used
        self.redirect_uris = ["{}{}".format(baseurl, self.authz_page)]
        self._request = request

        # Put myself in the dictionary of sessions, keyed on session-id
        if not self.seed:
            self.seed = rndstr()

        sid = stateID(request, self.seed)
        self.grant[sid] = Grant(seed=self.seed)
        # Before the backup, so that another instance can send the code_verifier
        request_args = self.add_pkce_to_authorization_request(sid)
        self._backup(sid)
        self.sdb["seed:{}".format(self.seed)] = sid

        if not response_type:
            response_type = self.response_type

        request_args.update({"state": sid, "response_type": response_type})
        location = self.request_info(
            AuthorizationRequest,
            method="GET",
            scope=self.scope,
            request_args=request_args,
        )[0]

        logger.debug("Redirecting to: %s", sanitize(location))

        return sid, location

    def handle_authorization_response(self, query="", **kwargs):
        """We get redirect back to after authorization at the authorization server has happened.

        :param query: The query part of the request
        :return: A AccessTokenResponse instance
        """
        logger.debug("- authorization - %s flow -", self.flow_type)
        logger.debug("QUERY: %s", sanitize(query))

        if "code" in self.response_type:
            # Might be an error response
            try:
                aresp = self.parse_response(AuthorizationResponse, info=query, sformat="urlencoded")
            except Exception as err:
                logger.error("%s", err)
                raise

            if isinstance(aresp, Message):
                if aresp.type().endswith("ErrorResponse"):
                    raise AuthzError(aresp["error"])

            try:
                self.update(aresp["state"])
            except KeyError as err:
                raise UnknownState(aresp["state"]) from err

            self._backup(aresp["state"])

            return aresp
        else:  # implicit flow
            atr = self.parse_response(AccessTokenResponse, info=query, sformat="urlencoded", extended=True)

            if isinstance(atr, Message):
                if atr.type().endswith("ErrorResponse"):
                    raise TokenError(atr["error"])

            try:
                self.update(atr["state"])
            except KeyError as err:
                raise UnknownState(atr["state"]) from err

            self.seed = self.grant[atr["state"]].seed

            return atr

    def complete(self, query, state, **kwargs):
        """Finish the flow.

        :param query: The query part of the request URL
        :param state:
        """
        resp = self.handle_authorization_response(query, **kwargs)

        if resp.type() == "AuthorizationResponse":
            # Go get the access token
            resp = self.do_access_token_request(state=state)
            self._drop_saved_code_verifier(self.sdb, state)

        return resp

    def client_auth_info(self):
        if self.password:
            http_args = {"client_password": self.password}
            request_args: dict[str, str] = {}
            extra_args: dict[str, str] = {}
        elif self.client_secret:
            http_args = {}
            request_args = {
                "client_secret": self.client_secret,
                "client_id": self.client_id,
            }
            extra_args = {"auth_method": "bearer_body"}
        else:
            raise MissingAuthenticationInfo("Nothing to authenticate with")

        return request_args, http_args, extra_args

    def get_access_token_request(self, state, **kwargs):
        request_args, http_args, extra_args = self.client_auth_info()

        url, body, ht_args, _ = self.request_info(
            AccessTokenRequest, request_args=request_args, state=state, **extra_args
        )

        if not http_args:
            http_args = ht_args
        else:
            http_args.update(http_args)

        return url, body, http_args
