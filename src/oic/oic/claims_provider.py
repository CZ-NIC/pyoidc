import logging
import warnings
from typing import Any

from oic import rndstr
from oic.jose import Key
from oic.oauth2.message import REQUIRED_LIST_OF_STRINGS, SINGLE_OPTIONAL_STRING, SINGLE_REQUIRED_STRING, Message
from oic.oic import REQUEST2ENDPOINT, RESPONSE2ERROR, Client
from oic.oic import Server as OicServer
from oic.oic.message import Claims, OpenIDSchema
from oic.oic.provider import Endpoint, Provider
from oic.utils.http_util import Response
from oic.utils.keystore import JWKSFetcher, KeyStore, KeyStoreError
from oic.utils.sanitize import sanitize
from oic.utils.settings import OicClientSettings, OicProviderSettings

__author__ = "rohe0002"

logger = logging.getLogger(__name__)


class UserClaimsRequest(Message):
    c_param = {
        "sub": SINGLE_REQUIRED_STRING,
        "client_id": SINGLE_REQUIRED_STRING,
        "client_secret": SINGLE_REQUIRED_STRING,
        "claims_names": REQUIRED_LIST_OF_STRINGS,
    }


class UserClaimsResponse(Message):
    c_param = {
        "claims_names": REQUIRED_LIST_OF_STRINGS,
        "jwt": SINGLE_OPTIONAL_STRING,
        "endpoint": SINGLE_OPTIONAL_STRING,
        "access_token": SINGLE_OPTIONAL_STRING,
    }


class UserInfoClaimsRequest(Message):
    c_param = {"access_token": SINGLE_REQUIRED_STRING}


class OICCServer(OicServer):
    def parse_user_claims_request(self, info, sformat="urlencoded"):
        return self._parse_request(UserClaimsRequest, info, sformat)

    def parse_userinfo_claims_request(self, info, sformat="urlencoded"):
        return self._parse_request(UserInfoClaimsRequest, info, sformat)


class ClaimsServer(Provider):
    def __init__(
        self,
        name,
        sdb,
        cdb,
        userinfo,
        client_authn,
        urlmap=None,
        keyjar=None,
        hostname="",
        dist_claims_mode=None,
        verify_ssl=None,
        settings=None,
    ):
        self.settings = settings or OicProviderSettings()
        if verify_ssl is not None:
            warnings.warn(
                "`verify_ssl` is deprecated, please use `settings` instead if you need to set a non-default value.",
                DeprecationWarning,
                stacklevel=2,
            )
            self.settings.verify_ssl = verify_ssl
        Provider.__init__(
            self,
            name,
            sdb,
            cdb,
            None,
            userinfo,
            None,
            client_authn,
            None,
            urlmap,
            keyjar,
            hostname,
            settings=self.settings,
        )

        if keyjar is None:
            keyjar = KeyStore(fetcher=JWKSFetcher(verify_ssl=self.settings.verify_ssl, timeout=self.settings.timeout))

        for cid, _dic in cdb.items():
            try:
                keyjar.add_secret(cid, _dic["client_secret"].encode(), use="sig")
            except KeyError:
                pass

        self.srvmethod = OICCServer(keyjar=keyjar)
        self.dist_claims_mode = dist_claims_mode
        self.info_store: dict[str, Any] = {}
        self.claims_userinfo_endpoint = ""

    def _aggregation(self, info):
        jwt_key = self.keyjar.keys("")
        cresp = UserClaimsResponse(
            jwt=info.to_jwt(key=jwt_key, algorithm="RS256"),
            claims_names=list(info.keys()),
        )

        logger.info("RESPONSE: %s", sanitize(cresp.to_dict()))
        return cresp

    def _distributed(self, info):
        # store the user info so it can be accessed later
        access_token = rndstr()
        self.info_store[access_token] = info
        return UserClaimsResponse(
            endpoint=self.claims_userinfo_endpoint,
            access_token=access_token,
            claims_names=info.keys(),
        )

    def do_aggregation(self, info, uid):
        return self.dist_claims_mode.aggregate(uid, info)

    def claims_endpoint(self, request, http_authz, *args):
        _log_info = logger.info

        ucreq = self.srvmethod.parse_user_claims_request(request)

        _log_info("request: {}".format(sanitize(ucreq)))

        try:
            self.client_authn(self, ucreq, http_authz)
        except Exception as err:
            _log_info("Failed to verify client due to: {}".format(err))

        if "claims_names" in ucreq:
            claim_args = {n: {"optional": True} for n in ucreq["claims_names"]}
            uic: Claims | None = Claims(**claim_args)
        else:
            uic = None

        _log_info("User info claims: {}".format(sanitize(uic)))

        # oicsrv, userdb, subject, client_id="", user_info_claims=None
        info = self.userinfo(ucreq["sub"], user_info_claims=uic, client_id=ucreq["client_id"])

        _log_info("User info: {}".format(sanitize(info)))

        # Convert to message format
        info = OpenIDSchema(**info)

        if self.do_aggregation(info, ucreq["sub"]):
            cresp = self._aggregation(info)
        else:
            cresp = self._distributed(info)

        _log_info("response: {}".format(sanitize(cresp.to_dict())))

        return Response(cresp.to_json(), content="application/json")

    def claims_info_endpoint(self, request, authn):
        _log_info = logger.info

        _log_info("Claims_info_endpoint query: '{}'".format(sanitize(request)))

        ucreq = self.srvmethod.parse_userinfo_claims_request(request)
        # Access_token is mandatory in UserInfoClaimsRequest
        uiresp = OpenIDSchema(**self.info_store[ucreq["access_token"]])

        _log_info("returning: {}".format(sanitize(uiresp.to_dict())))
        return Response(uiresp.to_json(), content="application/json")


class ClaimsClient(Client):
    def __init__(self, client_id=None, verify_ssl=None, settings=None):
        self.settings = settings or OicClientSettings()
        if verify_ssl is not None:
            warnings.warn(
                "`verify_ssl` is deprecated, please use `settings` instead if you need to set a non-default value.",
                DeprecationWarning,
                stacklevel=2,
            )
            self.settings.verify_ssl = verify_ssl

        Client.__init__(self, client_id, settings=self.settings)

        self.request2endpoint = REQUEST2ENDPOINT.copy()
        self.request2endpoint["UserClaimsRequest"] = "userclaims_endpoint"
        self.response2error = RESPONSE2ERROR.copy()
        self.response2error["UserClaimsResponse"] = ["ErrorResponse"]

    def construct_UserClaimsRequest(self, request=UserClaimsRequest, request_args=None, extra_args=None, **kwargs):
        return self.construct_request(request, request_args, extra_args)

    def do_claims_request(
        self,
        request=UserClaimsRequest,
        request_resp=UserClaimsResponse,
        body_type="json",
        method="POST",
        request_args=None,
        extra_args=None,
        http_args=None,
    ):
        url, body, ht_args, _ = self.request_info(
            request, method=method, request_args=request_args, extra_args=extra_args
        )

        if http_args is None:
            http_args = ht_args
        else:
            http_args.update(http_args)

        # http_args = self.init_authentication_method(csi, "bearer_header",
        #                                                    request_args)

        return self.request_and_return(
            url,
            request_resp,
            method,
            body,
            body_type,
            extended=False,
            http_args=http_args,
            key=self._verify_keys(url),
            allow_rsa1_5=self.settings.allow_rsa1_5,
        )

    def _verify_keys(self, url: str) -> list[Key]:
        """Return own keys and the keys of the issuer with the longest identifier that prefixes `url`."""
        owner = max(
            (issuer for issuer in self.keyjar.issuers() if issuer and url.startswith(issuer)), key=len, default=None
        )
        if owner is None:
            raise KeyStoreError("No keys for '{}'".format(url))
        return [*self.keyjar.keys(owner, include_inactive=True), *self.keyjar.keys("", include_inactive=True)]


class UserClaimsEndpoint(Endpoint):
    etype = "userclaims"


class UserClaimsInfoEndpoint(Endpoint):
    etype = "userclaimsinfo"
