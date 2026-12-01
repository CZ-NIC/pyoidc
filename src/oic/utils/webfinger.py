import ipaddress
import json
import logging
import re
import socket
from typing import Any
from urllib.parse import urlencode, urljoin, urlparse

from urllib3.util import parse_url

from oic.exception import PyoidcError
from oic.utils.time_util import in_a_while

__author__ = "rolandh"

logger = logging.getLogger(__name__)

WF_URL = "https://%s/.well-known/webfinger"
OIC_ISSUER = "http://openid.net/specs/connect/1.0/issuer"
MAX_REDIRECTS = 5


class WebFingerError(PyoidcError):
    pass


class Base:
    c_param: dict[str, dict[str, Any]] = {}

    def __init__(self, dic=None):
        self._ava: dict[str, Any] = {}
        if dic is not None:
            self.load(dic)

    def __setitem__(self, item, val):
        try:
            spec = self.c_param[item]
        except KeyError:
            spec = {"type": str, "required": False}  # default

        try:
            t1, t2 = spec["type"]
            if t1 is list:  # Should always be
                assert not isinstance(val, str)  # nosec
                assert isinstance(val, list)  # nosec
                res = []
                if t2 == LINK:
                    for v in val:
                        res.append(LINK(v))
                else:
                    for v in val:
                        res.append(v)
                self._ava[item] = res
        except TypeError:
            t2_type = spec["type"]
            if isinstance(val, t2_type):
                self._ava[item] = val

    def load(self, dictionary):
        for key, spec in list(self.c_param.items()):
            if key not in dictionary and spec["required"] is True:
                raise AttributeError("Required attribute '{}' missing".format(key))

        for key, val in list(dictionary.items()):
            if val == "" or val == [""]:
                continue

            skey = str(key)
            try:
                self[skey] = val
            except KeyError:
                # ignore what I don't know
                pass

        return self

    def dump(self):
        res = {}
        for key, val in self._ava.items():
            try:
                _type = self.c_param[key]["type"]
            except KeyError:
                pass
            else:
                if _type == (list, LINK):
                    sres = []
                    for _val in val:
                        sres.append(_val.dump())
                    val = sres
            res[key] = val
        return res

    def __repr__(self):
        return "{}".format(self.dump())

    def verify(self):
        pass

    def __getitem__(self, item):
        return self._ava[item]

    def items(self):
        return list(self._ava.items())

    def keys(self):
        return list(self._ava.keys())

    def values(self):
        return list(self._ava.values())

    def __len__(self):
        return self._ava.__len__()

    def __contains__(self, item):
        return item in self._ava


class LINK(Base):
    c_param = {
        "rel": {"type": str, "required": True},
        "type": {"type": str, "required": False},
        "href": {"type": str, "required": False},
        "titles": {"type": dict, "required": False},
        "properties": {"type": dict, "required": False},
    }


class JRD(Base):
    c_param = {
        "expires": {"type": str, "required": False},  # Optional
        "subject": {"type": str, "required": False},  # Should
        "aliases": {"type": (list, str), "required": False},  # Optional
        "properties": {"type": dict, "required": False},  # Optional
        "links": {"type": (list, LINK), "required": False},  # Optional
    }

    def __init__(self, dic=None, days=0, seconds=0, minutes=0, hours=0, weeks=0):
        Base.__init__(self, dic)
        self.expires_in(days, seconds, minutes, hours, weeks)

    def expires_in(self, days=0, seconds=0, minutes=0, hours=0, weeks=0):
        self._exp_days = days
        self._exp_secs = seconds
        self._exp_min = minutes
        self._exp_hour = hours
        self._exp_week = weeks

    def export(self):
        res = self.dump()
        res["expires"] = in_a_while(
            days=self._exp_days,
            seconds=self._exp_secs,
            minutes=self._exp_min,
            hours=self._exp_hour,
            weeks=self._exp_week,
        )
        return res


# -- Normalization --
# A string of any other type is interpreted as a URI either the form of scheme
# "://" authority path-abempty [ "?" query ] [ "#" fragment ] or authority
# path-abempty [ "?" query ] [ "#" fragment ] per RFC 3986 [RFC3986] and is
# normalized according to the following rules:
#
# If the user input Identifier does not have an RFC 3986 [RFC3986] scheme
# portion, the string is interpreted as [userinfo "@"] host [":" port]
# path-abempty [ "?" query ] [ "#" fragment ] per RFC 3986 [RFC3986].
# If the userinfo component is present and all of the path component, query
# component, and port component are empty, the acct scheme is assumed. In this
# case, the normalized URI is formed by prefixing acct: to the string as the
# scheme. Per the 'acct' URI Scheme [I‑D.ietf‑appsawg‑acct‑uri], if there is an
# at-sign character ('@') in the userinfo component, it needs to be
# percent-encoded as described in RFC 3986 [RFC3986].
# For all other inputs without a scheme portion, the https scheme is assumed,
# and the normalized URI is formed by prefixing https:// to the string as the
# scheme.
# If the resulting URI contains a fragment portion, it MUST be stripped off
# together with the fragment delimiter character "#".
# The WebFinger [I‑D.ietf‑appsawg‑webfinger] Resource in this case is the
# resulting URI, and the WebFinger Host is the authority component.
#
# Note: Since the definition of authority in RFC 3986 [RFC3986] is
# [ userinfo "@" ] host [ ":" port ], it is legal to have a user input
# identifier like userinfo@host:port, e.g., alice@example.com:8080.


class URINormalizer:
    def has_scheme(self, inp):
        if "://" in inp:
            return True
        else:
            authority = inp.replace("/", "#").replace("?", "#").split("#")[0]

            if ":" in authority:
                _, host_or_port = authority.split(":", 1)
                # Assert it's not a port number
                if re.match(r"^\d+$", host_or_port):
                    return False
            else:
                return False
        return True

    def acct_scheme_assumed(self, inp):
        if "@" in inp:
            host = inp.split("@")[-1]
            return not (":" in host or "/" in host or "?" in host)
        else:
            return False

    def normalize(self, inp):
        if self.has_scheme(inp):
            pass
        elif self.acct_scheme_assumed(inp):
            inp = "acct:{}".format(inp)
        else:
            inp = "https://{}".format(inp)
        return inp.split("#")[0]  # strip fragment


def _is_public_address(address: str) -> bool:
    ip = ipaddress.ip_address(address.split("%")[0])
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return ip.is_global and not ip.is_multicast


class WebFinger:
    def __init__(self, default_rel=None, httpd=None):
        self.default_rel = default_rel
        self.httpd = httpd
        self.jrd = None
        self.events = None

    @property
    def allow_private_hosts(self) -> bool:
        """Read `webfinger_allow_private_hosts` from the settings of the HTTP client."""
        settings = getattr(self.httpd, "settings", None)
        return bool(getattr(settings, "webfinger_allow_private_hosts", False))

    def _verify_url(self, url: str) -> None:
        """Verify that the URL is HTTPS and its host does not resolve to a non-public address."""
        try:
            parsed = parse_url(url)
        except ValueError as err:
            raise WebFingerError("Invalid URL: {}".format(url)) from err
        if parsed.scheme != "https":
            raise WebFingerError("Must be a HTTPS URL: {}".format(url))
        host = (parsed.host or "").strip("[]")
        if not host:
            raise WebFingerError("Missing host in URL: {}".format(url))
        if self.allow_private_hosts:
            return
        try:
            infos = socket.getaddrinfo(host, parsed.port or 443, type=socket.SOCK_STREAM)
        except (socket.gaierror, UnicodeError) as err:
            raise WebFingerError("Cannot resolve host: {}".format(host)) from err
        addresses = {str(info[4][0]) for info in infos}
        if not addresses or not all(_is_public_address(address) for address in addresses):
            raise WebFingerError("Host {} resolves to a non-public address".format(host))

    def query(self, resource, rel=None, host=None):
        resource = URINormalizer().normalize(resource)

        info = [("resource", resource)]

        if rel is None:
            if self.default_rel:
                info.append(("rel", self.default_rel))
        elif isinstance(rel, str):
            info.append(("rel", rel))
        else:
            for val in rel:
                info.append(("rel", val))

        if host is None:
            if resource.startswith("http"):
                part = urlparse(resource)
                host = part.hostname
                if part.port is not None:
                    host += ":" + str(part.port)
            elif resource.startswith("acct:"):
                host = resource.split("@")[-1]
                host = host.replace("/", "#").replace("?", "#").split("#")[0]
            elif resource.startswith("device:"):
                host = resource.split(":")[1]
            else:
                raise WebFingerError("Unknown schema")

        return "{}?{}".format(WF_URL % host, urlencode(info))

    @staticmethod
    def load(item):
        return JRD(json.loads(item))

    def http_args(self, jrd=None):
        if jrd is None:
            if self.jrd:
                jrd = self.jrd
            else:
                return None

        return {
            "headers": {
                "Access-Control-Allow-Origin": "*",
                "Content-Type": "application/json; charset=UTF-8",
            },
            "body": json.dumps(jrd.export()),
        }

    def discovery_query(self, resource, host=None):
        """Given a resource find a OpenID connect OP to use.

        :param host: Force the host. Disable host detection on resource
        :param resource: An identifier of an entity
        :return: A URL if an OpenID Connect OP could be found
        """
        logger.debug("Looking for OIDC OP for '%s'", resource)
        url = self.query(resource, rel=OIC_ISSUER, host=host)
        for _ in range(MAX_REDIRECTS + 1):
            self._verify_url(url)
            rsp = self.httpd.http_request(url, allow_redirects=False)
            if rsp.status_code not in (301, 302, 303, 307, 308):
                break
            location = rsp.headers.get("location")
            if not location:
                raise WebFingerError("Redirect without location")
            url = urljoin(url, location)
        else:
            raise WebFingerError("Too many redirects")

        if rsp.status_code == 200:
            if self.events:
                self.events.store("Response", rsp.text)

            self.jrd = self.load(rsp.text)
            if self.events:
                self.events.store("JRD Response", self.jrd)
            for link in self.jrd["links"]:
                if link["rel"] == OIC_ISSUER:
                    self._verify_url(link["href"])
                    return link["href"]
            return None
        else:
            raise WebFingerError(rsp.status_code)

    def response(self, subject, base, **kwargs):
        self.jrd = JRD()
        self.jrd["subject"] = subject
        link = LINK()
        link["rel"] = OIC_ISSUER
        link["href"] = base
        self.jrd["links"] = [link]
        for k, v in kwargs.items():
            self.jrd[k] = v
        return json.dumps(self.jrd.export())
