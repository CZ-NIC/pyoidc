# pylint: disable=no-self-use,missing-docstring

import ipaddress
import json
import socket
from unittest import mock

import pytest
import responses

from oic.oic import Client
from oic.utils.settings import OicClientSettings
from oic.utils.webfinger import OIC_ISSUER, URINormalizer, WebFinger, WebFingerError

__author__ = "rolandh"

# examples provided by Nat Sakimura
EXAMPLE = {
    "example.com": "https://example.com",
    "example.com:8080": "https://example.com:8080",
    "example.com/path": "https://example.com/path",
    "example.com?query": "https://example.com?query",
    "example.com#fragment": "https://example.com",
    "example.com:8080/path?query#fragment": "https://example.com:8080/path?query",
    "http://example.com": "http://example.com",
    "http://example.com:8080": "http://example.com:8080",
    "http://example.com/path": "http://example.com/path",
    "http://example.com?query": "http://example.com?query",
    "http://example.com#fragment": "http://example.com",
    "http://example.com:8080/path?query#fragment": "http://example.com:8080/path?query",
    "nov@example.com": "acct:nov@example.com",
    "nov@example.com:8080": "https://nov@example.com:8080",
    "nov@example.com/path": "https://nov@example.com/path",
    "nov@example.com?query": "https://nov@example.com?query",
    "nov@example.com#fragment": "acct:nov@example.com",
    "nov@example.com:8080/path?query#fragment": "https://nov@example.com:8080/path?query",
    "acct:nov@matake.jp": "acct:nov@matake.jp",
    "acct:nov@example.com:8080": "acct:nov@example.com:8080",
    "acct:nov@example.com/path": "acct:nov@example.com/path",
    "acct:nov@example.com?query": "acct:nov@example.com?query",
    "acct:nov@example.com#fragment": "acct:nov@example.com",
    "acct:nov@example.com:8080/path?query#fragment": "acct:nov@example.com:8080/path?query",
    "mailto:nov@matake.jp": "mailto:nov@matake.jp",
    "mailto:nov@example.com:8080": "mailto:nov@example.com:8080",
    "mailto:nov@example.com/path": "mailto:nov@example.com/path",
    "mailto:nov@example.com?query": "mailto:nov@example.com?query",
    "mailto:nov@example.com#fragment": "mailto:nov@example.com",
    "mailto:nov@example.com:8080/path?query#fragment": "mailto:nov@example.com:8080/path?query",
    "localhost": "https://localhost",
    "localhost:8080": "https://localhost:8080",
    "localhost/path": "https://localhost/path",
    "localhost?query": "https://localhost?query",
    "localhost#fragment": "https://localhost",
    "localhost/path?query#fragment": "https://localhost/path?query",
    "nov@localhost": "acct:nov@localhost",
    "nov@localhost:8080": "https://nov@localhost:8080",
    "nov@localhost/path": "https://nov@localhost/path",
    "nov@localhost?query": "https://nov@localhost?query",
    "nov@localhost#fragment": "acct:nov@localhost",
    "nov@localhost/path?query#fragment": "https://nov@localhost/path?query",
    "tel:+810312345678": "tel:+810312345678",
    "device:192.168.2.1": "device:192.168.2.1",
    "device:192.168.2.1:8080": "device:192.168.2.1:8080",
    "device:192.168.2.1/path": "device:192.168.2.1/path",
    "device:192.168.2.1?query": "device:192.168.2.1?query",
    "device:192.168.2.1#fragment": "device:192.168.2.1",
    "device:192.168.2.1/path?query#fragment": "device:192.168.2.1/path?query",
}


class TestURINormalizer:
    def test_normalize(self):
        for key, val in EXAMPLE.items():
            _val = URINormalizer().normalize(key)
            assert val == _val


class TestWebFinger:
    def test_query_device(self):
        wf = WebFinger()
        query = wf.query(resource="device:p1.example.com")
        assert query == "https://p1.example.com/.well-known/webfinger?resource=device%3Ap1.example.com"

    def test_query_rel(self):
        wf = WebFinger()
        query = wf.query("acct:bob@example.com", ["http://webfinger.net/rel/profile-page", "vcard"])
        assert (
            query == "https://example.com/.well-known/webfinger?resource"
            "=acct%3Abob%40example.com&rel=http%3A%2F%2Fwebfinger"
            ".net%2Frel%2Fprofile-page&rel=vcard"
        )

    def test_query_acct(self):
        wf = WebFinger(OIC_ISSUER)
        query = wf.query("acct:carol@example.com")

        assert (
            query == "https://example.com/.well-known/webfinger?resource"
            "=acct%3Acarol%40example.com&rel=http%3A%2F%2Fopenid"
            ".net%2Fspecs%2Fconnect%2F1.0%2Fissuer"
        )

    def test_query_device_host_forced(self):
        wf = WebFinger()
        query = wf.query(resource="device:p1.example.com", host="forced.com")
        assert query == "https://forced.com/.well-known/webfinger?resource=device%3Ap1.example.com"

    def test_query_rel_host_forced(self):
        wf = WebFinger()
        query = wf.query(
            "acct:bob@example.com",
            ["http://webfinger.net/rel/profile-page", "vcard"],
            host="forced.com:3000",
        )
        assert (
            query == "https://forced.com:3000/.well-known/webfinger?resource"
            "=acct%3Abob%40example.com&rel=http%3A%2F%2Fwebfinger"
            ".net%2Frel%2Fprofile-page&rel=vcard"
        )

    def test_query_acct_host_forced(self):
        wf = WebFinger(OIC_ISSUER)
        query = wf.query("http://example.com/carol", host="forced.co")

        assert (
            query == "https://forced.co/.well-known/webfinger?resource"
            "=http%3A%2F%2Fexample.com%2Fcarol&rel=http%3A%2F%2Fopenid"
            ".net%2Fspecs%2Fconnect%2F1.0%2Fissuer"
        )

    def test_wf4(self):
        EX0 = {
            "expires": "2012-11-16T19:41:35Z",
            "subject": "acct:bob@example.com",
            "aliases": ["http://www.example.com/~bob/"],
            "properties": {"http://example.com/ns/role/": "employee"},
            "links": [
                {
                    "rel": "http://webfinger.net/rel/avatar",
                    "type": "image/jpeg",
                    "href": "http://www.example.com/~bob/bob.jpg",
                },
                {
                    "rel": "http://webfinger.net/rel/profile-page",
                    "href": "http://www.example.com/~bob/",
                },
                {
                    "rel": "blog",
                    "type": "text/html",
                    "href": "http://blogs.example.com/bob/",
                    "titles": {
                        "en-us": "The Magical World of Bob",
                        "fr": "Le monde magique de Bob",
                    },
                },
                {"rel": "vcard", "href": "https://www.example.com/~bob/bob.vcf"},
            ],
        }

        wf = WebFinger()
        jrd0 = wf.load(json.dumps(EX0))

        for link in jrd0["links"]:
            if link["rel"] == "blog":
                assert link["href"] == "http://blogs.example.com/bob/"
                break

    def test_extra_member_response(self):
        wf = WebFinger()
        resp = wf.response("acct:local@domain", "https://example.com", dummy="foo")

        # resp should be a JSON document

        _resp = json.loads(resp)
        assert _resp["dummy"] == "foo"


def _addrinfo(address):
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    return [(family, socket.SOCK_STREAM, 6, "", (address, 443))]


PUBLIC = {"example.com": "93.184.215.14", "op.example.com": "93.184.215.15", "other.example.org": "93.184.215.16"}


def _fake_getaddrinfo(host, port, *args, **kwargs):
    if host in PUBLIC:
        return _addrinfo(PUBLIC[host])
    if host == "internal.example.com":
        return _addrinfo("10.0.0.1")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        raise socket.gaierror("unknown host") from None
    return _addrinfo(host)


JRD_OK = {
    "subject": "acct:foo@example.com",
    "links": [{"rel": OIC_ISSUER, "href": "https://op.example.com/"}],
}
WF_QUERY = "https://example.com/.well-known/webfinger"


class TestWebFingerDiscovery:
    @pytest.fixture(autouse=True)
    def fake_dns(self):
        with mock.patch("socket.getaddrinfo", side_effect=_fake_getaddrinfo):
            yield

    @pytest.fixture
    def wf(self):
        return WebFinger(OIC_ISSUER, httpd=Client())

    def test_discovery(self, wf):
        with responses.RequestsMock() as rsps:
            rsps.add(responses.GET, WF_QUERY, json=JRD_OK)
            assert wf.discovery_query("foo@example.com") == "https://op.example.com/"

    @pytest.mark.parametrize(
        "resource",
        [
            "acct:victim@127.0.0.1:8080",
            "acct:victim@169.254.169.254",
            "acct:victim@[::1]",
            "acct:victim@[::ffff:127.0.0.1]",
            "acct:victim@internal.example.com",
            "acct:victim@unresolvable.invalid",
            "https://10.1.2.3/foo",
        ],
    )
    def test_discovery_blocks_private_host(self, wf, resource):
        with responses.RequestsMock():  # Any request would fail the test
            with pytest.raises(WebFingerError):
                wf.discovery_query(resource)

    def test_discovery_blocks_private_forced_host(self, wf):
        with responses.RequestsMock():
            with pytest.raises(WebFingerError):
                wf.discovery_query("foo@example.com", host="127.0.0.1")

    @pytest.mark.parametrize(
        "location",
        [
            "http://169.254.169.254/latest/meta-data/",
            "https://169.254.169.254/latest/meta-data/",
            "https://internal.example.com/",
            "http://other.example.org/.well-known/webfinger",
        ],
    )
    def test_discovery_blocks_unsafe_redirect(self, wf, location):
        with responses.RequestsMock() as rsps:
            rsps.add(responses.GET, WF_QUERY, status=302, headers={"Location": location})
            with pytest.raises(WebFingerError):
                wf.discovery_query("foo@example.com")
            assert len(rsps.calls) == 1

    def test_discovery_follows_safe_redirect(self, wf):
        target = "https://other.example.org/webfinger"
        with responses.RequestsMock() as rsps:
            rsps.add(responses.GET, WF_QUERY, status=301, headers={"Location": target})
            rsps.add(responses.GET, target, json=JRD_OK)
            assert wf.discovery_query("foo@example.com") == "https://op.example.com/"

    def test_discovery_redirect_limit(self, wf):
        with responses.RequestsMock() as rsps:
            rsps.add(responses.GET, WF_QUERY, status=302, headers={"Location": WF_QUERY})
            with pytest.raises(WebFingerError):
                wf.discovery_query("foo@example.com")

    @pytest.mark.parametrize("href", ["http://op.example.com/", "https://127.0.0.1/", "https://internal.example.com/"])
    def test_discovery_blocks_unsafe_issuer(self, wf, href):
        jrd = {"subject": "acct:foo@example.com", "links": [{"rel": OIC_ISSUER, "href": href}]}
        with responses.RequestsMock() as rsps:
            rsps.add(responses.GET, WF_QUERY, json=jrd)
            with pytest.raises(WebFingerError):
                wf.discovery_query("foo@example.com")

    def test_discovery_allow_private_hosts(self):
        wf = WebFinger(OIC_ISSUER, httpd=Client(settings=OicClientSettings(webfinger_allow_private_hosts=True)))
        jrd = {"subject": "acct:foo@127.0.0.1", "links": [{"rel": OIC_ISSUER, "href": "https://127.0.0.1/"}]}
        with responses.RequestsMock() as rsps:
            rsps.add(responses.GET, "https://127.0.0.1/.well-known/webfinger", json=jrd)
            assert wf.discovery_query("acct:foo@127.0.0.1") == "https://127.0.0.1/"

    def test_discovery_allow_private_hosts_client(self):
        client = Client(settings=OicClientSettings(webfinger_allow_private_hosts=True))
        jrd = {"subject": "acct:foo@10.0.0.1", "links": [{"rel": OIC_ISSUER, "href": "https://10.0.0.1/"}]}
        with responses.RequestsMock() as rsps:
            rsps.add(responses.GET, "https://10.0.0.1/.well-known/webfinger", json=jrd)
            assert client.discover("foo@10.0.0.1") == "https://10.0.0.1/"
