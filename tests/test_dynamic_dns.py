#  Copyright (c) 2026 André S. Gomes
#
#  Licensed under the Apache License, Version 2.0 (the "License");
#  you may not use this file except in compliance with the License.
#  You may obtain a copy of the License at
#
#  http://www.apache.org/licenses/LICENSE-2.0
#
#  Unless required by applicable law or agreed to in writing, software
#  distributed under the License is distributed on an "AS IS" BASIS,
#  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
#  See the License for the specific language governing permissions and
#  limitations under the License.
#
#  SPDX-License-Identifier: Apache-2.0


import http.server
import io
import os
import socket
import threading
import unittest
from contextlib import redirect_stdout
from unittest import mock

import requests

import dynamic_dns as d


def quiet(func, *args, **kwargs):
    """Runs func without printing its log output."""
    with redirect_stdout(io.StringIO()):
        return func(*args, **kwargs)


def response(json_data=None, text=""):
    resp = mock.Mock()
    resp.json.return_value = json_data
    resp.text = text
    resp.raise_for_status.return_value = None
    return resp


class WanAddressTest(unittest.TestCase):
    def test_skips_link_local_ipv6(self):
        wan = {"ipv6": ["fe80::1", "2001:db8::5"]}
        self.assertEqual(quiet(d.UnifiAPIClient.wan_ipv6_address, wan), "2001:db8::5")

    def test_no_ipv6(self):
        self.assertIsNone(quiet(d.UnifiAPIClient.wan_ipv6_address, {"ipv6": ["fe80::1"]}))
        self.assertIsNone(quiet(d.UnifiAPIClient.wan_ipv6_address, None))

    def test_ipv4(self):
        self.assertEqual(quiet(d.UnifiAPIClient.wan_ipv4_address, {"ip": "100.64.1.2"}), "100.64.1.2")
        self.assertIsNone(quiet(d.UnifiAPIClient.wan_ipv4_address, {}))


class PublicIPv4Test(unittest.TestCase):
    def lookup(self, trace, source_address=None):
        with mock.patch.object(requests.Session, "get", return_value=response(text=trace)):
            return quiet(d.get_public_ipv4, source_address=source_address)

    def test_public_address(self):
        self.assertEqual(self.lookup("fl=1\nip=9.9.9.9\nts=1\n"), "9.9.9.9")

    def test_refuses_cgnat_and_ipv6(self):
        self.assertIsNone(self.lookup("ip=100.64.1.2\n"))
        self.assertIsNone(self.lookup("ip=2001:db8::5\n"))

    def test_source_address_only_when_local(self):
        self.assertTrue(d.is_local_address("127.0.0.1"))
        self.assertFalse(d.is_local_address("203.0.113.9"))
        self.assertEqual(self.lookup("ip=9.9.9.9\n", source_address="203.0.113.9"), "9.9.9.9")


class CloudflareTest(unittest.TestCase):
    def setUp(self):
        self.client = d.CloudflareDNSClient(api_token="t", zone_id="z")

    def upsert(self, lookup, write=None):
        with mock.patch.object(d, "http_request") as http:
            http.side_effect = [lookup] + ([write] if write else [])
            ok = quiet(self.client.upsert_record, "home.example.com", "AAAA", "2001:db8::5")
        return ok, [call.args[0] for call in http.call_args_list]

    def test_unchanged_record_is_left_alone(self):
        record = {"id": "1", "content": "2001:db8::5"}
        ok, methods = self.upsert(response({"success": True, "result": [record]}))
        self.assertTrue(ok)
        self.assertEqual(methods, ["GET"])

    def test_changed_record_is_patched(self):
        record = {"id": "1", "content": "2001:db8::1"}
        ok, methods = self.upsert(response({"success": True, "result": [record]}), response({"success": True}))
        self.assertTrue(ok)
        self.assertEqual(methods, ["GET", "PATCH"])

    def test_missing_record_is_created(self):
        ok, methods = self.upsert(response({"success": True, "result": []}), response({"success": True}))
        self.assertTrue(ok)
        self.assertEqual(methods, ["GET", "POST"])

    def test_failed_lookup_creates_nothing(self):
        ok, methods = self.upsert(response({"success": False, "errors": ["bad token"], "result": []}))
        self.assertFalse(ok)
        self.assertEqual(methods, ["GET"])


class HurricaneElectricTest(unittest.TestCase):
    def update(self, body):
        client = d.HurricaneElectricDNSClient(hostname="home.example.com", password="p")
        with mock.patch.object(d, "http_request", return_value=response(text=body)):
            return quiet(client.update_dns, ip="2001:db8::5")

    def test_success(self):
        self.assertTrue(self.update("good 2001:db8::5"))
        self.assertTrue(self.update("nochg 2001:db8::5"))

    def test_errors_returned_with_http_200(self):
        self.assertFalse(self.update("badauth"))
        self.assertFalse(self.update("nohost"))


class MainTest(unittest.TestCase):
    """Runs main() with the UniFi console and the DNS providers mocked."""

    BASE_ENV = {
        "UNIFI_API_USERNAME": "u", "UNIFI_API_PASSWORD": "p",
        "HE_HOSTNAME": "h", "HE_PASSWORD": "p",
        "CLOUDFLARE_API_TOKEN": "t", "CLOUDFLARE_ZONE_ID": "z", "CLOUDFLARE_RECORD_NAME": "r",
        "DYNDNS_UPDATE_URL": "u", "DYNDNS_HOSTNAME": "h", "DYNDNS_USERNAME": "u", "DYNDNS_PASSWORD": "p",
    }

    def run_main(self, provider, public_ipv4="203.0.113.7", **env):
        calls = []
        unifi = mock.patch.multiple(
            d.UnifiAPIClient,
            login=lambda self: True,
            logout=lambda self: None,
            get_wan=lambda self, wan: {"ip": "100.64.1.2", "ipv6": ["fe80::1", "2001:db8::5"]},
        )
        patches = [
            unifi,
            mock.patch.dict(os.environ, {**self.BASE_ENV, "DNS_PROVIDER": provider, **env}, clear=True),
            mock.patch.object(d, "get_public_ipv4", lambda source_address=None: public_ipv4),
            mock.patch.object(d.HurricaneElectricDNSClient, "update_dns",
                              lambda self, ip: calls.append(("HE", ip)) or True),
            mock.patch.object(d.CloudflareDNSClient, "update_aaaa_record",
                              lambda self, record_name, new_ipv6_address: calls.append(("AAAA", new_ipv6_address)) or True),
            mock.patch.object(d.CloudflareDNSClient, "update_a_record",
                              lambda self, record_name, new_ipv4_address: calls.append(("A", new_ipv4_address)) or True),
            mock.patch.object(d.DynDNSClient, "update_dns",
                              lambda self, ipv4=None, ipv6=None: calls.append(("DynDNS", ipv4, ipv6)) or True),
            mock.patch("sys.argv", ["dynamic_dns.py"]),
        ]
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)
        code = 0
        try:
            quiet(d.main)
        except SystemExit as e:
            code = e.code
        return code, calls

    def test_ipv6_only_by_default(self):
        self.assertEqual(self.run_main("Cloudflare"), (0, [("AAAA", "2001:db8::5")]))

    def test_ipv4_and_ipv6(self):
        code, calls = self.run_main("Cloudflare", UPDATE_IPV4="true")
        self.assertEqual(calls, [("AAAA", "2001:db8::5"), ("A", "203.0.113.7")])

    def test_legacy_cloudflare_names(self):
        code, calls = self.run_main("Cloudflare", CLOUDFLARE_UPDATE_IPV4="true", CLOUDFLARE_UPDATE_IPV6="false")
        self.assertEqual(calls, [("A", "203.0.113.7")])

    def test_he_sends_one_update_per_address(self):
        code, calls = self.run_main("HE", UPDATE_IPV4="true")
        self.assertEqual(calls, [("HE", "2001:db8::5"), ("HE", "203.0.113.7")])

    def test_dyndns_sends_both_in_one_update(self):
        code, calls = self.run_main("DynDNS", UPDATE_IPV4="true")
        self.assertEqual(calls, [("DynDNS", "203.0.113.7", "2001:db8::5")])

    def test_missing_ipv4_still_updates_ipv6_and_fails(self):
        code, calls = self.run_main("Cloudflare", public_ipv4=None, UPDATE_IPV4="true")
        self.assertEqual((code, calls), (1, [("AAAA", "2001:db8::5")]))

    def test_nothing_to_do(self):
        with self.assertRaises(EnvironmentError):
            self.run_main("Cloudflare", UPDATE_IPV6="false")


class IPv6FallbackTest(unittest.TestCase):
    """IPv4 fallback: per host when IPv6 doesn't connect, and right away without an IPv6 route."""

    def setUp(self):
        self.server = http.server.HTTPServer(("127.0.0.1", 0), QuietHandler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        d._ipv4_only_hosts.clear()

        real_getaddrinfo = socket.getaddrinfo

        def fake_getaddrinfo(host, port, *args, **kwargs):
            if host.endswith(".test"):
                return [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::1", port, 0, 0)),
                        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))]
            return real_getaddrinfo(host, port, *args, **kwargs)

        patch = mock.patch("socket.getaddrinfo", fake_getaddrinfo)
        patch.start()
        self.addCleanup(patch.stop)

        self.attempts = []
        real_create_connection = d._urllib3_create_connection

        def spy(address, *args, **kwargs):
            self.attempts.append(address[0])
            return real_create_connection(address, *args, **kwargs)

        patch = mock.patch.object(d, "_urllib3_create_connection", spy)
        patch.start()
        self.addCleanup(patch.stop)

    def get(self, host):
        url = f"http://{host}:{self.port}/"
        return quiet(d.http_request, "GET", url, headers={"Connection": "close"})

    def test_falls_back_per_host(self):
        with mock.patch.object(d, "has_ipv6_route", return_value=True):
            self.assertEqual(self.get("broken.test").status_code, 200)
            self.assertEqual(d._ipv4_only_hosts, {"broken.test"})
            self.assertEqual(self.get("broken.test").status_code, 200)
        self.assertEqual(self.attempts, ["::1", "127.0.0.1", "127.0.0.1"])

    def test_no_ipv6_route_goes_straight_to_ipv4(self):
        with mock.patch.object(d, "has_ipv6_route", return_value=False):
            output = io.StringIO()
            with redirect_stdout(output):
                response = d.http_request("GET", f"http://broken.test:{self.port}/", headers={"Connection": "close"})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(self.attempts, ["127.0.0.1"])
        self.assertEqual(output.getvalue(), "")


class QuietHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    unittest.main()
