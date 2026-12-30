import dataclasses
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import traceback
import unittest
from pathlib import Path
from unittest import mock

import support  # noqa: F401  (puts ../src on the path)
from gateway_sdk import (
    AuthenticationError,
    ConflictError,
    GatewayClient,
    GatewayConnectionError,
    GatewayError,
    GatewayTimeoutError,
    InvalidRequestError,
    NotFoundError,
    PermissionDeniedError,
    RateLimitError,
    ServerError,
)
from support import (
    API_KEY,
    DELIVERY,
    ENDPOINT,
    PUBLISHED,
    FakeServer,
    RawServer,
    Reply,
    ServerTest,
    error,
)


class ConstructorTest(unittest.TestCase):
    def test_https_required_except_on_this_machine(self) -> None:
        for url in (
            "http://api.acme.example",
            "http://127.0.0.1.evil.example",
            "http://localhost@evil.example",
            "ftp://localhost",
            "api.acme.example",
            "https://user:pw@api.acme.example",
            "https://api.acme.example/base",
            "https://api.acme.example?x=1",
            "https://api.acme.example\r\nX: y",
        ):
            with self.subTest(url=url), self.assertRaises(ValueError):
                GatewayClient(url, api_key=API_KEY)
        for url in ("http://localhost:8080", "http://127.0.0.1", "http://[::1]:1"):
            GatewayClient(url, api_key=API_KEY)

    def test_tls_verification_is_on(self) -> None:
        context = GatewayClient("https://api.acme.example", api_key=API_KEY)._target.tls
        assert context is not None
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(context.check_hostname)

    def test_bad_options(self) -> None:
        url = "http://localhost"
        with self.assertRaises(ValueError):
            GatewayClient(url)
        with self.assertRaises(ValueError):
            GatewayClient(url, api_key="a", access_token="b")
        with self.assertRaises(ValueError):
            GatewayClient("https://api.acme.example", api_key="a", host_header="x.test")
        with self.assertRaises(ValueError):
            GatewayClient(url, api_key="a", host_header="x\r\nY: z")
        for timeout in (0, -1, float("inf"), float("nan")):
            with self.assertRaises(ValueError):
                GatewayClient(url, api_key="a", timeout=timeout)

    def test_the_key_is_never_shown(self) -> None:
        client = GatewayClient("http://localhost", api_key=API_KEY)
        token = GatewayClient("http://localhost", access_token=API_KEY)
        self.assertNotIn(API_KEY, repr(client) + str(client) + repr(token))
        bad = API_KEY + "\r\nX: y"
        with self.assertRaises(ValueError) as caught:
            GatewayClient("http://localhost", api_key=bad)
        self.assertNotIn(API_KEY, "".join(traceback.format_exception(caught.exception)))


class RequestTest(ServerTest):
    def test_sends_one_credential_and_host(self) -> None:
        self.reply(Reply(200, {"ok": True}, (("X-Request-Id", "req_1"),)), Reply(204))
        response = self.client(host_header="api.acme.test").request(
            "get", "/orders", query={"a": "x y&z", "n": None, "b": True}
        )
        self.assertEqual((response.status, response.data), (200, {"ok": True}))
        self.assertEqual(response.request_id, "req_1")
        self.assertEqual(response.headers["content-type"], "application/json")
        seen = self.server.requests[0]
        self.assertEqual(seen.path, "/orders?a=x+y%26z&b=true")
        self.assertEqual(seen.headers.get_all("Host"), ["api.acme.test"])
        self.assertEqual(seen.headers["X-API-Key"], API_KEY)
        self.assertNotIn("Authorization", seen.headers)

        tokens = iter(["first.token.x"])
        self.client(access_token=lambda: next(tokens)).request("POST", "/orders", json=[1])
        seen = self.server.requests[1]
        self.assertEqual(seen.headers["Authorization"], "Bearer first.token.x")
        self.assertNotIn("X-API-Key", seen.headers)
        self.assertEqual((seen.json(), seen.headers["Content-Type"]), ([1], "application/json"))

    def test_nothing_can_change_the_host_or_add_headers(self) -> None:
        client = self.client()
        for path in (
            "orders",
            "@evil.example/",
            "http://evil.example/",
            "//evil.example/",
            "/a\r\nX: y",
            "/a b",
            "/a?b",
            "/a#b",
        ):
            with self.subTest(path=path), self.assertRaises(ValueError):
                client.request("GET", path)
        for headers in (
            {"X-A": "b\r\nX-Evil: 1"},
            {"X-A\r\nX-Evil": "1"},
            {"Host": "evil.example"},
            {"authorization": "Bearer x"},
            {"X-API-Key": "x"},
            {"Idempotency-Key": "x"},
        ):
            with self.subTest(headers=headers), self.assertRaises(ValueError):
                client.request("GET", "/a", headers=headers)
        with self.assertRaises(ValueError):
            client.request("GET\r\nX: y", "/a")
        with self.assertRaises(ValueError):
            client.request("POST", "/a", idempotency_key="a\r\nX: y")
        with self.assertRaises(ValueError):
            client.webhook_endpoints.get("..")
        self.assertEqual(self.server.requests, [])

    def test_closed_client_refuses(self) -> None:
        with self.client() as client:
            pass
        with self.assertRaises(RuntimeError):
            client.request("GET", "/a")

    def test_error_mapping(self) -> None:
        cases = {
            400: InvalidRequestError,
            401: AuthenticationError,
            403: PermissionDeniedError,
            404: NotFoundError,
            409: ConflictError,
            413: GatewayError,
            429: RateLimitError,
            500: ServerError,
            503: ServerError,
        }
        client = self.client(max_retries=0)
        for status, kind in cases.items():
            self.reply(error(status, "some_code", "words", Retry_After="7"))
            with self.subTest(status=status), self.assertRaises(kind) as caught:
                client.request("GET", "/a")
            got = caught.exception
            self.assertIs(type(got), kind)
            self.assertEqual(
                (got.status, got.code, got.message, got.request_id, got.retry_after),
                (status, "some_code", "words", "req_body", 7.0),
            )

    def test_errors_carry_the_body_but_never_show_it(self) -> None:
        body = {"detail": "private-detail", "echo": [{API_KEY: f"x {API_KEY}"}]}
        client = self.client(max_retries=0)
        for status in (422, 304):
            self.reply(Reply(status, body if status == 422 else None))
            with self.assertRaises(GatewayError) as caught:
                client.request("GET", "/a")
            got = caught.exception
            if status == 304:
                self.assertEqual((got.code, got.data), ("unexpected_redirect", None))
                continue
            self.assertEqual(got.data, {"detail": "private-detail", "echo": [{"***": "x ***"}]})
            self.assertNotIn("private-detail", str(got) + repr(got) + got.message)

    def test_error_bodies_that_are_not_the_gateways(self) -> None:
        client = self.client(max_retries=0)
        for body in (b"<html>bad gateway</html>", b"", b"[1]", b'{"error":"x"}', b"\xff"):
            self.reply(Reply(502, body, (("X-Request-Id", "req_h"),)))
            with self.subTest(body=body), self.assertRaises(ServerError) as caught:
                client.request("GET", "/a")
            self.assertEqual(
                (caught.exception.code, caught.exception.request_id), ("http_error", "req_h")
            )

    def test_an_echoed_key_is_removed_from_errors(self) -> None:
        self.reply(error(401, API_KEY, f"bad key {API_KEY}", X_Request_Id=API_KEY))
        with self.assertRaises(AuthenticationError) as caught:
            self.client().request("GET", "/a")
        shown = "".join(traceback.format_exception(caught.exception))
        self.assertNotIn(API_KEY, shown + repr(caught.exception) + repr(vars(caught.exception)))

    def test_redirects_are_not_followed(self) -> None:
        other = FakeServer()
        self.addCleanup(other.close)
        for status in (301, 302, 303, 307, 308):
            self.reply(Reply(status, None, (("Location", other.url + "/steal"),)))
            with self.assertRaises(GatewayError) as caught:
                self.client().request("GET", "/a")
            self.assertEqual(caught.exception.code, "unexpected_redirect")
        self.assertEqual(other.requests, [])
        self.assertEqual(len(self.server.requests), 5)

    def test_response_size_is_capped(self) -> None:
        self.reply(Reply(200, b"x" * 101), Reply(200, b"x" * 100))
        client = self.client(max_response_bytes=100)
        with self.assertRaises(GatewayError) as caught:
            client.request("GET", "/a")
        self.assertEqual(caught.exception.code, "response_too_large")
        self.assertEqual(client.request("GET", "/a").data, b"x" * 100)

    def test_non_json_error_bodies_are_kept_as_masked_text(self) -> None:
        self.reply(Reply(502, f"<p>{API_KEY}</p>".encode() + b"\xff"), Reply(502))
        for expected in ("<p>***</p>\ufffd", None):
            with self.assertRaises(ServerError) as caught:
                self.client(max_retries=0).request("GET", "/a")
            self.assertEqual(caught.exception.data, expected)
            self.assertNotIn("<p>", str(caught.exception) + repr(caught.exception))

    def test_invalid_json_and_wrong_shape(self) -> None:
        self.reply(
            Reply(200, b"{", (("Content-Type", "application/json"),)),
            Reply(200, {**ENDPOINT, "enabled": "yes"}),
        )
        for _ in range(2):
            with self.assertRaises(GatewayError) as caught:
                self.client().webhook_endpoints.get("ep_1")
            self.assertEqual(caught.exception.code, "invalid_response")


class RetryTest(ServerTest):
    def attempts(self, method: str, **options: object) -> int:
        self.server.requests.clear()
        self.server.replies = [error(503, "temporarily_unavailable") for _ in range(9)]
        with self.assertRaises(ServerError):
            self.client().request(method, "/a", **options)  # type: ignore[arg-type]
        return len(self.server.requests)

    def test_only_safe_requests_are_repeated(self) -> None:
        for method in ("GET", "HEAD", "OPTIONS"):
            self.assertEqual(self.attempts(method), 3, method)
        for method in ("POST", "PUT", "DELETE"):
            self.assertEqual(self.attempts(method), 1, method)
        self.assertEqual(self.attempts("POST", idempotency_key="k1"), 3)
        self.assertEqual({r.headers["Idempotency-Key"] for r in self.server.requests}, {"k1"})

    def test_only_these_statuses_are_retried(self) -> None:
        for status, count in ((429, 3), (502, 3), (503, 3), (504, 3), (500, 1), (408, 1)):
            self.server.requests.clear()
            self.server.replies = [error(status, "c") for _ in range(3)]
            with self.assertRaises(GatewayError):
                self.client().request("GET", "/a")
            self.assertEqual(len(self.server.requests), count, status)

    def test_backoff_has_full_jitter(self) -> None:
        with mock.patch("random.uniform", side_effect=lambda low, high: high) as uniform:
            self.server.replies = [error(503, "c") for _ in range(7)]
            with self.assertRaises(ServerError):
                self.client(max_retries=6).request("GET", "/a")
        self.assertEqual(self.sleeps, [0.5, 1.0, 2.0, 4.0, 8.0, 8.0])
        self.assertEqual({c.args[0] for c in uniform.call_args_list}, {0})

    def test_retry_after(self) -> None:
        self.reply(error(429, "rate_limited", Retry_After="30"), Reply(200, {}))
        self.client().request("GET", "/a")
        self.assertEqual(self.sleeps, [30.0])
        # Longer than the cap: give up at once and tell the caller.
        self.server.requests.clear()
        self.reply(error(429, "rate_limited", Retry_After="31"))
        with self.assertRaises(RateLimitError) as caught:
            self.client().request("GET", "/a")
        self.assertEqual((caught.exception.retry_after, self.sleeps), (31.0, []))
        self.assertEqual(len(self.server.requests), 1)

    def test_publish_keeps_one_key_across_retries(self) -> None:
        self.reply(error(503, "c"), error(429, "c"), Reply(202, PUBLISHED))
        event = self.client().events.publish("partner", "order.shipped", {"n": 1})
        self.assertEqual((event.id, event.deliveries), ("evt_1", 1))
        keys = [r.headers["Idempotency-Key"] for r in self.server.requests]
        self.assertEqual(len(keys), 3)
        self.assertEqual(len(set(keys)), 1)
        self.assertEqual(len(keys[0]), 36)
        self.assertEqual(
            self.server.requests[0].json(),
            {"client_id": "partner", "type": "order.shipped", "data": {"n": 1}},
        )
        self.reply(Reply(202, PUBLISHED), Reply(202, PUBLISHED))
        self.client().events.publish("partner", "order.shipped", {})
        self.client().events.publish("partner", "order.shipped", {}, "mine")
        self.assertNotEqual(self.server.requests[3].headers["Idempotency-Key"], keys[0])
        self.assertEqual(self.server.requests[4].headers["Idempotency-Key"], "mine")

    def test_connection_errors(self) -> None:
        server = RawServer(lambda connection, stop: None)  # hangs up at once
        self.addCleanup(server.close)
        for method, count in (("GET", 3), ("POST", 1)):
            server.accepted = 0
            client = GatewayClient(server.url, api_key=API_KEY)
            client._sleep = lambda seconds: None
            with self.assertRaises(GatewayConnectionError) as caught:
                client.request(method, "/a")
            self.assertIsNone(caught.exception.status)
            self.assertEqual(server.accepted, count)

    def test_nothing_listening(self) -> None:
        with socket.create_server(("127.0.0.1", 0)) as listener:
            port = listener.getsockname()[1]
        with self.assertRaises(GatewayConnectionError):
            GatewayClient(f"http://127.0.0.1:{port}", api_key="k", max_retries=0).request(
                "GET", "/a"
            )

    def test_a_cut_off_body_is_not_success(self) -> None:
        def serve(connection: socket.socket, stop: threading.Event) -> None:
            connection.recv(65536)
            connection.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nhalf")

        server = RawServer(serve)
        self.addCleanup(server.close)
        with self.assertRaises(GatewayConnectionError):
            GatewayClient(server.url, api_key="k", max_retries=0).request("GET", "/a")


class BodyLimitTest(unittest.TestCase):
    def test_size_cap_without_a_declared_length(self) -> None:
        for framing, payload in (
            (b"Connection: close", b"x" * 101),
            (b"Transfer-Encoding: chunked", b"65\r\n" + b"x" * 101 + b"\r\n0\r\n\r\n"),
        ):
            answer = b"HTTP/1.1 200 OK\r\n" + framing + b"\r\n\r\n" + payload

            def serve(
                connection: socket.socket, stop: threading.Event, answer: bytes = answer
            ) -> None:
                connection.recv(65536)
                connection.sendall(answer)

            server = RawServer(serve)
            self.addCleanup(server.close)
            client = GatewayClient(server.url, api_key="k", max_retries=0, max_response_bytes=100)
            with self.subTest(framing=framing), self.assertRaises(GatewayError) as caught:
                client.request("GET", "/a")
            self.assertEqual(caught.exception.code, "response_too_large")

    def test_an_early_413_wins_over_the_broken_pipe(self) -> None:
        body = b'{"error":{"code":"body_too_large","message":"too big"},"request_id":"r"}'

        def serve(connection: socket.socket, stop: threading.Event) -> None:
            connection.recv(1024)  # the start of the request, not the large body
            head = f"HTTP/1.1 413 Too Large\r\nContent-Length: {len(body)}\r\n\r\n"
            connection.sendall(head.encode() + body)
            # As Go does: end our side, pause, then close with data still unread.
            connection.shutdown(socket.SHUT_WR)
            stop.wait(0.05)

        server = RawServer(serve)
        self.addCleanup(server.close)
        client = GatewayClient(server.url, api_key="k")
        for _ in range(5):
            with self.assertRaises(GatewayError) as caught:
                client.request("POST", "/a", json="x" * 20_000_000)
            self.assertEqual(
                (caught.exception.status, caught.exception.code), (413, "body_too_large")
            )


def drip(prefix: bytes):  # type: ignore[no-untyped-def]
    """Send `prefix`, then one byte every 50 ms: no single read ever times out."""

    def serve(connection: socket.socket, stop: threading.Event) -> None:
        connection.recv(65536)
        connection.sendall(prefix)
        for _ in range(60):  # three seconds, then give up so a broken client fails
            if stop.wait(0.05):
                return
            connection.sendall(b"x")

    return serve


class TimeoutTest(unittest.TestCase):
    def check(self, prefix: bytes, **options: object) -> None:
        server = RawServer(drip(prefix))
        self.addCleanup(server.close)
        client = GatewayClient(server.url, api_key="k", max_retries=0)
        start = time.monotonic()
        with self.assertRaises(GatewayTimeoutError):
            client.request("GET", "/a", timeout=0.3)
        self.assertLess(time.monotonic() - start, 1.5)

    def test_dripping_headers(self) -> None:
        self.check(b"HTTP/1.1 200 OK\r\nX-Slow: ")

    def test_dripping_body_with_length(self) -> None:
        self.check(b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n")

    def test_dripping_body_that_ends_when_the_socket_closes(self) -> None:
        self.check(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n")

    def test_dripping_chunked_body(self) -> None:
        self.check(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1000\r\n")

    def test_slow_name_lookup(self) -> None:
        release = threading.Event()
        self.addCleanup(release.set)

        def slow(*args: object, **kwargs: object) -> list[object]:
            release.wait(3)
            return []

        start = time.monotonic()
        with mock.patch("socket.getaddrinfo", slow), self.assertRaises(GatewayTimeoutError):
            GatewayClient("http://localhost:1", api_key="k", max_retries=0, timeout=0.2).request(
                "GET", "/a"
            )
        self.assertLess(time.monotonic() - start, 1.5)

    def test_timeouts_are_retried(self) -> None:
        server = RawServer(drip(b"HTTP/1.1 200 OK\r\n"))
        self.addCleanup(server.close)
        client = GatewayClient(server.url, api_key="k", timeout=0.15)
        client._sleep = lambda seconds: None
        with self.assertRaises(GatewayTimeoutError):
            client.request("GET", "/a")
        self.assertEqual(server.accepted, 3)


@unittest.skipUnless(shutil.which("openssl"), "openssl is not installed")
class TLSTest(unittest.TestCase):
    """A throwaway certificate, made for each run and never committed."""

    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.cert = str(Path(directory.name) / "cert.pem")
        key = str(Path(directory.name) / "key.pem")
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
             "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
             "-keyout", key, "-out", self.cert],
            check=True,
            capture_output=True,
        )  # fmt: skip
        self.server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.server_context.load_cert_chain(self.cert, key)
        self.drip = False
        self.server = RawServer(self.serve)
        self.addCleanup(self.server.close)

    def serve(self, connection: socket.socket, stop: threading.Event) -> None:
        with self.server_context.wrap_socket(connection, server_side=True) as tls:
            if self.drip:
                drip(b"HTTP/1.1 200 OK\r\n")(tls, stop)
            else:
                tls.recv(65536)
                tls.sendall(b"HTTP/1.1 204 No Content\r\n\r\n")

    def client(self) -> GatewayClient:
        url = f"https://127.0.0.1:{self.server.port}"
        return GatewayClient(url, api_key="k", max_retries=2, timeout=0.5)

    def test_an_untrusted_certificate_is_refused_once(self) -> None:
        with self.assertRaises(GatewayConnectionError) as caught:
            self.client().request("GET", "/a")
        self.assertEqual(caught.exception.code, "tls_error")
        self.assertEqual(self.server.accepted, 1)

    def test_trusted_certificate_works_and_stays_time_bounded(self) -> None:
        client = self.client()
        assert client._target.tls is not None
        client._target.tls.load_verify_locations(self.cert)
        self.assertEqual(client.request("GET", "/a").status, 204)
        self.drip = True
        start = time.monotonic()
        with self.assertRaises(GatewayTimeoutError):
            client.request("POST", "/a")
        self.assertLess(time.monotonic() - start, 2)


class ResourceTest(ServerTest):
    def test_webhook_endpoints(self) -> None:
        secret = "whsec_c3ludGhldGlj"
        self.reply(
            Reply(201, {**ENDPOINT, "secret": secret, "added_later": 1}),
            Reply(200, ENDPOINT),
            Reply(200, ENDPOINT),
            Reply(200, {**ENDPOINT, "enabled": False, "disabled_reason": "by_owner"}),
            Reply(200, {**ENDPOINT, "secret": secret}),
            Reply(200, {**ENDPOINT, "secret": secret}),
            Reply(204),
        )
        endpoints = self.client().webhook_endpoints
        created = endpoints.create(ENDPOINT["url"], ["order.shipped"])
        self.assertEqual(created.secret, secret)
        self.assertNotIn(secret, repr(created) + str(created))
        self.assertEqual(created.secrets[0].id, "sec_1")
        with self.assertRaises(dataclasses.FrozenInstanceError):
            created.url = "x"  # type: ignore[misc]
        self.assertEqual(endpoints.get("a/b?c").id, "ep_1")
        self.assertTrue(endpoints.enable("ep_1").enabled)
        self.assertEqual(endpoints.disable("ep_1").disabled_reason, "by_owner")
        endpoints.rotate_secret("ep_1")
        endpoints.rotate_secret("ep_1", old_secret_expires_in=0)
        endpoints.delete("ep_1")
        base = "/_gateway/v1/webhook-endpoints"
        self.assertEqual(
            [(r.method, r.path) for r in self.server.requests],
            [
                ("POST", base),
                ("GET", base + "/a%2Fb%3Fc"),
                ("POST", base + "/ep_1/enable"),
                ("POST", base + "/ep_1/disable"),
                ("POST", base + "/ep_1/rotate-secret"),
                ("POST", base + "/ep_1/rotate-secret"),
                ("DELETE", base + "/ep_1"),
            ],
        )
        self.assertEqual(self.server.requests[4].body, b"")
        self.assertEqual(self.server.requests[5].json(), {"old_secret_expires_in": 0})

    def test_writes_are_sent_once(self) -> None:
        client = self.client()
        for call in (
            lambda: client.webhook_endpoints.create("https://a.example"),
            lambda: client.webhook_endpoints.enable("ep_1"),
            lambda: client.webhook_endpoints.disable("ep_1"),
            lambda: client.webhook_endpoints.rotate_secret("ep_1"),
            lambda: client.deliveries.replay("dlv_1"),
        ):
            self.server.requests.clear()
            self.server.replies = [error(503, "c"), error(503, "c")]
            with self.assertRaises(ServerError):
                call()
            self.assertEqual(len(self.server.requests), 1)

    def test_delete_is_retried_and_gone_on_a_retry_is_success(self) -> None:
        gone = error(404, "not_found")
        limited = error(429, "rate_limited")
        lost = error(503, "temporarily_unavailable")
        for replies in ([lost, gone], [limited, lost, gone], [lost, limited, gone]):
            self.server.requests.clear()
            self.reply(*replies)
            self.client().webhook_endpoints.delete("ep_1")
            self.assertEqual(len(self.server.requests), len(replies))
        # Nothing before this 404 can have deleted it.
        for replies in ([gone], [limited, gone], [lost, error(404, "no_route")]):
            self.reply(*replies)
            with self.assertRaises(NotFoundError):
                self.client().webhook_endpoints.delete("ep_1")
        self.assertEqual(self.server.replies, [])

    def test_delete_after_a_timeout_or_hang_up(self) -> None:
        calls: list[int] = []
        body = b'{"error":{"code":"not_found","message":"gone"}}'

        def serve(connection: socket.socket, stop: threading.Event) -> None:
            connection.recv(65536)
            calls.append(1)
            if len(calls) > 1:  # the first answer is lost
                head = f"HTTP/1.1 404 Not Found\r\nContent-Length: {len(body)}\r\n\r\n"
                connection.sendall(head.encode() + body)

        server = RawServer(serve)
        self.addCleanup(server.close)
        client = GatewayClient(server.url, api_key="k")
        client._sleep = lambda seconds: None
        client.webhook_endpoints.delete("ep_1")
        self.assertEqual(len(calls), 2)

    def test_delete_through_request_needs_a_key(self) -> None:
        for key, count in ((None, 1), ("k1", 3)):
            self.server.requests.clear()
            self.server.replies = [error(503, "c") for _ in range(3)]
            with self.assertRaises(ServerError):
                self.client().request("DELETE", "/a", idempotency_key=key)
            self.assertEqual(len(self.server.requests), count)

    def test_unknown_enum_values_are_accepted(self) -> None:
        attempt = {
            "number": 1,
            "replay": False,
            "started_at": "2026-01-01T00:00:00Z",
            "duration_ms": 1,
            "status_code": None,
            "result": "new_result",
        }
        self.reply(
            Reply(200, {**ENDPOINT, "disabled_reason": "new_reason"}),
            Reply(200, {**DELIVERY, "state": "new_state", "attempts": [attempt]}),
        )
        client = self.client()
        self.assertEqual(client.webhook_endpoints.get("ep_1").disabled_reason, "new_reason")
        delivery = client.deliveries.get("dlv_1")
        self.assertEqual((delivery.state, delivery.attempts[0].result), ("new_state", "new_result"))

    def test_pagination(self) -> None:
        def page(identifier: str, cursor: str | None) -> Reply:
            return Reply(200, {"data": [{**DELIVERY, "id": identifier}], "next_cursor": cursor})

        self.reply(page("d1", "c&1"), Reply(200, {"data": [], "next_cursor": "c2"}))
        self.reply(page("d3", None))
        found = self.client().deliveries.iterate(limit=1, state="failed")
        self.assertEqual([d.id for d in found], ["d1", "d3"])
        base = "/_gateway/v1/deliveries?limit=1"
        self.assertEqual(
            [r.path for r in self.server.requests],
            [
                base + "&state=failed",
                base + "&cursor=c%261&state=failed",
                base + "&cursor=c2&state=failed",
            ],
        )
        self.reply(Reply(200, {"data": [ENDPOINT], "next_cursor": None}))
        self.assertEqual(len(list(self.client().webhook_endpoints.iterate())), 1)

    def test_a_repeated_cursor_stops_the_loop(self) -> None:
        self.reply(*[Reply(200, {"data": [], "next_cursor": "same"}) for _ in range(3)])
        with self.assertRaises(GatewayError):
            list(self.client().deliveries.iterate())
        self.assertEqual(len(self.server.requests), 2)

    def test_delivery_get_and_replay(self) -> None:
        attempt = {
            "number": 1,
            "replay": False,
            "started_at": "2026-01-01T00:00:00Z",
            "duration_ms": None,
            "status_code": 500,
            "result": "bad_status",
        }
        self.reply(
            Reply(200, {**DELIVERY, "attempts": [attempt]}),
            Reply(202, {**DELIVERY, "state": "pending"}),
        )
        client = self.client()
        got = client.deliveries.get("dlv_1")
        self.assertEqual((got.attempts[0].status_code, got.attempts[0].duration_ms), (500, None))
        self.assertEqual(client.deliveries.replay("dlv_1").state, "pending")
        self.assertEqual(self.server.requests[1].path, "/_gateway/v1/deliveries/dlv_1/replay")
