"""Shared by the tests: finds the package in ../src and runs a fake server."""

from __future__ import annotations

import contextlib
import json
import socket
import sys
import threading
import unittest
from collections.abc import Callable
from dataclasses import dataclass
from email.message import Message
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gateway_sdk import GatewayClient

API_KEY = "gk_synthetic_test_key_0123456789"


@dataclass
class Seen:
    method: str
    path: str
    headers: Message[str, str]
    body: bytes

    def json(self) -> Any:
        return json.loads(self.body)


@dataclass
class Reply:
    status: int = 200
    body: object = None  # bytes are sent as they are, anything else as JSON
    headers: tuple[tuple[str, str], ...] = ()


class FakeServer:
    """Answers with the queued replies in order and records every request."""

    def __init__(self) -> None:
        self.requests: list[Seen] = []
        self.replies: list[Reply] = []
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def handle_one(self) -> None:
                length = int(self.headers.get("Content-Length", 0))
                fake.requests.append(
                    Seen(self.command, self.path, self.headers, self.rfile.read(length))
                )
                reply = fake.replies.pop(0) if fake.replies else Reply(599)
                body = reply.body
                content_type = None
                if body is None:
                    body = b""
                elif not isinstance(body, bytes):
                    body = json.dumps(body).encode()
                    content_type = "application/json"
                self.send_response(reply.status)
                if content_type:
                    self.send_header("Content-Type", content_type)
                for name, value in reply.headers:
                    self.send_header(name, value)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(body)

            do_GET = do_POST = do_DELETE = do_PUT = do_HEAD = do_OPTIONS = handle_one

            def log_message(self, format: str, *args: object) -> None:
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.thread = threading.Thread(target=self.server.serve_forever, args=(0.01,))
        self.thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()


class RawServer:
    """Hands each accepted socket to `serve`, for answers http.server cannot give."""

    def __init__(self, serve: Callable[[socket.socket, threading.Event], None]) -> None:
        self.stop = threading.Event()
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.listener.settimeout(0.02)
        self.port = self.listener.getsockname()[1]
        self.url = f"http://127.0.0.1:{self.port}"
        self.accepted = 0
        self.serve = serve
        self.thread = threading.Thread(target=self.run)
        self.thread.start()

    def run(self) -> None:
        while not self.stop.is_set():
            try:
                connection, _ = self.listener.accept()
            except TimeoutError:
                continue
            self.accepted += 1
            with connection:
                connection.settimeout(5)
                with contextlib.suppress(OSError):  # the client hung up, which is often the point
                    self.serve(connection, self.stop)

    def close(self) -> None:
        self.stop.set()
        self.thread.join()
        self.listener.close()


class ServerTest(unittest.TestCase):
    def setUp(self) -> None:
        self.server = FakeServer()
        self.addCleanup(self.server.close)

    def client(self, **options: Any) -> GatewayClient:
        options.setdefault("api_key", API_KEY)
        if "access_token" in options:
            del options["api_key"]
        client = GatewayClient(self.server.url, **options)
        self.sleeps: list[float] = []
        client._sleep = self.sleeps.append
        return client

    def reply(self, *replies: Reply) -> None:
        self.server.replies.extend(replies)


def error(status: int, code: str, message: str = "no", **headers: str) -> Reply:
    body = {"error": {"code": code, "message": message}, "request_id": "req_body"}
    return Reply(status, body, tuple((k.replace("_", "-"), v) for k, v in headers.items()))


ENDPOINT: dict[str, Any] = {
    "id": "ep_1",
    "url": "https://hooks.partner.example/in",
    "event_types": ["order.shipped"],
    "enabled": True,
    "disabled_reason": None,
    "failing_since": None,
    "created_at": "2026-01-01T00:00:00Z",
    "secrets": [{"id": "sec_1", "created_at": "2026-01-01T00:00:00Z", "expires_at": None}],
}
DELIVERY: dict[str, Any] = {
    "id": "dlv_1",
    "event_id": "evt_1",
    "event_type": "order.shipped",
    "endpoint_id": "ep_1",
    "state": "failed",
    "attempt_count": 1,
    "next_attempt_at": None,
    "created_at": "2026-01-01T00:00:00Z",
}
PUBLISHED: dict[str, Any] = {
    "id": "evt_1",
    "type": "order.shipped",
    "client_id": "partner",
    "created_at": "2026-01-01T00:00:00Z",
    "deliveries": 1,
}
