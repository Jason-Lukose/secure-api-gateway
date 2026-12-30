"""One HTTP attempt, bounded in time and size. No redirects, no proxies."""

from __future__ import annotations

import contextlib
import http.client
import socket
import ssl
import threading
import time
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from .errors import GatewayConnectionError, GatewayError, GatewayTimeoutError

_CHUNK = 64 * 1024


@dataclass(frozen=True)
class Target:
    host: str
    port: int
    tls: ssl.SSLContext | None


@dataclass(frozen=True)
class RawResponse:
    status: int
    headers: http.client.HTTPMessage
    body: bytes


def send(
    target: Target,
    method: str,
    path: str,
    headers: Mapping[str, str],
    body: bytes | None,
    timeout: float,
    max_bytes: int,
) -> RawResponse:
    """Send one request. `timeout` covers everything, from DNS to the last byte.

    A socket timeout only limits each read, so a server that sends one byte at a
    time could hold the caller for ever. A timer shuts the socket down instead.
    """
    deadline = time.monotonic() + timeout
    expired = threading.Event()
    conn = http.client.HTTPConnection(target.host, target.port)
    conn.auto_open = 0  # never reconnect behind our back
    guard: socket.socket | None = None
    timer: threading.Timer | None = None

    def expire() -> None:
        expired.set()
        if guard is not None:
            with contextlib.suppress(OSError):  # already closed, so nothing is blocked on it
                guard.shutdown(socket.SHUT_RDWR)

    try:
        sock = _connect(target, deadline)
        conn.sock = sock
        # TLS wrapping detaches `sock`; a duplicate still reaches the connection.
        guard = sock.dup()
        timer = threading.Timer(max(deadline - time.monotonic(), 0), expire)
        timer.daemon = True
        timer.start()
        if target.tls is not None:
            conn.sock = target.tls.wrap_socket(sock, server_hostname=target.host)
        try:
            conn.request(method, path, body=body, headers=dict(headers))
        except OSError as send_error:
            # A server may refuse early (413) and close while we are still
            # sending. Its answer says more than our broken pipe does.
            if expired.is_set() or isinstance(send_error, TimeoutError):
                raise
            try:
                response = conn.getresponse()
            except (OSError, http.client.HTTPException):
                raise send_error from None
        else:
            response = conn.getresponse()
        result = _read(response, max_bytes)
    except GatewayError:
        raise
    except (OSError, http.client.HTTPException, UnicodeError) as exc:
        if expired.is_set() or isinstance(exc, TimeoutError):
            raise _timed_out(timeout) from None
        code = "tls_error" if isinstance(exc, ssl.SSLCertVerificationError) else "connection_error"
        # Only the type: the text of some errors repeats what the server sent.
        raise GatewayConnectionError(f"request failed: {type(exc).__name__}", code=code) from None
    finally:
        if timer is not None:
            timer.cancel()
            timer.join()  # so `expire` cannot run on a closed or reused socket
        if guard is not None:
            guard.close()
        conn.close()
    # A shut-down socket can look like a normal end of the response.
    if expired.is_set():
        raise _timed_out(timeout)
    return result


def _timed_out(timeout: float) -> GatewayTimeoutError:
    return GatewayTimeoutError(f"attempt took longer than {timeout} s", code="timeout")


def _read(response: http.client.HTTPResponse, max_bytes: int) -> RawResponse:
    too_large = GatewayError(
        f"response is larger than {max_bytes} bytes",
        status=response.status,
        code="response_too_large",
        request_id=response.headers.get("X-Request-Id"),
    )
    if response.length is not None and response.length > max_bytes:
        raise too_large
    body = bytearray()
    while chunk := response.read(_CHUNK):
        body += chunk
        if len(body) > max_bytes:
            raise too_large
    if response.length:  # read(n) does not complain about a short body itself
        raise http.client.IncompleteRead(bytes(body), response.length)
    return RawResponse(response.status, response.headers, bytes(body))


def _connect(target: Target, deadline: float) -> socket.socket:
    last: OSError = TimeoutError()
    for family, kind, proto, _, address in _resolve(target, deadline):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError
        sock: socket.socket | None = None
        try:
            sock = socket.socket(family, kind, proto)
            sock.settimeout(remaining)
            sock.connect(address)
            return sock
        except OSError as exc:
            last = exc
            if sock is not None:
                sock.close()
    raise last


def _resolve(target: Target, deadline: float) -> list[Any]:
    """getaddrinfo has no timeout of its own, so wait for it from outside."""
    outcome: list[list[Any] | Exception] = []

    def look_up() -> None:
        try:
            outcome.append(socket.getaddrinfo(target.host, target.port, type=socket.SOCK_STREAM))
        except (OSError, UnicodeError) as exc:
            outcome.append(exc)

    thread = threading.Thread(target=look_up, daemon=True)
    thread.start()
    thread.join(max(deadline - time.monotonic(), 0))
    if not outcome:
        raise TimeoutError
    if isinstance(outcome[0], Exception):
        raise outcome[0]
    return outcome[0]
