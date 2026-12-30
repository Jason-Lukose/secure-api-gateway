"""The client for one company's API behind the gateway."""

from __future__ import annotations

import http.client
import json as _json
import math
import random
import re
import ssl
import time
import uuid
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from email.utils import parsedate_to_datetime
from typing import Any, cast
from urllib.parse import quote, urlencode, urlsplit

from . import _transport
from .errors import (
    GatewayConnectionError,
    GatewayError,
    GatewayTimeoutError,
    error_class,
)
from .models import (
    Delivery,
    DeliveryWithAttempts,
    Endpoint,
    EndpointWithSecret,
    Page,
    PublishedEvent,
    parse_page,
)

__version__ = "1.0.0"

_API = "/_gateway/v1"
_LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}
_SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
_RETRY_STATUS = {429, 502, 503, 504}
_BACKOFF_BASE = 0.5
_BACKOFF_CAP = 8.0
_MAX_RETRY_AFTER = 30.0
_TOKEN = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+")  # RFC 9110 method or header name
_VISIBLE = re.compile(r"[!-~]+")  # printable ASCII, no spaces
_HEADER_VALUE = re.compile(r"[\t -~\x80-\xff]*")  # no CR, LF, NUL or other controls
# The client sets these itself. A second credential is refused by the gateway.
_RESERVED = {
    "authorization",
    "connection",
    "content-length",
    "host",
    "idempotency-key",
    "transfer-encoding",
    "x-api-key",
}

Query = Mapping[str, object]


@dataclass(frozen=True)
class Response:
    status: int
    headers: http.client.HTTPMessage  # case-insensitive; get_all() for repeats
    data: Any  # parsed JSON, bytes for other content types, None if empty
    request_id: str | None


class GatewayClient:
    """Safe to share between threads: each request opens its own connection and
    changes nothing on the client. An `access_token` callable must be
    thread-safe too.
    """

    def __init__(
        self,
        base_url: str,
        *,
        api_key: str | None = None,
        access_token: str | Callable[[], str] | None = None,
        timeout: float = 10.0,
        max_retries: int = 2,
        host_header: str | None = None,
        max_response_bytes: int = 10 * 1024 * 1024,
    ) -> None:
        if not _VISIBLE.fullmatch(base_url):
            raise ValueError("base_url must not hold spaces or control characters")
        url = urlsplit(base_url)
        # Never echo base_url: someone may have put a password in it.
        if url.scheme not in ("http", "https") or not url.hostname:
            raise ValueError("base_url must be an https:// URL")
        if url.username is not None or url.password is not None:
            raise ValueError("base_url must not hold a user name or password")
        if url.path not in ("", "/") or "?" in base_url or "#" in base_url:
            raise ValueError("base_url must be only a scheme, host and port")
        local = url.hostname in _LOCAL_HOSTS
        if url.scheme == "http" and not local:
            raise ValueError("http is allowed only for localhost, 127.0.0.1 and ::1")
        if host_header is not None:
            if not local:
                raise ValueError("host_header is only for a local base_url")
            if not _VISIBLE.fullmatch(host_header):
                raise ValueError("host_header is not a host name")
        if (api_key is None) == (access_token is None):
            raise ValueError("give exactly one of api_key and access_token")
        if api_key is not None:
            _check_credential(api_key)
        if isinstance(access_token, str):
            _check_credential(access_token)
        _check_timeout(timeout)
        if max_retries < 0 or max_response_bytes < 0:
            raise ValueError("max_retries and max_response_bytes must not be negative")

        tls = ssl.create_default_context() if url.scheme == "https" else None
        port = url.port if url.port is not None else (443 if tls else 80)
        self._target = _transport.Target(url.hostname, port, tls)
        self._origin = f"{url.scheme}://{url.netloc}"
        self._host = host_header or url.netloc
        self._api_key = api_key
        self._access_token = access_token
        self._timeout = timeout
        self._max_retries = max_retries
        self._max_bytes = max_response_bytes
        self._closed = False
        self._sleep: Callable[[float], None] = time.sleep

        self.webhook_endpoints = WebhookEndpoints(self)
        self.deliveries = Deliveries(self)
        self.events = Events(self)

    def __repr__(self) -> str:
        kind = "api_key" if self._api_key is not None else "access_token"
        return f"GatewayClient(base_url={self._origin!r}, {kind}=***)"

    def __enter__(self) -> GatewayClient:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def close(self) -> None:
        """Refuse further requests. No connections are kept open between them."""
        self._closed = True

    def request(
        self,
        method: str,
        path: str,
        *,
        query: Query | None = None,
        json: object = None,
        headers: Mapping[str, str] | None = None,
        idempotency_key: str | None = None,
        timeout: float | None = None,
        _deleting: bool = False,  # for webhook_endpoints.delete
    ) -> Response:
        """Call the company's API. `path` is already percent-encoded.

        GET, HEAD, OPTIONS, and anything with an `idempotency_key` are retried.
        Only pass a key if the API really ignores repeats of it.
        """
        if self._closed:
            raise RuntimeError("the client is closed")
        method = method.upper()
        if not _TOKEN.fullmatch(method) or method == "CONNECT":
            raise ValueError("invalid method")
        if (
            not path.startswith("/")
            or path.startswith("//")
            or not _VISIBLE.fullmatch(path)
            or "?" in path
            or "#" in path
        ):
            raise ValueError(
                "path must start with one '/', be percent-encoded, and have no '?' or '#'"
            )
        if query:
            pairs = {
                k: ("true" if v else "false") if isinstance(v, bool) else v
                for k, v in query.items()
                if v is not None
            }
            if pairs:
                path = f"{path}?{urlencode(pairs, doseq=True)}"

        sent = {"Host": self._host, "User-Agent": f"gateway-sdk-python/{__version__}"}
        body: bytes | None = None
        if json is not None:
            body = _json.dumps(json, allow_nan=False).encode()
            sent["Content-Type"] = "application/json"
        for name, value in (headers or {}).items():
            if not _TOKEN.fullmatch(name) or not _HEADER_VALUE.fullmatch(value):
                raise ValueError("invalid header name or value")
            if name.lower() in _RESERVED:
                raise ValueError(f"the client sets the {name} header itself")
            for old in [k for k in sent if k.lower() == name.lower()]:
                del sent[old]
            sent[name] = value
        if idempotency_key is not None:
            if len(idempotency_key) > 255 or not _VISIBLE.fullmatch(idempotency_key):
                raise ValueError("idempotency_key: 1 to 255 printable ASCII, no spaces")
            sent["Idempotency-Key"] = idempotency_key
        if timeout is None:
            timeout = self._timeout
        _check_timeout(timeout)

        safe = _deleting or method in _SAFE_METHODS or idempotency_key is not None
        retries = self._max_retries if safe else 0
        attempt = 0
        may_have_run = False  # a 429 is refused before anything happens
        while True:
            credential, auth = self._credential()
            try:
                raw = _transport.send(
                    self._target,
                    method,
                    path,
                    sent | auth,
                    body,
                    timeout,
                    self._max_bytes,
                )
                return _result(raw, credential)
            except (GatewayConnectionError, GatewayTimeoutError) as exc:
                # A bad certificate will not get better by asking again.
                if attempt >= retries or exc.code == "tls_error":
                    raise
                wait = None
                may_have_run = True
            except GatewayError as exc:
                if _deleting and may_have_run and exc.status == 404 and exc.code == "not_found":
                    # An earlier attempt deleted it and its answer was lost.
                    return Response(204, http.client.HTTPMessage(), None, exc.request_id)
                wait = exc.retry_after
                if attempt >= retries or exc.status not in _RETRY_STATUS:
                    raise
                if wait is not None and wait > _MAX_RETRY_AFTER:
                    raise  # too long to block; the caller sees retry_after
                may_have_run = may_have_run or exc.status != 429
            backoff = random.uniform(  # noqa: S311  (jitter, not security)
                0, min(_BACKOFF_CAP, _BACKOFF_BASE * 2 ** min(attempt, 16))
            )
            self._sleep(max(backoff, wait or 0.0))
            attempt += 1

    def _credential(self) -> tuple[str, dict[str, str]]:
        if self._api_key is not None:
            return self._api_key, {"X-API-Key": self._api_key}
        token = self._access_token
        if callable(token):
            token = token()
            _check_credential(token)
        bearer = cast(str, token)  # the constructor requires one of the two
        return bearer, {"Authorization": f"Bearer {bearer}"}


def _check_credential(value: object) -> None:
    # The message must not include the value.
    if not isinstance(value, str) or not _VISIBLE.fullmatch(value):
        raise ValueError("the API key or token must be printable ASCII without spaces")


def _check_timeout(value: float) -> None:
    if not (value > 0 and math.isfinite(value)):
        raise ValueError("timeout must be a positive number of seconds")


def _retry_after(value: str | None) -> float | None:
    if value is None:
        return None
    value = value.strip()
    if re.fullmatch(r"[0-9]{1,9}", value):
        return float(value)
    try:
        return max(parsedate_to_datetime(value).timestamp() - time.time(), 0.0)
    except (ValueError, TypeError, OverflowError):
        return None


def _result(raw: _transport.RawResponse, credential: str) -> Response:
    status = raw.status
    request_id = raw.headers.get("X-Request-Id")
    if request_id is not None:
        request_id = request_id.replace(credential, "***")
    content_type = raw.headers.get_content_type()
    is_json = content_type == "application/json" or content_type.endswith("+json")

    if 200 <= status < 300:
        data: Any = None
        if raw.body and is_json:
            try:
                data = _json.loads(raw.body)
            except (ValueError, RecursionError):
                raise GatewayError(
                    "the response is not valid JSON",
                    status=status,
                    code="invalid_response",
                    request_id=request_id,
                ) from None
        elif raw.body:
            data = raw.body
        return Response(status, raw.headers, data, request_id)

    try:
        parsed = _redact(_json.loads(raw.body), credential)
    except (ValueError, RecursionError):  # a proxy's HTML page, say
        parsed = _redact(raw.body.decode(errors="replace"), credential) if raw.body else None

    if 300 <= status < 400:
        # Following it could send the credential to another host.
        raise GatewayError(
            "the server answered with a redirect, which is not followed",
            status=status,
            code="unexpected_redirect",
            request_id=request_id,
            data=parsed,
        )

    code, message = "http_error", f"HTTP {status}"
    try:
        body: Any = parsed
        code, message = str(body["error"]["code"]), str(body["error"]["message"])
        if request_id is None and isinstance(body.get("request_id"), str):
            request_id = body["request_id"]
    except (KeyError, TypeError, AttributeError):
        pass  # not the gateway's error shape
    raise error_class(status)(
        message,
        status=status,
        code=code,
        request_id=request_id,
        retry_after=_retry_after(raw.headers.get("Retry-After")),
        data=parsed,
    )


def _redact(value: object, credential: str) -> object:
    """A server could echo the credential back, so remove it everywhere."""
    if isinstance(value, str):
        return value.replace(credential, "***")
    if isinstance(value, list):
        return [_redact(item, credential) for item in value]
    if isinstance(value, dict):
        return {_redact(k, credential): _redact(v, credential) for k, v in value.items()}
    return value


def _segment(value: str) -> str:
    """One ID as a path segment. It must not be able to reach another path."""
    if value in ("", ".", ".."):
        raise ValueError("invalid ID")
    return quote(value, safe="")


def _all_pages[T](fetch: Callable[[str | None], Page[T]]) -> Iterator[T]:
    cursor: str | None = None
    while True:
        page = fetch(cursor)
        yield from page.data
        if page.next_cursor is None:
            return
        if page.next_cursor == cursor:
            raise GatewayError("the server repeated a cursor", code="invalid_response")
        cursor = page.next_cursor


class WebhookEndpoints:
    """Needs an API key with the scope `gateway:webhooks`."""

    def __init__(self, client: GatewayClient) -> None:
        self._client = client

    def create(self, url: str, event_types: Sequence[str] | None = None) -> EndpointWithSecret:
        """Not retried. `secret` in the result is shown only this once."""
        body: dict[str, object] = {"url": url}
        if event_types is not None:
            body["event_types"] = [*event_types]
        response = self._client.request("POST", f"{_API}/webhook-endpoints", json=body)
        return EndpointWithSecret.parse(response.data)

    def get(self, endpoint_id: str) -> Endpoint:
        return Endpoint.parse(self._client.request("GET", self._path(endpoint_id)).data)

    def list(self, *, limit: int | None = None, cursor: str | None = None) -> Page[Endpoint]:
        response = self._client.request(
            "GET", f"{_API}/webhook-endpoints", query={"limit": limit, "cursor": cursor}
        )
        return parse_page(response.data, Endpoint.parse)

    def iterate(self, *, limit: int | None = None) -> Iterator[Endpoint]:
        """Every endpoint, fetching pages of `limit` as needed."""
        return _all_pages(lambda cursor: self.list(limit=limit, cursor=cursor))

    def delete(self, endpoint_id: str) -> None:
        """Retried. A repeat of a delete that worked answers 404, so `not_found`
        counts as success if an earlier attempt may have run (anything but 429).
        """
        self._client.request("DELETE", self._path(endpoint_id), _deleting=True)

    def enable(self, endpoint_id: str) -> Endpoint:
        response = self._client.request("POST", f"{self._path(endpoint_id)}/enable")
        return Endpoint.parse(response.data)

    def disable(self, endpoint_id: str) -> Endpoint:
        response = self._client.request("POST", f"{self._path(endpoint_id)}/disable")
        return Endpoint.parse(response.data)

    def rotate_secret(
        self, endpoint_id: str, *, old_secret_expires_in: int | None = None
    ) -> EndpointWithSecret:
        """Not retried. Pass 0 if a secret leaked."""
        body = None
        if old_secret_expires_in is not None:
            body = {"old_secret_expires_in": old_secret_expires_in}
        response = self._client.request(
            "POST", f"{self._path(endpoint_id)}/rotate-secret", json=body
        )
        return EndpointWithSecret.parse(response.data)

    @staticmethod
    def _path(endpoint_id: str) -> str:
        return f"{_API}/webhook-endpoints/{_segment(endpoint_id)}"


class Deliveries:
    """Needs an API key with the scope `gateway:webhooks`."""

    def __init__(self, client: GatewayClient) -> None:
        self._client = client

    def list(
        self,
        *,
        limit: int | None = None,
        cursor: str | None = None,
        endpoint_id: str | None = None,
        event_id: str | None = None,
        state: str | None = None,
    ) -> Page[Delivery]:
        response = self._client.request(
            "GET",
            f"{_API}/deliveries",
            query={
                "limit": limit,
                "cursor": cursor,
                "endpoint_id": endpoint_id,
                "event_id": event_id,
                "state": state,
            },
        )
        return parse_page(response.data, Delivery.parse)

    def iterate(
        self,
        *,
        limit: int | None = None,
        endpoint_id: str | None = None,
        event_id: str | None = None,
        state: str | None = None,
    ) -> Iterator[Delivery]:
        return _all_pages(
            lambda cursor: self.list(
                limit=limit,
                cursor=cursor,
                endpoint_id=endpoint_id,
                event_id=event_id,
                state=state,
            )
        )

    def get(self, delivery_id: str) -> DeliveryWithAttempts:
        response = self._client.request("GET", f"{_API}/deliveries/{_segment(delivery_id)}")
        return DeliveryWithAttempts.parse(response.data)

    def replay(self, delivery_id: str) -> Delivery:
        """Not retried."""
        response = self._client.request("POST", f"{_API}/deliveries/{_segment(delivery_id)}/replay")
        return Delivery.parse(response.data)


class Events:
    """Needs an API key with the scope `gateway:events`."""

    def __init__(self, client: GatewayClient) -> None:
        self._client = client

    def publish(
        self,
        client_id: str,
        type: str,
        data: Mapping[str, object],
        idempotency_key: str | None = None,
    ) -> PublishedEvent:
        """Retries reuse one key, so the event is stored once.

        To retry safely after your own program restarts, pass your own key.
        """
        response = self._client.request(
            "POST",
            f"{_API}/events",
            json={"client_id": client_id, "type": type, "data": dict(data)},
            idempotency_key=str(uuid.uuid4()) if idempotency_key is None else idempotency_key,
        )
        return PublishedEvent.parse(response.data)
