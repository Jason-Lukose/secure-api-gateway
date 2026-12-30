"""Typed responses. Unknown fields are ignored; times are RFC 3339 strings."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from .errors import GatewayError


def _bad(name: str) -> GatewayError:
    return GatewayError(f"unexpected response: field {name!r}", code="invalid_response")


def _object(value: object, name: str = "body") -> dict[str, Any]:
    if not isinstance(value, dict):
        raise _bad(name)
    return value


def _get[T](data: dict[str, Any], name: str, kind: type[T]) -> T:
    value = data.get(name)
    # bool is a subclass of int, and is never meant as a number here.
    if not isinstance(value, kind) or (kind is int and isinstance(value, bool)):
        raise _bad(name)
    return value


def _nullable[T](data: dict[str, Any], name: str, kind: type[T]) -> T | None:
    if name not in data:
        raise _bad(name)
    return None if data[name] is None else _get(data, name, kind)


def _list[T](data: dict[str, Any], name: str, parse: Callable[[object], T]) -> tuple[T, ...]:
    return tuple(parse(item) for item in _get(data, name, list))


def _string(value: object) -> str:
    if not isinstance(value, str):
        raise _bad("list item")
    return value


@dataclass(frozen=True)
class Page[T]:
    data: tuple[T, ...]
    next_cursor: str | None


def parse_page[T](value: object, parse: Callable[[object], T]) -> Page[T]:
    data = _object(value)
    return Page(_list(data, "data", parse), _nullable(data, "next_cursor", str))


@dataclass(frozen=True)
class PublishedEvent:
    id: str
    type: str
    client_id: str
    created_at: str
    deliveries: int

    @classmethod
    def parse(cls, value: object) -> PublishedEvent:
        d = _object(value)
        return cls(
            id=_get(d, "id", str),
            type=_get(d, "type", str),
            client_id=_get(d, "client_id", str),
            created_at=_get(d, "created_at", str),
            deliveries=_get(d, "deliveries", int),
        )


@dataclass(frozen=True)
class EndpointSecret:
    """Describes a signing secret. The secret itself is not here."""

    id: str
    created_at: str
    expires_at: str | None

    @classmethod
    def parse(cls, value: object) -> EndpointSecret:
        d = _object(value, "secrets")
        return cls(
            id=_get(d, "id", str),
            created_at=_get(d, "created_at", str),
            expires_at=_nullable(d, "expires_at", str),
        )


def _endpoint_fields(d: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": _get(d, "id", str),
        "url": _get(d, "url", str),
        "event_types": _list(d, "event_types", _string),
        "enabled": _get(d, "enabled", bool),
        "disabled_reason": _nullable(d, "disabled_reason", str),
        "failing_since": _nullable(d, "failing_since", str),
        "created_at": _get(d, "created_at", str),
        "secrets": _list(d, "secrets", EndpointSecret.parse),
    }


@dataclass(frozen=True)
class Endpoint:
    id: str
    url: str
    event_types: tuple[str, ...]
    enabled: bool
    disabled_reason: str | None
    failing_since: str | None
    created_at: str
    secrets: tuple[EndpointSecret, ...]

    @classmethod
    def parse(cls, value: object) -> Endpoint:
        return cls(**_endpoint_fields(_object(value)))


@dataclass(frozen=True)
class EndpointWithSecret(Endpoint):
    secret: str = field(repr=False)  # shown once; keep it out of logs

    @classmethod
    def parse(cls, value: object) -> EndpointWithSecret:
        d = _object(value)
        return cls(**_endpoint_fields(d), secret=_get(d, "secret", str))


def _delivery_fields(d: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": _get(d, "id", str),
        "event_id": _get(d, "event_id", str),
        "event_type": _get(d, "event_type", str),
        "endpoint_id": _get(d, "endpoint_id", str),
        "state": _get(d, "state", str),
        "attempt_count": _get(d, "attempt_count", int),
        "next_attempt_at": _nullable(d, "next_attempt_at", str),
        "created_at": _get(d, "created_at", str),
    }


@dataclass(frozen=True)
class Delivery:
    id: str
    event_id: str
    event_type: str
    endpoint_id: str
    state: str
    attempt_count: int
    next_attempt_at: str | None
    created_at: str

    @classmethod
    def parse(cls, value: object) -> Delivery:
        return cls(**_delivery_fields(_object(value)))


@dataclass(frozen=True)
class Attempt:
    number: int
    replay: bool
    started_at: str
    duration_ms: int | None
    status_code: int | None
    result: str

    @classmethod
    def parse(cls, value: object) -> Attempt:
        d = _object(value, "attempts")
        return cls(
            number=_get(d, "number", int),
            replay=_get(d, "replay", bool),
            started_at=_get(d, "started_at", str),
            duration_ms=_nullable(d, "duration_ms", int),
            status_code=_nullable(d, "status_code", int),
            result=_get(d, "result", str),
        )


@dataclass(frozen=True)
class DeliveryWithAttempts(Delivery):
    attempts: tuple[Attempt, ...]

    @classmethod
    def parse(cls, value: object) -> DeliveryWithAttempts:
        d = _object(value)
        return cls(**_delivery_fields(d), attempts=_list(d, "attempts", Attempt.parse))


@dataclass(frozen=True)
class Event:
    """What your webhook endpoint receives."""

    id: str
    type: str
    created_at: str
    data: dict[str, Any]

    @classmethod
    def parse(cls, value: object) -> Event:
        d = _object(value)
        return cls(
            id=_get(d, "id", str),
            type=_get(d, "type", str),
            created_at=_get(d, "created_at", str),
            data=_get(d, "data", dict),
        )
