"""Errors. None of them ever holds the API key or access token."""

from __future__ import annotations


class GatewayError(Exception):
    """Base class. `status` is None when no HTTP answer arrived.

    `data` is the body of an error answer: parsed JSON, otherwise text, or None
    if empty. It comes from the server and may hold anything, so it is never
    part of the message.
    """

    def __init__(
        self,
        message: str,
        *,
        status: int | None = None,
        code: str = "error",
        request_id: str | None = None,
        retry_after: float | None = None,
        data: object = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.status = status
        self.code = code
        self.request_id = request_id
        self.retry_after = retry_after
        self.data = data

    def __str__(self) -> str:
        return (
            f"{self.message} (status={self.status}, code={self.code}, request_id={self.request_id})"
        )


class InvalidRequestError(GatewayError):
    """400."""


class AuthenticationError(GatewayError):
    """401."""


class PermissionDeniedError(GatewayError):
    """403."""


class NotFoundError(GatewayError):
    """404."""


class ConflictError(GatewayError):
    """409."""


class RateLimitError(GatewayError):
    """429. `retry_after` is in seconds, when the server sent it."""


class ServerError(GatewayError):
    """5xx."""


class GatewayConnectionError(GatewayError):
    """The request could not be sent, or the answer was cut off."""


class GatewayTimeoutError(GatewayError):
    """One attempt took longer than `timeout`."""


_BY_STATUS: dict[int, type[GatewayError]] = {
    400: InvalidRequestError,
    401: AuthenticationError,
    403: PermissionDeniedError,
    404: NotFoundError,
    409: ConflictError,
    429: RateLimitError,
}


def error_class(status: int) -> type[GatewayError]:
    if 500 <= status <= 599:
        return ServerError
    return _BY_STATUS.get(status, GatewayError)
