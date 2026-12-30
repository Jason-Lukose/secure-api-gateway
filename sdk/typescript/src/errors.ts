export interface ErrorDetails {
  status?: number | undefined;
  code: string;
  message: string;
  requestId?: string | undefined;
  data?: unknown;
}

/**
 * Base class of every error from a request. It never holds the request or an
 * underlying error. The response body is in `data`, which is never printed.
 */
export class GatewayError extends Error {
  readonly status: number | undefined;
  readonly code: string;
  readonly requestId: string | undefined;
  // Private with a getter: not printed or serialised, even with showHidden.
  #data: unknown;

  constructor(details: ErrorDetails) {
    super(details.message);
    this.name = new.target.name;
    this.status = details.status;
    this.code = details.code;
    this.requestId = details.requestId;
    this.#data = details.data;
  }

  /**
   * The body of an error response: parsed JSON, or text if it is not JSON. It
   * can hold personal or internal data, so choose what you log from it.
   */
  get data(): unknown {
    return this.#data;
  }
}

export class InvalidRequestError extends GatewayError {}
export class AuthenticationError extends GatewayError {}
export class PermissionError extends GatewayError {}
export class NotFoundError extends GatewayError {}
export class ConflictError extends GatewayError {}
export class ServerError extends GatewayError {}
export class ConnectionError extends GatewayError {}
export class TimeoutError extends GatewayError {}

export class RateLimitError extends GatewayError {
  /** Seconds to wait, from Retry-After. */
  readonly retryAfter: number | undefined;

  constructor(details: ErrorDetails & { retryAfter?: number | undefined }) {
    super(details);
    this.retryAfter = details.retryAfter;
  }
}

/** Builds the error class that matches an HTTP status. */
export function errorForStatus(
  details: ErrorDetails & { status: number; retryAfter: number | undefined },
): GatewayError {
  switch (details.status) {
    case 400: return new InvalidRequestError(details);
    case 401: return new AuthenticationError(details);
    case 403: return new PermissionError(details);
    case 404: return new NotFoundError(details);
    case 409: return new ConflictError(details);
    case 429: return new RateLimitError(details);
    default: return details.status >= 500 ? new ServerError(details) : new GatewayError(details);
  }
}
