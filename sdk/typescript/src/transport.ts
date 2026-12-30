import { request as httpRequest } from "node:http";
import { request as httpsRequest } from "node:https";

export interface TransportRequest {
  method: string;
  headers: Record<string, string>;
  body?: string | Uint8Array | undefined;
  signal: AbortSignal;
}

export interface TransportResponse {
  status: number;
  headers: Headers;
  body: AsyncIterable<Uint8Array> | null;
  /** Releases the connection when the body will not be read. */
  discard(): void;
}

export type Transport = (url: URL, init: TransportRequest) => Promise<TransportResponse>;

/**
 * The default transport. It uses node:http and not fetch because fetch cannot
 * set Host, which local demos need. It never follows redirects.
 */
export const nodeTransport: Transport = (url, init) =>
  new Promise((resolve, reject) => {
    const send = url.protocol === "https:" ? httpsRequest : httpRequest;
    const headers = { ...init.headers };
    if (init.body !== undefined) headers["content-length"] = String(Buffer.byteLength(init.body));
    const req = send(url, { method: init.method, headers, signal: init.signal }, (res) => {
      // Errors after this point surface when the body is read.
      res.on("error", () => {});
      const received = new Headers();
      for (const [name, value] of Object.entries(res.headers)) {
        for (const item of Array.isArray(value) ? value : [value ?? ""]) received.append(name, item);
      }
      resolve({ status: res.statusCode ?? 0, headers: received, body: res, discard: () => res.destroy() });
    });
    req.on("error", reject);
    // Covers endings with neither a response nor an error, such as an upgrade.
    req.on("close", () => reject(new Error("connection closed without a response")));
    req.end(init.body);
  });

export function fetchTransport(fetchImpl: typeof fetch): Transport {
  return async (url, init) => {
    const res = await fetchImpl(url, {
      method: init.method,
      headers: init.headers,
      body: (init.body ?? null) as string | null,
      signal: init.signal,
      redirect: "manual",
    });
    // A replacement fetch may ignore redirect: "manual"; report that as a redirect.
    const redirected = res.redirected || res.type === "opaqueredirect";
    return {
      status: redirected ? 302 : res.status,
      headers: res.headers,
      body: res.body,
      discard: () => void res.body?.cancel().catch(() => {}),
    };
  };
}
