import { Deliveries, Events, WebhookEndpoints } from "./api.js";
import { Http, type ClientOptions, type Credentials, type GatewayResponse, type RequestOptions } from "./http.js";

export * from "./errors.js";
export * from "./webhook.js";
export type { ClientOptions, Credentials, GatewayResponse, RequestOptions } from "./http.js";
export { Page, type Deliveries, type Events, type WebhookEndpoints } from "./api.js";
export type {
  Attempt, Delivery, DeliveryListParams, DeliveryState, DeliveryWithAttempts, Endpoint,
  EndpointSecretInfo, EndpointWithSecret, PageParams, PublishedEvent,
} from "./api.js";

export class GatewayClient {
  #http: Http;
  readonly webhookEndpoints: WebhookEndpoints;
  readonly deliveries: Deliveries;
  readonly events: Events;

  constructor(credentials: Credentials, options: ClientOptions = {}) {
    this.#http = new Http(credentials, options);
    this.webhookEndpoints = new WebhookEndpoints(this.#http);
    this.deliveries = new Deliveries(this.#http);
    this.events = new Events(this.#http);
  }

  /** Calls the company's own API through the gateway. */
  request<T = unknown>(method: string, path: string, options?: RequestOptions): Promise<GatewayResponse<T>> {
    return this.#http.request<T>(method, path, options);
  }
}
