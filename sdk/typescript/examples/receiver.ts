import { createServer } from "node:http";
import { verifyWebhook, WebhookVerificationError } from "@secure-api-gateway/sdk";

export const receiver = (secret: string) =>
  createServer(async (req, res) => {
    const chunks: Buffer[] = [];
    let size = 0;
    for await (const chunk of req) {
      size += chunk.length;
      if (size > 1_000_000) return void res.writeHead(413).end();
      chunks.push(chunk);
    }
    try {
      const event = verifyWebhook({ body: Buffer.concat(chunks), headers: req.headers, secrets: secret });
      // The same event can arrive twice: skip an event.id you have already handled.
      console.log(event.type, event.id, event.data);
      res.writeHead(204).end();
    } catch (error) {
      if (!(error instanceof WebhookVerificationError)) throw error;
      console.warn("rejected webhook:", error.reason);
      res.writeHead(400).end();
    }
  });
