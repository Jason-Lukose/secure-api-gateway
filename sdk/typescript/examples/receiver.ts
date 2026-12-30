import { createServer } from "node:http";
import { verifyWebhook, WebhookVerificationError } from "@secure-api-gateway/sdk";

export const receiver = (secret: string) =>
  createServer(async (req, res) => {
    try {
      // Reading is inside the try: a sender that hangs up must not stop your program.
      const chunks: Buffer[] = [];
      let size = 0;
      for await (const chunk of req) {
        size += chunk.length;
        if (size > 1_000_000) return void res.writeHead(413).end();
        chunks.push(chunk);
      }
      const event = verifyWebhook({ body: Buffer.concat(chunks), headers: req.headers, secrets: secret });
      // The same event can arrive twice: skip an event.id you have already handled.
      console.log(event.type, event.id, event.data);
      res.writeHead(204).end();
    } catch (error) {
      const refused = error instanceof WebhookVerificationError;
      console.warn("rejected webhook:", refused ? error.reason : "could not read it");
      res.writeHead(refused ? 400 : 500).end();
    }
  });
