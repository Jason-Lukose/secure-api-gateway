// `npm run dev`: the mock API on 8190 and the Next development server on 8191.
import { spawn } from "node:child_process";
import { startMock } from "../mock/server.mjs";

const mock = await startMock({ port: 8190, devOrigins: ["http://localhost:8191"] });
const next = spawn("next", ["dev", "--hostname", "127.0.0.1", "--port", "8191"], {
  stdio: "inherit",
  env: { ...process.env, MOCK_URL: mock.url },
});
console.log("Open http://localhost:8191 and sign in. No password: this is the mock.");

const stop = () => next.kill("SIGTERM");
process.on("SIGINT", stop);
process.on("SIGTERM", stop);
next.on("exit", async (code) => {
  await mock.close();
  process.exit(code ?? 0);
});
