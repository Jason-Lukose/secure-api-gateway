import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { test } from "node:test";

test("every TypeScript snippet in the README is part of a type-checked example", () => {
  const root = new URL("../", import.meta.url);
  const examples = readdirSync(new URL("examples/", root)).map((name) => readFileSync(new URL(`examples/${name}`, root), "utf8"));
  const snippets = [...readFileSync(new URL("README.md", root), "utf8").matchAll(/```ts\n([\s\S]*?)```/g)].map((m) => m[1]);
  assert.ok(snippets.length >= 4);
  for (const snippet of snippets) assert.ok(examples.some((source) => source.includes(snippet)), snippet);
});
