import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { expect, test } from "vitest";
import adapter from "#adapters/well-known/index.ts";
import { sourceContext } from "#test/kit/source-context.ts";

test("stops reading an index once it passes the size limit", async () => {
  // A body with no length that never ends: only a reader that counts as it goes can stop.
  const chunk = Buffer.alloc(64 * 1024, 0x20);
  const server = createServer((_request, response) => {
    response.writeHead(200, { "content-type": "application/json" });
    const more = () => {
      while (!response.destroyed && response.write(chunk));
      if (!response.destroyed) response.once("drain", more);
    };
    more();
  });
  await new Promise<void>((done) => server.listen(0, "127.0.0.1", done));
  const { port } = server.address() as AddressInfo;
  try {
    const context = sourceContext({
      registry: "site",
      location: `http://localhost:${port}`,
      config: {},
      key: "sha256:k",
    });
    const handle = await adapter.connect(context);
    await expect(handle.resolve([])).rejects.toThrow(/is larger than aireg reads/);
  } finally {
    server.closeAllConnections();
    await new Promise((done) => server.close(done));
  }
}, 15_000);

test("closes the connection of an error page it does not read", async () => {
  // A page with no end keeps its connection open until the client lets go.
  const closed: Promise<void>[] = [];
  const server = createServer((_request, response) => {
    closed.push(new Promise((done) => response.once("close", done)));
    response.writeHead(404, { "content-type": "text/html" });
    response.write("<p>Not found</p>");
  });
  await new Promise<void>((done) => server.listen(0, "127.0.0.1", done));
  const { port } = server.address() as AddressInfo;
  try {
    const context = sourceContext({
      registry: "site",
      location: `http://localhost:${port}/docs`,
      config: {},
      key: "sha256:k",
    });
    const handle = await adapter.connect(context);
    await expect(handle.resolve([])).rejects.toThrow(/has no Agent Skills index/);
    // Without the cancel these stay open until the request's own timeout, past this test's.
    await Promise.all(closed);
    expect(closed).toHaveLength(3);
  } finally {
    server.closeAllConnections();
    await new Promise((done) => server.close(done));
  }
}, 5_000);
