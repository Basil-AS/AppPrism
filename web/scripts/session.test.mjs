import assert from "node:assert/strict";
import { test } from "node:test";
import { createApiClient } from "../src/session.ts";

const origin = "http://127.0.0.1:8765";
const secret = "S".repeat(43);
const token = "T".repeat(43);

function response(payload, ok = true) {
  return {
    ok,
    async json() {
      return payload;
    },
  };
}

test("bootstrap removes the fragment before exchanging the one-time secret", async () => {
  const events = [];
  const fetchCalls = [];
  const client = createApiClient(origin, async (...args) => {
    events.push("fetch");
    fetchCalls.push(args);
    return response({ access_token: token, token_type: "bearer" });
  });

  await client.bootstrap(`${origin}/?view=library#${secret}`, (path) => {
    events.push(`replace:${path}`);
  });

  assert.deepEqual(events, [`replace:/?view=library`, "fetch"]);
  assert.equal(fetchCalls.length, 1);
  assert.equal(fetchCalls[0][0], "/api/session");
  assert.deepEqual(fetchCalls[0][1].headers, {
    "X-AppPrism-Bootstrap": secret,
  });
  assert.equal(fetchCalls[0][1].method, "POST");
  assert.equal(fetchCalls[0][1].credentials, "same-origin");
  assert.equal(fetchCalls[0][1].cache, "no-store");
  assert.equal(fetchCalls[0][1].redirect, "error");
  assert.equal(JSON.stringify(fetchCalls).includes(`#${secret}`), false);
});

test("browser API client keeps the bearer token in memory and scopes requests locally", async () => {
  const previousStorage = new Map(
    ["localStorage", "sessionStorage"].map((name) => [
      name,
      Object.getOwnPropertyDescriptor(globalThis, name),
    ]),
  );
  for (const name of previousStorage.keys()) {
    Object.defineProperty(globalThis, name, {
      configurable: true,
      get() {
        throw new Error(`${name} must not be accessed`);
      },
    });
  }
  const calls = [];
  const client = createApiClient(origin, async (...args) => {
    calls.push(args);
    if (args[0] === "/api/session") {
      return response({ access_token: token, token_type: "bearer" });
    }
    return response({ ok: true });
  });

  let result;
  try {
    await client.bootstrap(`${origin}/#${secret}`, () => {});
    result = await client.request("/api/apps?limit=5", { method: "GET" });
  } finally {
    for (const [name, descriptor] of previousStorage) {
      if (descriptor) Object.defineProperty(globalThis, name, descriptor);
      else delete globalThis[name];
    }
  }

  assert.equal(result.ok, true);
  assert.equal(calls[1][0], "/api/apps?limit=5");
  assert.equal(calls[1][1].headers.get("Authorization"), `Bearer ${token}`);
  assert.equal(calls[1][1].credentials, "same-origin");
  assert.equal(calls[1][1].redirect, "error");
  assert.equal("accessToken" in client, false);
});

test("bootstrap refuses a missing or foreign-origin fragment without fetching", async () => {
  let fetchCount = 0;
  const client = createApiClient(origin, async () => {
    fetchCount += 1;
    return response({ access_token: token, token_type: "bearer" });
  });

  await assert.rejects(client.bootstrap(`${origin}/`, () => {}), /bootstrap/);
  await assert.rejects(
    client.bootstrap(`http://evil.example/#${secret}`, () => {}),
    /origin/,
  );
  assert.equal(fetchCount, 0);
});

test("API client rejects non-API and cross-origin URLs before fetch", async () => {
  let fetchCount = 0;
  const client = createApiClient(origin, async () => {
    fetchCount += 1;
    return response({ access_token: token, token_type: "bearer" });
  });
  await client.bootstrap(`${origin}/#${secret}`, () => {});

  await assert.rejects(client.request("https://evil.example/api/apps"), /same origin/);
  await assert.rejects(client.request("//evil.example/api/apps"), /same origin/);
  await assert.rejects(client.request("/other/path"), /API path/);
  assert.equal(fetchCount, 1);
});

test("init resumes session via cookie on reload and sends X-AppPrism-CSRF on mutations", async () => {
  const calls = [];
  const client = createApiClient(origin, async (...args) => {
    calls.push(args);
    if (args[0] === "/api/session" && args[1].method === "GET") {
      return response({
        access_token: token,
        csrf_token: "csrf-123",
        token_type: "bearer",
        version: "0.2.0",
      });
    }
    return response({ ok: true });
  });

  await client.init(`${origin}/`, () => {});
  assert.equal(client.getVersion(), "0.2.0");

  await client.request("/api/v1/artifacts/abc/jobs", { method: "POST" });
  assert.equal(calls[1][1].headers.get("Authorization"), `Bearer ${token}`);
  assert.equal(calls[1][1].headers.get("X-AppPrism-CSRF"), "csrf-123");
});
