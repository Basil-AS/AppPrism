import assert from "node:assert/strict";
import { test } from "node:test";
import { appendSelectedFiles, importFiles, loadArtifacts, validateArtifactFile } from "../src/catalog.ts";

const artifact = {
  sha256: "a".repeat(64),
  size: 1024,
  container_kind: "apk",
  imported_at: "2026-12-01T10:00:00Z",
  provenance_count: 1,
};

test("accepts supported Android artifact containers case-insensitively", () => {
  for (const name of ["sample.apk", "bundle.apks", "x.xapk", "m.apkm"]) {
    assert.equal(validateArtifactFile({ name, size: 1 }).valid, true);
  }
  assert.equal(validateArtifactFile({ name: "payload.zip", size: 1 }).valid, false);
});

test("keeps distinct files that share the same name and size", () => {
  const first = new File(["one"], "version.apk", { lastModified: 1 });
  const sameSize = new File(["two"], "version.apk", { lastModified: 1 });
  assert.equal(first.size, sameSize.size);
  assert.equal(appendSelectedFiles([first], [sameSize]).length, 2);
  assert.equal(appendSelectedFiles([first], [first]).length, 1);
});

test("catalog client validates response shape and uses the local API", async () => {
  const calls = [];
  const api = {
    async request(path) {
      calls.push(path);
      return new Response(JSON.stringify({ items: [artifact] }), { status: 200 });
    },
  };
  assert.deepEqual(await loadArtifacts(api), [artifact]);
  assert.deepEqual(calls, ["/api/v1/apps"]);
});

test("imports each selected artifact through the same-origin multipart endpoint", async () => {
  const calls = [];
  const api = {
    async request(path, init) {
      calls.push({ path, init });
      return new Response(JSON.stringify(artifact), { status: 201 });
    },
  };
  const files = [new File(["apk one"], "one.apk"), new File(["apk two"], "two.apks")];
  const result = await importFiles(api, files);
  assert.equal(result.imported.length, 2);
  assert.equal(result.failures.length, 0);
  assert.deepEqual(calls.map((call) => call.path), ["/api/v1/import", "/api/v1/import"]);
  assert.ok(calls.every((call) => call.init.method === "POST"));
  assert.ok(calls.every((call) => call.init.body instanceof FormData));
});

test("rejects malformed or oversized artifact lists before making API calls", async () => {
  let calls = 0;
  const api = { async request() { calls += 1; return new Response("{}", { status: 200 }); } };
  await assert.rejects(importFiles(api, [new File([new Uint8Array(8)], "ok.apk")], { maxBytes: 4 }), /limit/);
  const result = await importFiles(api, [new File(["x"], "bad.zip")]);
  assert.equal(result.failures[0].error, "Unsupported file type");
  assert.equal(calls, 0);
});

test("keeps independent batch successes when one file fails", async () => {
  let count = 0;
  const api = {
    async request() {
      count += 1;
      return count === 1
        ? new Response(JSON.stringify(artifact), { status: 201 })
        : new Response(JSON.stringify({ detail: "Malformed bundle" }), { status: 400 });
    },
  };
  const result = await importFiles(api, [
    new File(["apk"], "good.apk"),
    new File(["bad bundle"], "bad.apks"),
    new File(["unsupported"], "other.zip"),
  ]);
  assert.equal(result.imported.length, 1);
  assert.deepEqual(result.failures.map((failure) => failure.filename).sort(), ["bad.apks", "other.zip"]);
});
