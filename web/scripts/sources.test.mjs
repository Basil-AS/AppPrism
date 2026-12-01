import assert from "node:assert/strict";
import { test } from "node:test";
import { downloadFdroidVersion, loadFdroidVersions, searchFdroid } from "../src/sources.ts";

const downloaded = {
  sha256: "a".repeat(64),
  size: 1024,
  container_kind: "apk",
  imported_at: "2026-12-01T10:00:00Z",
  provenance_count: 1,
  package_name: "org.example.app",
  version_code: 42,
  app_name: "Example App",
};

test("F-Droid search posts the query and returns indexed matches", async () => {
  const calls = [];
  const api = {
    async request(path, init) {
      calls.push({ path, init });
      return new Response(JSON.stringify({ items: [{ package_name: "org.example.app", name: "Example", summary: "Test", version_count: 2 }] }));
    },
  };

  const result = await searchFdroid(api, "Example");

  assert.equal(result[0].package_name, "org.example.app");
  assert.equal(calls[0].path, "/api/v1/sources/fdroid/search");
  assert.equal(calls[0].init.method, "POST");
  assert.deepEqual(JSON.parse(calls[0].init.body), { query: "Example" });
});

test("F-Droid version lookup returns package versions from the local API", async () => {
  const calls = [];
  const api = {
    async request(path) {
      calls.push(path);
      return new Response(JSON.stringify({ package_name: "org.example.app", versions: [{ version_code: 42, version_name: "4.2", size: 1024, sha256: "a".repeat(64) }] }));
    },
  };

  const result = await loadFdroidVersions(api, "org.example.app");

  assert.equal(result.versions[0].version_code, 42);
  assert.deepEqual(calls, ["/api/v1/sources/fdroid/apps/org.example.app/versions"]);
});

test("F-Droid download sends the selected version and returns a flat artifact summary", async () => {
  const calls = [];
  const api = {
    async request(path, init) {
      calls.push({ path, init });
      return new Response(JSON.stringify(downloaded), { status: 201 });
    },
  };

  const result = await downloadFdroidVersion(api, "org.example.app", 42);

  assert.equal(result.sha256, downloaded.sha256);
  assert.equal(result.package_name, downloaded.package_name);
  assert.equal(calls[0].path, "/api/v1/sources/fdroid/download");
  assert.deepEqual(JSON.parse(calls[0].init.body), { package_name: "org.example.app", version_code: 42 });
});

test("F-Droid download rejects a result for a different package or version", async () => {
  for (const result of [
    { ...downloaded, package_name: "org.other.app" },
    { ...downloaded, version_code: 43 },
  ]) {
    const api = { async request() { return new Response(JSON.stringify(result), { status: 201 }); } };
    await assert.rejects(downloadFdroidVersion(api, "org.example.app", 42), /does not match the requested version/);
  }
});

test("F-Droid clients surface API errors and reject malformed success payloads", async () => {
  const failingApi = { async request() { return new Response(JSON.stringify({ detail: "Signed index unavailable" }), { status: 502 }); } };
  await assert.rejects(searchFdroid(failingApi, "Example"), /Signed index unavailable/);

  const malformedApi = { async request() { return new Response(JSON.stringify({ versions: "not-an-array" })); } };
  await assert.rejects(loadFdroidVersions(malformedApi, "org.example.app"), /response is invalid/);

  const mismatchedPackage = { async request() { return new Response(JSON.stringify({ package_name: "org.other.app", versions: [] })); } };
  await assert.rejects(loadFdroidVersions(mismatchedPackage, "org.example.app"), /response is invalid/);

  const malformedSearch = { async request() { return new Response(JSON.stringify({ items: [{ package_name: 17 }] })); } };
  await assert.rejects(searchFdroid(malformedSearch, "Example"), /response is invalid/);

  const malformedDownload = { async request() { return new Response(JSON.stringify({ sha256: "a".repeat(64) })); } };
  await assert.rejects(downloadFdroidVersion(malformedDownload, "org.example.app", 42), /response is invalid/);
});
