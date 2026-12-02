import assert from "node:assert/strict";
import { test } from "node:test";
import { analyzeArtifact, loadWorkerReadiness } from "../src/analysis.ts";

const digest = "a".repeat(64);
const document = {
  schema_version: 1,
  status: "partial",
  coverage: { finding_limit: 5000, findings_truncated: true },
  members: [{
    sha256: digest,
    package_name: "org.example.fixture",
    version_name: null,
    status: "partial",
    coverage: { callsites: 8, parsed_dex_files: 1, dex_files: 2, warnings: ["DEX limit reached"] },
    findings: [],
  }],
};

test("worker readiness preserves the reason analysis is blocked", async () => {
  const data = { available: false, reason: "Install the release wheel and run appprism setup-worker" };
  const api = { async request(path) {
    assert.equal(path, "/api/v1/analysis/worker");
    return Response.json(data);
  } };
  assert.deepEqual(await loadWorkerReadiness(api), data);
});

test("analysis uses the catalog digest for both APK and container artifacts", async () => {
  const api = { async request(path, init) {
    assert.equal(path, `/api/v1/artifacts/${digest}/analysis`);
    assert.equal(init.method, "POST");
    return Response.json(document);
  } };
  assert.deepEqual(await analyzeArtifact(api, digest), document);
});

test("resource limit and missing worker errors reach the browser unchanged", async () => {
  for (const [status, detail] of [
    [504, "Analysis stopped without usable evidence: wall time limit reached"],
    [502, "Analysis stopped without usable evidence: worker memory limit reached"],
    [503, "Analysis worker unavailable: Docker CLI version mismatch"],
  ]) {
    await assert.rejects(analyzeArtifact({ request: async () => Response.json({ detail }, { status }) }, digest), {
      message: detail,
    });
  }
});

test("an HTTP failure with a non-JSON body produces a useful error", async () => {
  await assert.rejects(analyzeArtifact({ request: async () => new Response("Internal Server Error", { status: 500 }) }, digest),
    /Analysis failed \(HTTP 500\)/);
});

test("malformed member fields cannot reach the React result renderer", async () => {
  for (const patch of [
    { package_name: { unexpected: true } },
    { coverage: { ...document.members[0].coverage, warnings: [{}] } },
    { findings: [{ claim: "incomplete finding" }] },
  ]) {
    const invalid = { ...document, members: [{ ...document.members[0], ...patch }] };
    await assert.rejects(analyzeArtifact({ request: async () => Response.json(invalid) }, digest), /invalid analysis evidence/);
  }
});
