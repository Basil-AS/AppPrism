import { execFileSync, spawnSync } from "node:child_process";
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import assert from "node:assert/strict";
import test from "node:test";

const script = fileURLToPath(new URL("./third-party-notices.mjs", import.meta.url));

function fixture(t) {
  const root = mkdtempSync(join(tmpdir(), "appprism-notices-"));
  t.after(() => rmSync(root, { force: true, recursive: true }));
  const packages = {
    "": { dependencies: { direct: "1.0.0" }, devDependencies: { tool: "1.0.0" } },
    "node_modules/direct": { version: "1.0.0", dependencies: { helper: "2.0.0" } },
    "node_modules/direct/node_modules/helper": { version: "2.0.0" },
    "node_modules/tool": { version: "1.0.0", dev: true },
  };
  writeFileSync(join(root, "package-lock.json"), JSON.stringify({ lockfileVersion: 3, packages }));
  mkdirSync(join(root, "dist"));
  for (const [path, { version }] of Object.entries(packages)) {
    if (path === "") continue;
    const name = path.split("/").at(-1);
    const folder = join(root, path);
    mkdirSync(folder, { recursive: true });
    writeFileSync(join(folder, "package.json"), JSON.stringify({ name, version, license: "MIT" }));
    writeFileSync(join(folder, "LICENSE"), `MIT License\nCopyright ${name}\nFull ${name} license.\n`);
  }
  writeFileSync(join(root, "node_modules/direct", "NOTICE"), "Additional direct notice\n");
  return root;
}

test("records the locked runtime closure with complete legal text and stable order", (t) => {
  const root = fixture(t);
  const noticePath = join(root, "dist", "THIRD-PARTY-NOTICES.txt");
  execFileSync(process.execPath, [script], { cwd: root });
  const notice = readFileSync(noticePath, "utf8");
  assert.match(notice, /direct@1\.0\.0 \(MIT\)/);
  assert.match(notice, /Copyright direct\nFull direct license\./);
  assert.match(notice, /Additional direct notice/);
  assert.match(notice, /helper@2\.0\.0 \(MIT\)/);
  assert.match(notice, /Copyright helper\nFull helper license\./);
  assert.doesNotMatch(notice, /tool@|Copyright tool/);
  execFileSync(process.execPath, [script], { cwd: root });
  assert.equal(readFileSync(noticePath, "utf8"), notice);
});

test("fails when a locked runtime dependency has no license text", (t) => {
  const root = fixture(t);
  rmSync(join(root, "node_modules/direct/node_modules/helper", "LICENSE"));
  const result = spawnSync(process.execPath, [script], { cwd: root, encoding: "utf8" });
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /helper.*license/i);
});

test("fails when a locked runtime dependency is missing", (t) => {
  const root = fixture(t);
  rmSync(join(root, "node_modules/direct/node_modules/helper"), { recursive: true });
  const result = spawnSync(process.execPath, [script], { cwd: root, encoding: "utf8" });
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /helper.*missing/i);
});
