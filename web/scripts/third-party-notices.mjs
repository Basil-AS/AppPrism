import { existsSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const licenseName = /^(?:licen[cs]e|copying)(?:[._-].+)?$/i;
const noticeName = /^(?:notice|copyright)(?:[._-].+)?$/i;

function packageNotice(path, locked) {
  const manifestPath = join(path, "package.json");
  if (!existsSync(manifestPath)) {
    throw new Error(`${path}: locked runtime package missing. Run npm ci.`);
  }
  const { name, version, license } = JSON.parse(readFileSync(manifestPath, "utf8"));
  if (!name || version !== locked.version || !version) {
    throw new Error(`${path}: installed runtime package does not match the lockfile.`);
  }
  if (typeof license !== "string" || !license.trim() || license === "UNLICENSED") {
    throw new Error(`${path}: runtime package has no usable license declaration.`);
  }

  const legalFiles = readdirSync(path, { withFileTypes: true })
    .filter((entry) => entry.isFile() && (licenseName.test(entry.name) || noticeName.test(entry.name)))
    .map((entry) => entry.name)
    .sort();
  if (!legalFiles.some((file) => licenseName.test(file))) {
    throw new Error(`${path}: runtime package is missing its full license text.`);
  }

  const files = legalFiles.map((file) => {
    const text = readFileSync(join(path, file), "utf8");
    if (!text.trim()) throw new Error(`${path}: empty legal file ${file}.`);
    return `--- ${file} ---\n${text.endsWith("\n") ? text : `${text}\n`}`;
  });
  return `${name}@${version} (${license})\n\n${files.join("\n")}`;
}

function main() {
  const lock = JSON.parse(readFileSync("package-lock.json", "utf8"));
  if (lock.lockfileVersion !== 3 || !lock.packages?.[""]) {
    throw new Error("Expected an npm v3 lockfile with package records.");
  }

  // npm marks packages used only by development dependencies as dev.
  const runtimePaths = Object.keys(lock.packages)
    .filter((path) => path !== "" && !lock.packages[path].dev)
    .sort();
  const notices = runtimePaths.map((path) => packageNotice(path, lock.packages[path]));
  writeFileSync(
    "dist/THIRD-PARTY-NOTICES.txt",
    ["AppPrism browser UI third-party notices\n", ...notices].join("\n"),
    "utf8",
  );
}

try {
  main();
} catch (error) {
  console.error(error.message);
  process.exitCode = 1;
}
