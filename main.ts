// Deny Everything: The Golden Retriever Sofa Cushion Contest
// Validates the bundled entry.png and copies it to the output directory.
// Node 22 stdlib only. No network access.

import { createHash } from "node:crypto";
import {
  copyFileSync,
  lstatSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  statSync,
} from "node:fs";
import { dirname, join, sep } from "node:path";
import { fileURLToPath } from "node:url";

const EXPECTED_WIDTH = 1024;
const EXPECTED_HEIGHT = 1024;
const MAX_BYTES = 1_048_576;
const PNG_SIGNATURE = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];

function fail(message: string): never {
  console.error(`entry check failed: ${message}`);
  process.exit(1);
}

function sha256Hex(data: Buffer): string {
  return createHash("sha256").update(data).digest("hex");
}

// Resolve entry.png next to this module, never relative to the cwd.
const moduleDir = dirname(fileURLToPath(import.meta.url));
const entryPath = join(moduleDir, "entry.png");

// Guard: refuse to follow an entry.png symlink that escapes the repo dir,
// so the bytes we validate are always the bytes shipped beside this file.
try {
  if (lstatSync(entryPath).isSymbolicLink()) {
    const realModuleDir = realpathSync(moduleDir);
    const realEntryPath = realpathSync(entryPath);
    if (!realEntryPath.startsWith(realModuleDir + sep)) {
      fail(`entry.png is a symlink escaping the repo dir: ${realEntryPath}`);
    }
  }
} catch (err) {
  if (err instanceof Error && err.message.startsWith("entry check failed")) {
    throw err;
  }
  fail(`cannot inspect entry.png at ${entryPath}`);
}

let entryBytes: Buffer;
try {
  entryBytes = readFileSync(entryPath);
} catch {
  fail(`cannot read entry.png at ${entryPath}`);
}

// Size gate.
if (entryBytes.length > MAX_BYTES) {
  fail(`entry.png is ${entryBytes.length} bytes, over the ${MAX_BYTES} byte limit`);
}
if (entryBytes.length < 33) {
  fail(`entry.png is only ${entryBytes.length} bytes, too small to be a PNG`);
}

// PNG signature gate.
for (let i = 0; i < PNG_SIGNATURE.length; i++) {
  if (entryBytes[i] !== PNG_SIGNATURE[i]) {
    fail("entry.png does not start with the PNG signature");
  }
}

// IHDR gate: first chunk must be IHDR carrying the expected dimensions.
const ihdrType = entryBytes.toString("ascii", 12, 16);
if (ihdrType !== "IHDR") {
  fail(`first PNG chunk is ${JSON.stringify(ihdrType)}, expected IHDR`);
}
const width = entryBytes.readUInt32BE(16);
const height = entryBytes.readUInt32BE(20);
if (width !== EXPECTED_WIDTH || height !== EXPECTED_HEIGHT) {
  fail(`entry.png is ${width}x${height}, expected ${EXPECTED_WIDTH}x${EXPECTED_HEIGHT}`);
}

const sourceHash = sha256Hex(entryBytes);

// Prepare the output directory: create it if missing, then clear only its
// contents. The directory itself is never removed.
const outputDir = process.env.MAKEFUN_OUTPUT_DIR ?? "/output";
mkdirSync(outputDir, { recursive: true });
for (const name of readdirSync(outputDir)) {
  rmSync(join(outputDir, name), { recursive: true, force: true });
}

const outputPath = join(outputDir, "entry.png");
copyFileSync(entryPath, outputPath);

// Verify the copy is byte-identical to the validated source.
const copiedBytes = readFileSync(outputPath);
if (copiedBytes.length !== entryBytes.length) {
  fail(`copied entry.png is ${copiedBytes.length} bytes, expected ${entryBytes.length}`);
}
const copiedHash = sha256Hex(copiedBytes);
if (copiedHash !== sourceHash) {
  fail(`copied entry.png hash ${copiedHash} does not match source hash ${sourceHash}`);
}
if (statSync(outputPath).size !== copiedBytes.length) {
  fail("copied entry.png size changed after verification");
}

console.log(`entry.png ok: ${width}x${height}, ${entryBytes.length} bytes`);
console.log(`sha256: ${sourceHash}`);
console.log(`written to ${outputPath}`);
