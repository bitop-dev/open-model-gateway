import { mkdirSync, mkdtempSync, rmSync, symlinkSync, unlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, relative, sep } from "node:path";
import { describe, expect, it } from "vitest";
import { checkRatchet, duplicateKeys, isProductionSource, lineCount, productionSources, readRegularFile, vendoredFiles, walk, webRoot, type Ratchet } from "../../test-support/source-tree";

/*
 * Dashboard files stay small enough to review: every production source
 * (test-support/source-tree.ts) has at most LIMIT lines, or is listed in
 * `apps/web/structure-allowance.json` with a ceiling. The ratchet rules are
 * test-support/source-tree.ts's, the same four as the gateway's `tests/structure.mjs`: a
 * listed file stays at or under its ceiling, a ceiling is at most SLACK above
 * the file, an entry is removed once the file is gone or within the limit, and
 * `baseline` (only ever edited to delete) stops a ceiling from rising or a file
 * from joining the list. Every line counts, blank lines and comments included.
 *
 * Cannot see: tests, declarations and the files `bitop-lock.json` records (not
 * measured), and code moved into one long line.
 */

const LIMIT = 500;
const SLACK = 25;
const LIST = "apps/web/structure-allowance.json";
const RATCHET: Ratchet = { list: LIST, limit: LIMIT, slack: SLACK, unit: "lines" };

const lines = (n: number) => "export const x = 1;\n".repeat(n);
const allowance = (files: Record<string, number>, baseline: Record<string, number> = files) => ({ limit: LIMIT, files, baseline });

describe("dashboard source files only shrink past the line limit", () => {
  it("counts lines like the gateway ratchet", () => {
    expect(lineCount("")).toBe(0);
    expect(lineCount("a")).toBe(1);
    expect(lineCount("a\n")).toBe(1);
    expect(lineCount("a\n\n// c\n")).toBe(3);
    expect(lineCount(lines(501))).toBe(501);
  });

  it("measures production sources only, and exempts only the files the Bitop lock records", () => {
    const vendored = new Set(["src/lib/bitop-utils.ts", "src/components/ui/button/button.tsx"]);
    for (const path of ["src/lib/pricing.ts", "src/pages/home.tsx", "src/lib/test-fixtures.tsx", "src/components/ui/button/extra.tsx", "src/components/ui/new-widget.tsx"]) {
      expect(isProductionSource(path, vendored), path).toBe(true);
    }
    for (const path of ["src/lib/pricing.test.ts", "src/router.test.tsx", "src/vite-env.d.ts", "src/components/ui/button/button.tsx", "src/lib/bitop-utils.ts", "src/styles.css", "src/main.js"]) {
      expect(isProductionSource(path, vendored), path).toBe(false);
    }
    // The real lock: every exempt source is recorded there, and every other file under components/ui is measured.
    const lock = vendoredFiles();
    const sources = productionSources();
    const uiSources = walk(join(webRoot, "src", "components", "ui")).map((path) => relative(webRoot, path).split(sep).join("/")).filter((path) => /\.tsx?$/.test(path));
    expect(uiSources.length, "Bitop sources found").toBeGreaterThanOrEqual(40);
    for (const path of uiSources) expect(sources.has(path), path).toBe(!lock.has(path) && !/\.test\./.test(path));
    // The helper that reads the tree is not itself a dashboard source.
    expect([...sources.keys()].some((path) => !path.startsWith("src/"))).toBe(false);
  });

  it("reads the lock and the allowance lists only as regular files", () => {
    const tmp = mkdtempSync(join(tmpdir(), "web-structure-"));
    try {
      const real = join(tmp, "real.json");
      writeFileSync(real, '{"limit": 500, "files": {}, "baseline": {}}');
      expect(readRegularFile(real)).toContain('"limit"');
      const link = join(tmp, "structure-allowance.json");
      symlinkSync(real, link, "file");
      expect(() => readRegularFile(link)).toThrowError(new Error(`not a regular file: ${link}`));
      expect(() => readRegularFile(tmp)).toThrowError(new Error(`not a regular file: ${tmp}`));
      // A linked lock fails the source walk instead of being followed.
      mkdirSync(join(tmp, "src"));
      symlinkSync(real, join(tmp, "bitop-lock.json"), "file");
      expect(() => productionSources(tmp)).toThrowError(new Error(`not a regular file: ${join(tmp, "bitop-lock.json")}`));
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("enforces every ratchet rule", () => {
    const sizes = new Map([["src/big.tsx", 600], ["src/small.tsx", 400], ["src/edge.tsx", 500]]);
    expect(checkRatchet(RATCHET, allowance({ "src/big.tsx": 600 }), sizes)).toEqual([]);
    expect(checkRatchet(RATCHET, allowance({ "src/big.tsx": 625 }), sizes)).toEqual([]);
    // Rule 1: an unlisted file over the limit, and a listed file over its ceiling.
    expect(checkRatchet(RATCHET, allowance({}), sizes)).toEqual([expect.stringContaining("src/big.tsx has 600 lines; the limit is 500")]);
    expect(checkRatchet(RATCHET, allowance({ "src/big.tsx": 599 }), sizes)).toEqual([expect.stringContaining("its ceiling is 599")]);
    // Rule 2: a loose ceiling.
    expect(checkRatchet(RATCHET, allowance({ "src/big.tsx": 626 }), sizes)).toEqual([expect.stringContaining("more than 25 above")]);
    // Rule 3: a file at the limit, under it, or gone.
    for (const path of ["src/edge.tsx", "src/small.tsx", "src/gone.tsx"]) {
      expect(checkRatchet(RATCHET, allowance({ "src/big.tsx": 600, [path]: 600 }), sizes), path).toEqual([expect.stringContaining(`${path} is listed`)]);
    }
    // Rule 4: a raised ceiling, a file added to "files" alone, a leftover baseline entry.
    expect(checkRatchet(RATCHET, allowance({ "src/big.tsx": 610 }, { "src/big.tsx": 600 }), sizes)).toEqual([expect.stringContaining("above its baseline 600")]);
    expect(checkRatchet(RATCHET, allowance({ "src/big.tsx": 600 }, {}), sizes)).toEqual([expect.stringContaining('not in "baseline"')]);
    expect(checkRatchet(RATCHET, allowance({ "src/big.tsx": 600 }, { "src/big.tsx": 600, "src/old.tsx": 700 }), sizes)).toEqual([expect.stringContaining('src/old.tsx is in "baseline" but not in "files"')]);
    // The limit is fixed, and the tables are sorted positive whole numbers.
    expect(checkRatchet(RATCHET, { ...allowance({ "src/big.tsx": 600 }), limit: 700 }, sizes)).toEqual([expect.stringContaining('"limit" must stay 500')]);
    expect(checkRatchet(RATCHET, { limit: LIMIT, files: [] }, sizes)).toEqual([expect.stringContaining('"files" must be an object'), expect.stringContaining('"baseline" must be an object')]);
    const unsorted = { "src/z.tsx": 600, "src/big.tsx": 600 };
    expect(checkRatchet(RATCHET, allowance(unsorted), new Map([...sizes, ["src/z.tsx", 600]]))).toEqual([expect.stringContaining('"files" must be sorted'), expect.stringContaining('"baseline" must be sorted')]);
    expect(checkRatchet(RATCHET, allowance({ "src/big.tsx": 0 }), sizes)).toHaveLength(2);
  });

  it("finds keys written twice in the raw list", () => {
    expect(duplicateKeys('{"limit": 500, "files": {"a": 600}, "baseline": {"a": 600}}')).toEqual([]);
    expect(duplicateKeys('{"limit": 500, "files": {"a": 600, "a": 700}, "baseline": {"a": 700}}')).toEqual(['"files": "a"']);
    expect(duplicateKeys('{"limit": 500, "files": {"a": 600}, "baseline": {"a": 600, "b": 1, "a": 700}}')).toEqual(['"baseline": "a"']);
    expect(duplicateKeys('{"files": {"a\\"b": 1, "a\\"b": 2}}')).toEqual(['"files": "a"b"']);
  });

  it("refuses linked sources and directories", () => {
    const tmp = mkdtempSync(join(tmpdir(), "web-structure-"));
    try {
      const root = join(tmp, "src");
      const outside = join(tmp, "other");
      mkdirSync(root);
      mkdirSync(outside);
      const file = join(outside, "big.tsx");
      writeFileSync(file, lines(900));
      for (const [target, name, type] of [[file, "linked.tsx", "file"], [outside, "linked-dir", "dir"]] as const) {
        const link = join(root, name);
        symlinkSync(target, link, type);
        expect(() => walk(root)).toThrowError(new Error(`unsupported source entry: ${link}`));
        unlinkSync(link);
      }
      expect(walk(root)).toEqual([]);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("keeps the production sources within structure-allowance.json", () => {
    const raw = readRegularFile(join(webRoot, "structure-allowance.json"));
    expect(duplicateKeys(raw), `${LIST} repeats a key; JSON keeps only the last one`).toEqual([]);
    const sources = productionSources();
    // A floor so a walk that misses much of src cannot pass.
    expect(sources.size, "production sources read").toBeGreaterThanOrEqual(150);
    const sizes = new Map([...sources].map(([path, text]) => [path, lineCount(text)]));
    expect(checkRatchet(RATCHET, JSON.parse(raw), sizes)).toEqual([]);
  }, 20_000);
});
