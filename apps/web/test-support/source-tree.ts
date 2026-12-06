/*
 * The production source tree of the dashboard, read for the source checks
 * (src/lib/money-float.test.ts, use-effect-ratchet.test.ts,
 * web-structure.test.ts), and the ratchet rules two of them share. It imports
 * `node:fs`, so it lives outside `src`: the browser bundle, the browser-request
 * scan and the production-source walk below never see it as a dashboard module.
 *
 * A production source is a `.ts` or `.tsx` file under `apps/web/src` that is not
 * a test (`*.test.*`), not a declaration (`.d.ts`), and not a file that
 * `bitop-lock.json` records (the Bitop copy-and-own files, which must stay
 * byte-identical to the registry). Only the recorded paths are exempt: a file
 * added under `src/components/ui/` that the lock does not record is scanned like
 * any other.
 * A symbolic link anywhere under `src` fails the walk, because what it points to
 * would not be read; the lock and the allowance lists must be regular files too.
 */
import { lstatSync, readFileSync, readdirSync } from "node:fs";
import { join, relative, sep } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";

/** `apps/web/`, with a trailing separator. */
export const webRoot = fileURLToPath(new URL("../", import.meta.url));

/** The text of `path`, which must be a regular file: a symbolic link, directory or device throws. */
export function readRegularFile(path: string): string {
  if (!lstatSync(path).isFile()) throw new Error(`not a regular file: ${path}`);
  return readFileSync(path, "utf8");
}

/** Every regular file under `dir`; a link or any other entry type throws. */
export function walk(dir: string, out: string[] = []): string[] {
  if (!lstatSync(dir).isDirectory()) throw new Error(`unsupported source entry: ${dir}`);
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) walk(path, out);
    else if (entry.isFile()) out.push(path);
    else throw new Error(`unsupported source entry: ${path}`);
  }
  return out;
}

/** The paths `bitop-lock.json` records, relative to `apps/web` (`src/...`). */
export function vendoredFiles(root = webRoot): Set<string> {
  const lock = JSON.parse(readRegularFile(join(root, "bitop-lock.json"))) as { items: Record<string, { files: Record<string, string> }> };
  return new Set(Object.values(lock.items).flatMap((item) => Object.keys(item.files)));
}

/** Is `path` (relative to `apps/web`, `/`-separated) a production source? */
export function isProductionSource(path: string, vendored: Set<string>): boolean {
  if (!/\.tsx?$/.test(path) || path.endsWith(".d.ts")) return false;
  if (/\.test\.[^/]*$/.test(path)) return false;
  return !vendored.has(path);
}

/** Path relative to `apps/web` -> text, for every production source, sorted by path. */
export function productionSources(root = webRoot): Map<string, string> {
  const vendored = vendoredFiles(root);
  const sources = new Map<string, string>();
  const paths = walk(join(root, "src"))
    .map((path) => ({ path, rel: relative(root, path).split(sep).join("/") }))
    .filter(({ rel }) => isProductionSource(rel, vendored))
    .sort((a, b) => (a.rel < b.rel ? -1 : a.rel > b.rel ? 1 : 0));
  for (const { path, rel } of paths) sources.set(rel, readFileSync(path, "utf8"));
  return sources;
}

/** Parses a `.ts` or `.tsx` text with parent links set. */
export function parseSource(file: string, text: string): ts.SourceFile {
  const kind = file.endsWith(".tsx") ? ts.ScriptKind.TSX : ts.ScriptKind.TS;
  return ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true, kind);
}

/** Calls `each` on `node` and every node below it, in source order. */
export function visit(node: ts.Node, each: (node: ts.Node) => void): void {
  each(node);
  ts.forEachChild(node, (child) => visit(child, each));
}

/** The lines of a text; a final newline does not start another line. */
export function lineCount(text: string): number {
  const lines = text.split("\n");
  if (lines.at(-1) === "") lines.pop();
  return lines.length;
}

// ---- ratchet -----------------------------------------------------------

/*
 * A ratchet list is a JSON object `{ "limit": n, "files": {path: ceiling},
 * "baseline": {path: ceiling} }`. A file whose measure is above `limit` must be
 * in `files` with a ceiling at or above its measure. `baseline` is the list as
 * it was when the ratchet landed and is only ever edited to delete entries, so a
 * ceiling cannot be raised and a file cannot be added by editing `files` alone:
 *
 * 1. a file above the limit is listed, and is at or under its ceiling;
 * 2. a ceiling is at most `slack` above the measure;
 * 3. a listed file that no longer exists, or is at or under the limit, is
 *    removed from both tables;
 * 4. every `files` entry is in `baseline` at or above the same ceiling, and
 *    every `baseline` entry is still in `files`.
 *
 * Both tables are sorted by path and hold positive whole numbers. Keys written
 * twice are refused from the raw text (`duplicateKeys`), because JSON.parse keeps
 * the last of two equal keys.
 */
export interface Ratchet {
  /** The list's path, for messages. */
  list: string;
  limit: number;
  slack: number;
  /** What is measured, plural: "lines", "useEffect uses". */
  unit: string;
}

const isTable = (value: unknown): value is Record<string, unknown> => typeof value === "object" && value !== null && !Array.isArray(value);
const isSorted = (keys: string[]) => keys.every((key, i) => i === 0 || keys[i - 1] < key);

/** Every problem of `allowance` against `sizes` (path -> measure); empty when the tree passes. */
export function checkRatchet(ratchet: Ratchet, allowance: unknown, sizes: Map<string, number>): string[] {
  const { list, limit, slack, unit } = ratchet;
  const errors: string[] = [];
  if (!isTable(allowance) || allowance.limit !== limit) {
    errors.push(`${list}: "limit" must stay ${limit}. Raising it is not how a file gets smaller.`);
  }
  for (const section of ["files", "baseline"]) {
    const table = isTable(allowance) ? allowance[section] : undefined;
    if (!isTable(table)) {
      errors.push(`${list}: "${section}" must be an object of path -> ceiling.`);
      continue;
    }
    if (!isSorted(Object.keys(table))) errors.push(`${list}: "${section}" must be sorted by path.`);
    for (const [path, ceiling] of Object.entries(table)) {
      if (!Number.isInteger(ceiling) || (ceiling as number) <= 0) errors.push(`${list}: "${section}" entry ${path} must be a positive whole number of ${unit}.`);
    }
  }
  if (errors.length > 0) return errors;
  const files = (allowance as { files: Record<string, number> }).files;
  const baseline = (allowance as { baseline: Record<string, number> }).baseline;

  for (const [path, size] of sizes) {
    if (size <= limit || Object.hasOwn(files, path)) continue;
    errors.push(`${path} has ${size} ${unit}; the limit is ${limit}. Bring it to ${limit} or fewer. Do not add it to ${list}: the list only shrinks.`);
  }
  for (const [path, ceiling] of Object.entries(files)) {
    const size = sizes.get(path);
    if (size === undefined) {
      errors.push(`${path} is listed in ${list} but is not a production source. Remove it from "files" and from "baseline".`);
    } else if (size <= limit) {
      errors.push(`${path} is listed in ${list} but has ${size} ${unit}, within the limit of ${limit}. Remove it from "files" and from "baseline".`);
    } else if (!Object.hasOwn(baseline, path)) {
      errors.push(`${path} is in "files" but not in "baseline" in ${list}: the list can only shrink. Bring the file to ${limit} or fewer ${unit} instead.`);
    } else if (ceiling > baseline[path]) {
      errors.push(`${path}: ceiling ${ceiling} is above its baseline ${baseline[path]} in ${list}. The list can only shrink.`);
    } else if (size > ceiling) {
      errors.push(`${path} has ${size} ${unit}; its ceiling is ${ceiling}. Do not raise the ceiling in ${list}.`);
    } else if (ceiling > size + slack) {
      errors.push(`${path}: ceiling ${ceiling} is more than ${slack} above its ${size} ${unit}. Lower the ceiling to ${size} in "files" in ${list}.`);
    }
  }
  for (const path of Object.keys(baseline)) {
    if (Object.hasOwn(files, path)) continue;
    errors.push(`${path} is in "baseline" but not in "files" in ${list}. Delete it from "baseline": a file taken off the list stays off.`);
  }
  return errors;
}

/**
 * Keys written more than once in the same object of a JSON text, as
 * `"section": "key"` (or `top level: "key"`). The text must be valid JSON.
 */
export function duplicateKeys(text: string): string[] {
  const repeats: string[] = [];
  const open: { name: string | undefined; keys: Set<string>; wantsKey: boolean; isObject: boolean }[] = [];
  let last: string | undefined;
  for (const [token] of text.matchAll(/"(?:[^"\\]|\\.)*"|[{}[\],:]/g)) {
    if (token === "{" || token === "[") {
      open.push({ name: last, keys: new Set(), wantsKey: token === "{", isObject: token === "{" });
      continue;
    }
    const here = open.at(-1);
    if (!here) continue;
    if (token === "}" || token === "]") open.pop();
    else if (token === ",") here.wantsKey = here.isObject;
    else if (token === ":") here.wantsKey = false;
    else if (here.wantsKey) {
      last = JSON.parse(token) as string;
      if (here.keys.has(last)) repeats.push(`${open.length === 1 ? "top level" : `"${here.name}"`}: "${last}"`);
      here.keys.add(last);
    }
  }
  return repeats;
}
