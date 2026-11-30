// Runs one SDK inventory file (docs/sdk-inventory, #562) through the official
// OpenAI Node SDK against a loopback gateway whose mock upstream echoes the
// request it received as the reply's text. Prints one JSON report on stdout;
// a failure lists the row, the case and what happened instead. Never run
// against a provider: the base URL must be an explicit loopback fixture.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import OpenAI from "openai";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const base = process.env.SDK_TEST_BASE_URL;
const key = process.env.SDK_TEST_API_KEY;
const file = process.env.SDK_INVENTORY_FILE;
assert.ok(base && key && file, "explicit fixture URL, key and inventory file required");
const url = new URL(base);
assert.equal(url.protocol, "http:");
assert.equal(url.hostname, "127.0.0.1");
assert.ok(url.port);

const SDK = "openai-node";
const inventory = JSON.parse(readFileSync(file, "utf8"));
const surface = inventory.surfaces[SDK];
assert.ok(surface, `${file}: no ${SDK} surface`);
// The rows were written for one SDK version: a different installed one fails.
const installed = JSON.parse(readFileSync(join(root, "node_modules/openai/package.json"), "utf8")).version;
assert.equal(surface.package, `openai@${installed}`, `${file}: written for ${surface.package}`);
const client = new OpenAI({ apiKey: key, baseURL: `${base}/v1`, maxRetries: 0 });
const failures = [];
let accepted = 0;
let refused = 0;

// The SDK's documented request surface, read from its installed type
// declarations: the members of each params interface the inventory names
// (`interfaces`: a field prefix → one or more interfaces, `Namespace.Name`
// for a nested one) and the discriminator of each member of each union it
// names (`unions`: a field → a union type, or `{union, by}` when members are
// told apart by another field than `type`, such as a message's `role`; one row
// `field[value]` per member). An SDK update that documents something new fails
// here until the inventory has a row for it. Comments are removed first: their
// text holds braces and colons that are not declarations.
const sources = surface.declarations.map((f) => readFileSync(join(root, f), "utf8")
  .replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, ""));
function block(source, from) {
  const open = source.indexOf("{", from);
  let depth = 0;
  for (let i = open; i < source.length; i++) {
    if (source[i] === "{") depth++;
    if (source[i] === "}" && --depth === 0) return source.slice(open, i + 1);
  }
  throw new Error("unbalanced declarations");
}
function find(name) {
  const scopes = name.split(".");
  const inner = scopes.pop();
  search: for (const source of sources) {
    let text = source;
    for (const scope of scopes) {
      const at = text.search(new RegExp(`(export )?(declare )?namespace ${scope} \\{`));
      if (at < 0) continue search;
      text = block(text, at);
    }
    const at = text.search(new RegExp(`(export )?interface ${inner} \\{`));
    if (at >= 0) return block(text, at);
  }
  throw new Error(`${name} is in none of ${surface.declarations}`);
}
function members(name) {
  const fields = [];
  let depth = 0;
  for (const line of find(name).split("\n")) {
    const member = depth === 1 && line.match(/^\s*([a-z0-9_]+)\??:\s*(.*)$/);
    if (member) fields.push([member[1], member[2]]);
    for (const c of line) {
      if (c === "{") depth++;
      if (c === "}") depth--;
    }
  }
  assert.ok(fields.length > 0, `${name}: no fields read`);
  return fields;
}
function union(name) {
  for (const source of sources) {
    const found = source.match(new RegExp(`export type ${name} = ([^;]+);`));
    if (found) return found[1].split("|").map((m) => m.trim().replace(/^Shared\./, ""));
  }
  throw new Error(`union ${name} is in none of ${surface.declarations}`);
}
const rowFields = inventory.rows.map((r) => r.field);
const covers = (field) => rowFields.some((f) => f === field || [".", "[", " "].some((s) => f.startsWith(field + s)));
const required = [];
for (const [prefix, names] of Object.entries(surface.interfaces ?? {})) {
  for (const name of [names].flat()) {
    for (const [member] of members(name)) required.push([prefix ? `${prefix}.${member}` : member, name]);
  }
}
for (const [field, spec] of Object.entries(surface.unions ?? {})) {
  const { union: name, by = "type" } = typeof spec === "string" ? { union: spec } : spec;
  for (const member of union(name)) {
    const value = members(member).find(([k]) => k === by)?.[1].match(/'([a-z_0-9]+)'/)?.[1];
    assert.ok(value, `${member}: no ${by} literal`);
    required.push([`${field}[${value}]`, member]);
  }
}
for (const [field, name] of required) {
  if (!covers(field)) failures.push({ row: field, problem: `${SDK} documents \`${field}\` (${name}); the inventory has no row for it` });
}

function at(value, path) {
  for (const part of path.split(".")) {
    if (value === undefined || value === null) return undefined;
    value = value[part];
  }
  return value;
}
// `upstream`: dotted paths into the body the provider received; "$absent"
// means the key is not there.
// JSON with sorted keys: object member order is not part of the contract.
const canonical = (v) => JSON.stringify(v, (_, x) => x && typeof x === "object" && !Array.isArray(x)
  ? Object.fromEntries(Object.entries(x).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))) : x);
function checkUpstream(sent, expected) {
  for (const [path, want] of Object.entries(expected ?? {})) {
    const got = at(sent, path);
    if (want === "$absent" ? got !== undefined : canonical(got) !== canonical(want)) {
      return `upstream ${path}: expected ${JSON.stringify(want)}, got ${JSON.stringify(got)}`;
    }
  }
  return null;
}
const path = surface.call.split(".");
const owner = path.slice(0, -1).reduce((o, k) => o[k], client);
const call = (body) => owner[path.at(-1)](body);

// The upstream request the reply echoes, after the SDK parsed the reply.
async function received(value, streamed) {
  if (inventory.kind === "chat") {
    if (!streamed) {
      assert.equal(value.object, "chat.completion");
      assert.equal(value.choices[0].finish_reason, "stop");
      return JSON.parse(value.choices[0].message.content);
    }
    let text = "";
    let finished = 0;
    for await (const chunk of value) {
      text += chunk.choices[0]?.delta?.content ?? "";
      if (chunk.choices[0]?.finish_reason === "stop") finished++;
    }
    assert.equal(finished, 1, "one terminal chunk");
    return JSON.parse(text);
  }
  if (!streamed) {
    assert.equal(value.object, "response");
    assert.equal(value.status, "completed");
    return JSON.parse(value.output_text);
  }
  let text = "";
  let completed = 0;
  for await (const event of value) {
    assert.ok(!["error", "response.failed"].includes(event.type), event.type);
    if (event.type === "response.output_text.delta") text += event.delta;
    if (event.type === "response.completed") completed++;
  }
  assert.equal(completed, 1, "one response.completed");
  return JSON.parse(text);
}

for (const row of inventory.rows) {
  for (const [index, c] of (row.cases ?? []).entries()) {
    const body = structuredClone({ ...inventory.base, ...c.set });
    const where = { row: row.field, case: index, set: c.set };
    try {
      const value = await call(body);
      const sent = await received(value, body.stream === true);
      if (c.expect !== "accepted") {
        failures.push({ ...where, problem: "accepted; the inventory says refused", upstream: sent });
        continue;
      }
      accepted++;
      const problem = checkUpstream(sent, c.upstream);
      if (problem) failures.push({ ...where, problem });
    } catch (error) {
      if (!(error instanceof OpenAI.APIError)) {
        failures.push({ ...where, problem: `not an API error: ${error?.message ?? error}` });
        continue;
      }
      const observed = { status: error.status, type: error.type, code: error.code, param: error.param, message: error.message };
      if (c.expect !== "refused") {
        failures.push({ ...where, problem: "refused; the inventory says accepted", observed });
        continue;
      }
      refused++;
      const want = c.error;
      if (observed.status !== want.status || observed.type !== want.type
          || observed.code !== want.code || (observed.param ?? null) !== want.param) {
        failures.push({ ...where, problem: "refused with another error", expected: want, observed });
      }
    }
  }
}
process.stdout.write(JSON.stringify({ sdk: SDK, accepted, refused, failures }));
