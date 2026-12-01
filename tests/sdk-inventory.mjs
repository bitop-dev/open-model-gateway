// Runs one SDK inventory file (docs/sdk-inventory, #562) through the official
// OpenAI Node SDK against a loopback gateway in front of a recording mock
// upstream. Prints one JSON report on stdout; a failure lists the row, the
// case and what happened instead. Never run against a provider: both URLs must
// be explicit loopback fixtures.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import OpenAI, { toFile } from "openai";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const base = process.env.SDK_TEST_BASE_URL;
const upstream = process.env.SDK_TEST_UPSTREAM_URL;
const key = process.env.SDK_TEST_API_KEY;
const file = process.env.SDK_INVENTORY_FILE;
assert.ok(base && upstream && key && file, "explicit fixture URLs, key and inventory file required");
for (const fixture of [base, upstream]) {
  const url = new URL(fixture);
  assert.equal(url.protocol, "http:");
  assert.equal(url.hostname, "127.0.0.1");
  assert.ok(url.port);
}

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
let dispatched = 0;

// The SDK's documented request surface, read from its installed type
// declarations: the members of each params interface the inventory names
// (`interfaces`: a field prefix → one or more interfaces, `Namespace.Name`
// for a nested one, members of the interfaces it `extends` included) and the
// discriminator of each member of each union it names (`unions`: a field → a
// union type, or `{union, by}` when members are told apart by another field
// than `type`, such as a message's `role`; one row `field[value]` per member).
// An SDK update that documents something new fails here until the inventory
// has a row for it. Comments are removed first: their text holds braces and
// colons that are not declarations.
const sources = surface.declarations.map((f) => readFileSync(join(root, f), "utf8")
  .replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, ""));
function block(source, from) {
  const open = source.indexOf("{", from);
  let depth = 0;
  for (let i = open; i < source.length; i++) {
    if (source[i] === "{") depth++;
    if (source[i] === "}" && --depth === 0) return [source.slice(from, open), source.slice(open, i + 1)];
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
      text = block(text, at)[1];
    }
    const at = text.search(new RegExp(`(export )?interface ${inner}(<[^{]*>)?( extends [^{]+)? \\{`));
    if (at >= 0) return block(text, at);
  }
  throw new Error(`${name} is in none of ${surface.declarations}`);
}
// The interfaces a declaration `extends`, by name: its own type parameters
// and each parent's type arguments are skipped by depth, so `A<B, C>, D` is
// two parents, `A` and `D`.
function parents(head) {
  let depth = 0;
  let kept = "";
  for (const c of head.replace(/^\s*(export )?(declare )?interface [A-Za-z0-9_]+/, "")) {
    if (c === "<") depth++;
    else if (c === ">") depth--;
    else if (depth === 0) kept += c === "," ? "\n" : c;
  }
  kept = kept.trim();
  if (!kept.startsWith("extends ")) return [];
  return kept.slice("extends ".length).split("\n").map((p) => p.trim()).filter(Boolean);
}
function members(name) {
  const [head, body] = find(name);
  const fields = parents(head).flatMap(members);
  let depth = 0;
  for (const line of body.split("\n")) {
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
// JSON with sorted keys: object member order is not part of the contract.
const canonical = (v) => JSON.stringify(v, (_, x) => x && typeof x === "object" && !Array.isArray(x)
  ? Object.fromEntries(Object.entries(x).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))) : x);
// `expected`: dotted paths into `actual` and the value each must have;
// "$absent" means the key is not there, "$present" that it is,
// `{"$not": value}` any value but that one, and `{"$prefix": text}` a string
// that starts with that text.
function compare(label, actual, expected) {
  for (const [path, want] of Object.entries(expected ?? {})) {
    const got = at(actual, path);
    const only = (k) => want && typeof want === "object" && !Array.isArray(want) && Object.keys(want).length === 1 && k in want;
    const ok = want === "$absent" ? got === undefined
      : want === "$present" ? got !== undefined
        : only("$not") ? got !== undefined && canonical(got) !== canonical(want.$not)
          : only("$prefix") ? typeof got === "string" && got.startsWith(want.$prefix)
            : canonical(got) === canonical(want);
    if (!ok) return `${label} ${path}: expected ${JSON.stringify(want)}, got ${JSON.stringify(got)}`;
  }
  return null;
}

// What the mock upstream has received: how many requests, and the last body.
async function received() {
  const reply = await fetch(`${upstream}/__inventory/received`);
  assert.equal(reply.status, 200);
  return reply.json();
}

// `fixtures`: requests made once, before the cases, whose results the cases
// name: `{"bind": "$file", "call": "files.create", "args": {…}, "take": "id"}`
// makes "$file" in a case stand for the created object's `id`. An argument
// `{"$upload": {"name", "text" | "base64"}}` is a file of that name and content.
const bound = {};
const owner = (call) => call.split(".").slice(0, -1).reduce((o, k) => o[k], client);
async function upload(value) {
  if (Array.isArray(value)) return Promise.all(value.map(upload));
  if (!value || typeof value !== "object") return typeof value === "string" && Object.hasOwn(bound, value) ? bound[value] : value;
  if (value.$upload) {
    const { name, text, base64 } = value.$upload;
    return toFile(base64 === undefined ? Buffer.from(text, "utf8") : Buffer.from(base64, "base64"), name);
  }
  return Object.fromEntries(await Promise.all(Object.entries(value).map(async ([k, v]) => [k, await upload(v)])));
}
// What the fixtures send the upstream (creating a video, for one) is counted
// apart from the cases.
const beforeFixtures = (await received()).count;
for (const fixture of inventory.fixtures ?? []) {
  const made = await owner(fixture.call)[fixture.call.split(".").at(-1)](await upload(fixture.args));
  bound[fixture.bind] = made[fixture.take];
  assert.ok(bound[fixture.bind], `fixture ${fixture.bind}: no ${fixture.take}`);
}

const fixtureRequests = (await received()).count - beforeFixtures;

// One call of the endpoint's SDK method: path parameters (`path`, in order)
// first, then the body or query, as the SDK takes them.
const method = surface.call.split(".").at(-1);
async function call(body) {
  const args = (surface.path ?? []).map((name) => {
    const value = body[name];
    delete body[name];
    return value;
  });
  // A call with path parameters takes no body or query unless the surface
  // says so (`rest`): anything left would reach the SDK as request options,
  // which it drops.
  if (args.length > 0 && !surface.rest) assert.deepEqual(Object.keys(body), [], `${surface.call}: fields besides its path`);
  const rest = Object.keys(body).length > 0 ? [body] : [];
  return owner(surface.call)[method](...args, ...rest);
}

// The SDK's parsed result as JSON, after reading a stream to its end.
async function result(value, streamed) {
  switch (inventory.kind) {
    case "chat":
      if (!streamed) return JSON.parse(JSON.stringify(value));
      {
        let finished = 0;
        for await (const chunk of value) if (chunk.choices[0]?.finish_reason === "stop") finished++;
        assert.equal(finished, 1, "one terminal chunk");
        return { stream: "ended" };
      }
    case "responses":
      if (!streamed) return JSON.parse(JSON.stringify(value));
      {
        let completed = 0;
        for await (const event of value) {
          assert.ok(!["error", "response.failed"].includes(event.type), event.type);
          if (event.type === "response.completed") completed++;
        }
        assert.equal(completed, 1, "one response.completed");
        return { stream: "ended" };
      }
    case "page":
      return { data: JSON.parse(JSON.stringify(value.data)), has_more: value.has_more ?? null };
    case "content":
      return { text: await value.text() };
    case "bytes":
      return { length: (await value.arrayBuffer()).byteLength, content_type: value.headers.get("content-type") };
    default:
      // A plain-text answer (a transcription as `text`) is `{text}`.
      return typeof value === "string" ? { text: value } : JSON.parse(JSON.stringify(value));
  }
}
const substitute = (value) => JSON.parse(JSON.stringify(value), (_, v) => (typeof v === "string" && Object.hasOwn(bound, v) ? bound[v] : v));

for (const row of inventory.rows) {
  for (const [index, c] of (row.cases ?? []).entries()) {
    const body = await upload(substitute({ ...inventory.base, ...c.set }));
    const where = { row: row.field, case: index, set: c.set };
    const before = (await received()).count;
    let outcome;
    try {
      outcome = { value: await result(await call(body), body.stream === true) };
    } catch (error) {
      outcome = { error };
    }
    const after = await received();
    const reached = after.count - before;
    if (reached !== (c.upstream ? 1 : 0)) {
      failures.push({ ...where, problem: `${reached} upstream requests; the inventory says ${c.upstream ? 1 : 0}` });
    }
    dispatched += reached;
    if (outcome.error) {
      const { error } = outcome;
      // An `APIError` without a status (`APIConnectionError`) got no HTTP
      // answer: the connection failed, which is not a refusal.
      if (!(error instanceof OpenAI.APIError) || error.status === undefined) {
        const cause = error?.cause ? `: ${error.cause.code ?? ""} ${error.cause.message ?? error.cause}` : "";
        failures.push({ ...where, problem: `not an API error: ${error?.constructor?.name ?? typeof error}: ${error?.message ?? error}${cause}` });
        continue;
      }
      // `message` is the API body's own, not the SDK's rendering of it.
      const observed = { status: error.status, type: error.type ?? null, code: error.code ?? null, param: error.param ?? null, message: error.error?.message ?? null };
      if (c.expect !== "refused") {
        failures.push({ ...where, problem: "refused; the inventory says accepted", observed });
        continue;
      }
      refused++;
      const want = c.error;
      // A refusal's `message` is compared only where the inventory states one.
      if (observed.status !== want.status || observed.type !== want.type
          || observed.code !== want.code || observed.param !== want.param
          || ("message" in want && observed.message !== want.message)) {
        failures.push({ ...where, problem: "refused with another error", expected: want, observed });
      }
      continue;
    }
    if (c.expect !== "accepted") {
      failures.push({ ...where, problem: "accepted; the inventory says refused", response: outcome.value });
      continue;
    }
    accepted++;
    const problem = (c.upstream && compare("upstream", after.last, substitute(c.upstream)))
      || compare("response", outcome.value, c.response && substitute(c.response));
    if (problem) failures.push({ ...where, problem });
  }
}
process.stdout.write(JSON.stringify({ sdk: SDK, accepted, refused, dispatched, fixtures: fixtureRequests, failures }));
