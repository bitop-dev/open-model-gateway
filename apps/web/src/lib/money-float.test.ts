import ts from "typescript";
import { describe, expect, it } from "vitest";
import { parseSource, productionSources, visit } from "../../test-support/source-tree";

/*
 * Money is never a float (AGENTS.md: "Monetary API values are integer micro-USD
 * strings, never JavaScript/Rust floats"). The dashboard's side of the Rust
 * rule `source_rules::money_float`: money is parsed, compared, summed and
 * formatted with BigInt and decimal strings, because a JavaScript number rounds
 * past 2^53 and cannot hold 0.1 exactly.
 *
 * The production sources (test-support/source-tree.ts) are parsed with the
 * TypeScript parser, so strings, comments and JSX text are never read as code.
 * Two scopes:
 *
 * 1. every file whose path names a money concept (MONEY_PATHS, matched anywhere
 *    in the lowercase path), whole file;
 * 2. in any other file, a function, method, accessor, class or variable whose
 *    name has a money word (MONEY_WORDS, the name split at `_`, `-`, digits and
 *    lower-to-upper case changes), with everything inside it; also an object
 *    key with a money name (`budgetUsd: ...`) or a function value. A name may be
 *    written as an identifier, a string or a computed string (`["totalCost"]()`).
 *
 * In scope, these are refused (each one a "kind"), read directly, through a
 * global object (`globalThis.`, `window.`, `self.`, `global.`), or through an
 * alias the file declares anywhere, in or out of money scope (`const toNumber =
 * Number`, `const { round } = Math`, `const M = globalThis.Math`):
 *
 * - `parseFloat`, read in any way (`parseFloat(x)`, `Number.parseFloat(x)`,
 *   `xs.map(parseFloat)`, `parseFloat.call(null, x)`, any `x.parseFloat`);
 * - `Number` as a conversion: `Number(x)`, `new Number(x)`, `Number.call`,
 *   `.apply` or `.bind`, or `Number` passed as a value; its other static members
 *   (`Number.isInteger`) are not conversions;
 * - unary `+` on anything but a numeric literal (`+text`);
 * - `Math.round`, `Math.floor`, `Math.ceil`, `Math.trunc`, `Math.abs`,
 *   `Math.pow`, read in any way;
 * - `.toFixed` and `.toPrecision` (they round a float to text);
 * - a numeric literal that is not an integer: a decimal point or an exponent
 *   (`0.5`, `1e-6`, `1e3`), in decimal form (hex, octal and binary literals
 *   are integers).
 *
 * Anything found must be on ALLOWED, one entry per (file, scope, kind) with its
 * exact count and reason; an entry that no longer matches, or whose count
 * differs, fails. The scope is the chain of named items around the hit
 * (`Outer.inner`), or `(top level)`.
 *
 * Cannot see: a float made by arithmetic on numbers (`a / b`), which needs
 * types; money in a function that names no money word in a file that names no
 * money concept; a global reached through something other than a declared name
 * (`Reflect.get(globalThis, "Number")`, a function's return value, an object
 * property holding `Math.round`, a key built at run time); integer rounding
 * mistakes in BigInt code. Aliases are matched by name, not by scope, so a
 * parameter that reuses an alias's name is refused for review, never missed.
 */

const MONEY_PATHS = ["pricing", "price", "cost", "budget", "spend", "billing", "invoice", "reconcil", "ledger", "microusd", "usage"];

/** The Rust rule's identifier words, so both sides scope the same names. */
const MONEY_WORDS = new Set(["micro", "microusd", "micros", "usd", "cost", "costs", "price", "prices", "priced", "pricing", "spend", "spent", "budget", "budgets", "charge", "charged", "billing", "invoice"]);

const MATH_ROUNDING = new Set(["round", "floor", "ceil", "trunc", "abs", "pow"]);
const FLOAT_TEXT = new Set(["toFixed", "toPrecision"]);

/**
 * (file, scope, kind, count, reason): reviewed numbers in money scope. None of them
 * is an amount of money: each counts, positions or times something, and the
 * money next to it stays a BigInt or a decimal string.
 */
const ALLOWED: [file: string, scope: string, kind: string, count: number, reason: string][] = [
  ["src/components/price-editor.tsx", "MeterEditor", "Number", 1, "the selected billing unit's batch size, a whole count of units, not an amount"],
  ["src/components/templates/budget-ring.tsx", "BudgetRing", "float literal", 1, "warningAt = 0.8, the default warning share of the ring; the share itself is compared in BigInt basis points"],
  ["src/components/templates/budget-ring.tsx", "BudgetRing.level", "Math.round", 1, "the warning share (0.8) as whole basis points, compared with the BigInt share of used/limit"],
  ["src/components/templates/budget-ring.tsx", "BudgetRing.fraction", "Number", 1, "basis points (0..10000) as the ring's drawn fraction; the label stays the exact BigInt share"],
  ["src/components/templates/budget-ring.tsx", "BudgetRing.meter", "Number", 1, "basis points as aria-valuenow for the meter role; aria-valuetext carries the exact amounts"],
  ["src/components/templates/budget-ring.tsx", "BudgetRing", "toFixed", 2, "SVG stroke-dash lengths of the ring's circumference, geometry only"],
  ["src/components/templates/usage-bar.tsx", "UsageBar", "float literal", 1, "warningAt = 0.8, the default warning share of the bar; the share itself is compared in BigInt basis points"],
  ["src/components/templates/usage-bar.tsx", "UsageBar.value", "Number", 1, "capped basis points as the bar's width; the visible and announced amounts stay exact strings"],
  ["src/lib/alerts.ts", "unknownCostNote.n", "Number", 1, "a count of requests with unknown cost, checked as a safe integer before it is shown"],
  ["src/lib/governance.ts", "priceBody", "Number", 2, "input and output token ceilings (safe integers validated by integerField), not amounts"],
  ["src/lib/governance.ts", "priceFields.validate.inputLimit", "Number", 1, "the input token ceiling, validated as a safe integer, widened to BigInt before any money arithmetic"],
  ["src/lib/governance.ts", "priceFields.validate.outputLimit", "Number", 1, "the output token ceiling, validated as a safe integer, widened to BigInt before any money arithmetic"],
  ["src/lib/pricing.ts", "metersFromLines", "Number", 2, "booleans as 0/1 for a sort comparator (base row before tiers), not amounts"],
  ["src/lib/pricing.ts", "draftBody.line", "Number", 1, "min_prompt_tokens, a token threshold validated as digits, not an amount"],
  ["src/lib/pricing.ts", "draftBody", "Number", 2, "input and output token ceilings validated as digits, not amounts"],
  ["src/lib/provider-cost-writes.ts", "exactUtcDay", "unary +", 3, "hours, minutes and seconds of an RFC 3339 timestamp (two-digit fields) for range checks"],
  ["src/lib/provider-cost-writes.ts", "exactUtcDay.h", "unary +", 1, "the two-digit hour of a UTC offset"],
  ["src/lib/provider-cost-writes.ts", "exactUtcDay.m", "unary +", 1, "the two-digit minute of a UTC offset"],
  ["src/lib/provider-cost-writes.ts", "exactUtcDay.utcSeconds", "unary +", 3, "hours, minutes and seconds of a timestamp as whole seconds of the day"],
  ["src/lib/provider-cost-writes.ts", "exactUtcDay.micros", "unary +", 1, "the first six fractional-second digits as whole microseconds of time, not micro-USD"],
  ["src/lib/provider-cost-writes.ts", "exactUtcDay", "Math.floor", 1, "whole UTC days from whole seconds (floor toward the earlier day for negative offsets)"],
  ["src/lib/usage.ts", "daysBetween", "Math.round", 1, "whole days between two UTC midnights, a period length"],
  ["src/lib/usage.ts", "pivotFromUsageSearch.top", "Number", 2, "the explore table's top-N row count from the URL, checked against the fixed choices"],
  ["src/lib/usage.ts", "chartNumber.n", "Number", 1, "a chart coordinate, a display approximation for plotting only: an f64 loses precision past 2^53 (well below i64::MAX), so labels map each coordinate back to its exact decimal string (chartLabeler); never a billing or ledger value"],
  ["src/lib/usage.ts", "chartLabel", "Math.round", 2, "display approximations of a drawn coordinate: a rounded rate percentage, and the blended-rate fallback text where no exact label maps back (f64 precision loss near i64::MAX is accepted for plotting); never a billing or ledger value"],
  ["src/lib/usage.ts", "chartLabel.n", "Math.round", 1, "axis text for a drawn coordinate; only safe integers are formatted, larger ones say they cannot be charted exactly"],
  ["src/pages/model-catalog.tsx", "pricedCount", "Number", 1, "a count of priced routes, validated as digits"],
  ["src/pages/model-catalog.tsx", "WorkspacePrices", "Number", 1, "a count of routes, compared with 1 to say \"from\" before the cheapest price"],
  ["src/pages/usage/explore.tsx", "UsageExploreTab.controls", "Number", 1, "the selected top-N row count of the explore table"],
  ["src/pages/usage/provider-cost-manager.tsx", "BindingForm", "Number", 1, "the index of the selected option in a select element"],
];

type Kind = "parseFloat" | "Number" | "unary +" | `Math.${string}` | "toFixed" | "toPrecision" | "float literal";

interface Hit {
  file: string;
  line: number;
  scope: string;
  kind: Kind;
  text: string;
}

/** Lowercase words of an identifier: `formatMicroUsd` -> format, micro, usd; `MAX_MICROUSD` -> max, microusd. */
export function nameWords(name: string): string[] {
  return name
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .replace(/([A-Z]+)([A-Z][a-z])/g, "$1 $2")
    .split(/[^A-Za-z]+/)
    .filter(Boolean)
    .map((word) => word.toLowerCase());
}

const moneyName = (name: string) => nameWords(name).some((word) => MONEY_WORDS.has(word));
const moneyPath = (file: string) => MONEY_PATHS.some((word) => file.toLowerCase().includes(word));

/** The text of a declared name: an identifier, a string, a private name, or a computed string (`["totalCost"]`). */
function nameText(name: ts.Node | undefined): string | undefined {
  if (!name) return undefined;
  if (ts.isIdentifier(name) || ts.isStringLiteralLike(name) || ts.isPrivateIdentifier(name)) return name.text;
  if (ts.isComputedPropertyName(name)) {
    const key = unwrap(name.expression);
    if (ts.isStringLiteralLike(key)) return key.text;
  }
  return undefined;
}

/** The name a declaration gives its scope, if it is one of the scoped item kinds. */
function itemName(node: ts.Node): string | undefined {
  if (
    ts.isFunctionDeclaration(node) ||
    ts.isMethodDeclaration(node) ||
    ts.isGetAccessorDeclaration(node) ||
    ts.isSetAccessorDeclaration(node) ||
    ts.isClassDeclaration(node) ||
    ts.isVariableDeclaration(node) ||
    ts.isPropertyDeclaration(node)
  ) {
    return nameText(node.name);
  }
  // An object key names a scope when its value is a function, or when the key itself is a money name (`budgetUsd: ...`).
  if (ts.isPropertyAssignment(node)) {
    const name = nameText(node.name);
    if (ts.isFunctionLike(node.initializer) || ts.isArrowFunction(node.initializer) || (name !== undefined && moneyName(name))) return name;
  }
  return undefined;
}

function unwrap(expression: ts.Expression): ts.Expression {
  let current = expression;
  while (ts.isParenthesizedExpression(current) || ts.isAsExpression(current) || ts.isNonNullExpression(current) || ts.isSatisfiesExpression(current)) {
    current = current.expression;
  }
  return current;
}

/** `x.name` or `x["name"]`: the member name, else undefined. */
function memberName(node: ts.Node): string | undefined {
  if (ts.isPropertyAccessExpression(node)) return node.name.text;
  if (ts.isElementAccessExpression(node) && ts.isStringLiteralLike(node.argumentExpression)) return node.argumentExpression.text;
  return undefined;
}

/** The global objects a global can be read through: `globalThis.Number`, `window.Math.round`, `self.parseFloat`. */
const GLOBAL_OBJECTS = new Set(["globalThis", "window", "self", "global"]);
const CALLERS = new Set(["call", "apply", "bind"]);

/** What an expression may stand for: a global object, `Number`, `Math`, `parseFloat` or one `Math` rounding function. */
type Target = "global" | "Number" | "Math" | "parseFloat" | `Math.${string}`;
/** Names declared anywhere in the file as a target (`const toNumber = Number`, `const { round } = Math`). */
type Aliases = Map<string, Target>;

function memberTarget(base: Target, name: string): Target | undefined {
  if (base === "global") {
    if (name === "parseFloat" || name === "Number" || name === "Math") return name;
    if (GLOBAL_OBJECTS.has(name)) return "global";
  }
  if (base === "Number" && name === "parseFloat") return "parseFloat";
  if (base === "Math" && MATH_ROUNDING.has(name)) return `Math.${name}`;
  return undefined;
}

/** The target `expression` reads, through global objects, members and the file's aliases. */
function resolve(expression: ts.Expression, aliases: Aliases): Target | undefined {
  const e = unwrap(expression);
  if (ts.isIdentifier(e)) {
    const alias = aliases.get(e.text);
    if (alias) return alias;
    if (e.text === "parseFloat" || e.text === "Number" || e.text === "Math") return e.text;
    return GLOBAL_OBJECTS.has(e.text) ? "global" : undefined;
  }
  const member = memberName(e);
  if (member === undefined || !(ts.isPropertyAccessExpression(e) || ts.isElementAccessExpression(e))) return undefined;
  const base = resolve(e.expression, aliases);
  return base && memberTarget(base, member);
}

/**
 * Every name the file declares as a target, wherever it is declared, by plain
 * assignment or destructuring, followed through aliases of aliases. Matched by
 * name, not by scope: a parameter that reuses an alias's name is read as the
 * alias (a refusal to review, never a miss).
 */
export function aliasesOf(source: ts.SourceFile): Aliases {
  const aliases: Aliases = new Map();
  const bind = (name: ts.BindingName, target: Target | undefined) => {
    if (!target) return;
    if (ts.isIdentifier(name)) {
      if (aliases.get(name.text) !== target) {
        aliases.set(name.text, target);
        changed = true;
      }
      return;
    }
    if (!ts.isObjectBindingPattern(name)) return;
    for (const element of name.elements) {
      const key = nameText(element.propertyName ?? element.name);
      if (key !== undefined) bind(element.name, memberTarget(target, key));
    }
  };
  let changed = true;
  while (changed) {
    changed = false;
    visit(source, (node) => {
      if (ts.isVariableDeclaration(node) && node.initializer) bind(node.name, resolve(node.initializer, aliases));
    });
  }
  return aliases;
}

/** Is `node` a name being declared, a member name, a key or a type, rather than a read? */
function isNameOnly(node: ts.Identifier): boolean {
  const parent = node.parent;
  if (ts.isPropertyAccessExpression(parent) && parent.name === node) return true;
  if ((ts.isPropertyAssignment(parent) || ts.isPropertySignature(parent) || ts.isPropertyDeclaration(parent) || ts.isMethodDeclaration(parent)) && parent.name === node) return true;
  if (ts.isImportSpecifier(parent) || ts.isExportSpecifier(parent) || ts.isImportClause(parent)) return true;
  if ((ts.isVariableDeclaration(parent) || ts.isFunctionDeclaration(parent) || ts.isParameter(parent)) && parent.name === node) return true;
  if (ts.isBindingElement(parent) && (parent.name === node || parent.propertyName === node)) return true;
  return ts.isTypeReferenceNode(parent) || ts.isTypeQueryNode(parent) || ts.isQualifiedName(parent);
}

/** The forbidden kind `node` is, if any. A read is judged at its outermost access, so each read counts once. */
function kindOf(node: ts.Node, aliases: Aliases): Kind | undefined {
  if (ts.isNumericLiteral(node)) {
    const text = node.getText();
    return !/^0[xXbBoO]/.test(text) && /[.eE]/.test(text) ? "float literal" : undefined;
  }
  if (ts.isPrefixUnaryExpression(node) && node.operator === ts.SyntaxKind.PlusToken) {
    return ts.isNumericLiteral(unwrap(node.operand)) ? undefined : "unary +";
  }
  let target: Target | undefined;
  if (ts.isPropertyAccessExpression(node) || ts.isElementAccessExpression(node)) {
    const member = memberName(node);
    if (member === undefined) return undefined;
    if (FLOAT_TEXT.has(member)) return member as Kind;
    // Any `.parseFloat`, whatever it is read from.
    if (member === "parseFloat") return "parseFloat";
    target = resolve(node, aliases);
  } else if (ts.isIdentifier(node) && !isNameOnly(node)) {
    target = resolve(node, aliases);
  }
  if (target === "parseFloat" || target?.startsWith("Math.")) return target as Kind;
  if (target === "Number") {
    // `Number.isInteger(x)`, `Number.MAX_SAFE_INTEGER`: a static member, not a conversion. `Number.call(...)` is one.
    const parent = node.parent;
    if ((ts.isPropertyAccessExpression(parent) || ts.isElementAccessExpression(parent)) && parent.expression === node) {
      const member = memberName(parent);
      return member !== undefined && CALLERS.has(member) ? "Number" : undefined;
    }
    return "Number";
  }
  return undefined;
}

/** Every forbidden construct in money scope in one source text. */
export function scanMoney(file: string, text: string): Hit[] {
  const source = parseSource(file, text);
  const aliases = aliasesOf(source);
  const wholeFile = moneyPath(file);
  const hits: Hit[] = [];
  const walk = (node: ts.Node, names: string[], inMoney: boolean) => {
    const name = itemName(node);
    const here = name === undefined ? names : [...names, name];
    const money = inMoney || (name !== undefined && moneyName(name));
    if (money) {
      const kind = kindOf(node, aliases);
      if (kind) {
        hits.push({
          file,
          line: source.getLineAndCharacterOfPosition(node.getStart(source)).line + 1,
          scope: here.length > 0 ? here.join(".") : "(top level)",
          kind,
          text: node.getText(source).slice(0, 80),
        });
      }
    }
    ts.forEachChild(node, (child) => walk(child, here, money));
  };
  walk(source, [], wholeFile);
  return hits;
}

/** (file | scope | kind) -> count. */
function tally(hits: Hit[]): Map<string, number> {
  const counts = new Map<string, number>();
  for (const hit of hits) {
    const key = `${hit.file} | ${hit.scope} | ${hit.kind}`;
    counts.set(key, (counts.get(key) ?? 0) + 1);
  }
  return counts;
}

/** Problems of `hits` against an allowlist: unlisted kinds, wrong counts and stale entries. */
export function checkAllowed(hits: Hit[], allowed: typeof ALLOWED): string[] {
  const counts = tally(hits);
  const errors: string[] = [];
  const listed = new Set<string>();
  for (const [file, scope, kind, count, reason] of allowed) {
    const key = `${file} | ${scope} | ${kind}`;
    if (listed.has(key)) errors.push(`allowlist entry listed twice: ${key}`);
    listed.add(key);
    if (reason.length < 20) errors.push(`allowlist entry without a reason: ${key}`);
    const found = counts.get(key) ?? 0;
    if (found === 0) errors.push(`stale allowlist entry (nothing found): ${key}`);
    else if (found !== count) errors.push(`${key}: ${found} found, the allowlist says ${count}. Remove the new float, or lower the count when one was removed.`);
  }
  for (const hit of hits) {
    const key = `${hit.file} | ${hit.scope} | ${hit.kind}`;
    if (!listed.has(key)) errors.push(`${hit.file}:${hit.line}: ${hit.kind} in money scope \`${hit.scope}\`: ${hit.text}`);
  }
  return errors;
}

describe("money is never a float in the dashboard", () => {
  it("splits names into words like the Rust rule", () => {
    expect(nameWords("formatMicroUsd")).toEqual(["format", "micro", "usd"]);
    expect(nameWords("MAX_MICROUSD")).toEqual(["max", "microusd"]);
    expect(nameWords("USDText")).toEqual(["usd", "text"]);
    expect(nameWords("costCenter2Name")).toEqual(["cost", "center", "name"]);
    expect(moneyName("chargeBatch")).toBe(true);
    expect(moneyName("costume")).toBe(false);
    expect(moneyName("microphone")).toBe(false);
    expect(moneyName("lineCount")).toBe(false);
    expect(moneyPath("src/pages/usage/accounting.tsx")).toBe(true);
    expect(moneyPath("src/components/provider-reconciliation.tsx")).toBe(true);
    expect(moneyPath("src/pages/logs.tsx")).toBe(false);
  });

  it("refuses every forbidden construct in a money-named item", () => {
    const planted: [string, Kind][] = [
      ["parseFloat(text)", "parseFloat"],
      ["Number.parseFloat(text)", "parseFloat"],
      ["window.parseFloat(text)", "parseFloat"],
      ["[text].map(parseFloat)[0]", "parseFloat"],
      ["Number(text)", "Number"],
      ["new Number(text).valueOf()", "Number"],
      ["[text].map(Number)[0]", "Number"],
      ["+text", "unary +"],
      ["+(text as string)", "unary +"],
      ["Math.round(1)", "Math.round"],
      ["Math.floor(1)", "Math.floor"],
      ["Math.ceil(1)", "Math.ceil"],
      ["Math.trunc(1)", "Math.trunc"],
      ["Math.abs(1)", "Math.abs"],
      ["Math.pow(10, 6)", "Math.pow"],
      ['Math["round"](1)', "Math.round"],
      ["[1].map(Math.floor)[0]", "Math.floor"],
      ["(1).toFixed(2)", "toFixed"],
      ["(1).toPrecision(2)", "toPrecision"],
      ["globalThis.Number(text)", "Number"],
      ["window.Number(text)", "Number"],
      ["self.Number(text)", "Number"],
      ['globalThis["Number"](text)', "Number"],
      ["new window.Number(text).valueOf()", "Number"],
      ["Number.call(null, text)", "Number"],
      ["Number.apply(null, [text])", "Number"],
      ["Number.bind(null)(text)", "Number"],
      ['Number["call"](null, text)', "Number"],
      ["globalThis.Number.call(null, text)", "Number"],
      ["parseFloat.call(null, text)", "parseFloat"],
      ["parseFloat.apply(null, [text])", "parseFloat"],
      ["parseFloat.bind(null)(text)", "parseFloat"],
      ["globalThis.parseFloat(text)", "parseFloat"],
      ["self.Number.parseFloat(text)", "parseFloat"],
      ["globalThis.Math.round(1)", "Math.round"],
      ["window.Math.floor(1)", "Math.floor"],
      ["self.Math.ceil(1)", "Math.ceil"],
      ['globalThis.window["Math"].trunc(1)', "Math.trunc"],
      ["Math.round.call(null, 1)", "Math.round"],
      ["window.Math.abs.apply(null, [1])", "Math.abs"],
      ["0.5", "float literal"],
      ["1e-6", "float literal"],
      ["1e3", "float literal"],
      ["1_000.25", "float literal"],
      [".5", "float literal"],
    ];
    for (const [expression, kind] of planted) {
      for (const source of [
        `export function formatMicroUsd(text: string) { return ${expression}; }`,
        `export const priceOf = (text: string) => ${expression};`,
        `export class Ledger { costText(text: string) { return ${expression}; } }`,
        `export const budgetTable = { text: "1" as string, value() { const text = this.text; return ${expression}; } };`,
        `export function outer(text: string) { function chargeFor() { return ${expression}; } return chargeFor(); }`,
      ]) {
        const hits = scanMoney("src/lib/neutral.ts", source);
        expect(hits.map((hit) => hit.kind), `${source}`).toEqual([kind]);
      }
      // A money path puts the whole file in scope, outside any item too.
      expect(scanMoney("src/pages/usage/chart.tsx", `const text = "1"; export default ${expression};`).map((hit) => hit.kind), expression).toEqual([kind]);
      // Outside both scopes, nothing is refused.
      expect(scanMoney("src/lib/neutral.ts", `export function width(text: string) { return ${expression}; }`), expression).toEqual([]);
    }
  });

  it("follows aliases declared outside money scope into it", () => {
    const aliased: [declaration: string, read: string, kind: Kind][] = [
      ["const toNumber = Number;", "toNumber(text)", "Number"],
      ["const toNumber = Number;", "toNumber.call(null, text)", "Number"],
      ["const toNumber = Number;", "[text].map(toNumber)[0]", "Number"],
      ["const N = globalThis.Number;", "N(text)", "Number"],
      ["const { Number: N } = globalThis;", "N(text)", "Number"],
      ["const g = globalThis;", "g.Number(text)", "Number"],
      ["const g = window; const N = g.Number;", "N(text)", "Number"],
      ["const pf = parseFloat;", "pf(text)", "parseFloat"],
      ["const pf = Number.parseFloat;", "pf(text)", "parseFloat"],
      ["const pf = window.parseFloat;", "pf.call(null, text)", "parseFloat"],
      ["const { parseFloat: pf } = Number;", "pf(text)", "parseFloat"],
      ["const { parseFloat } = self;", "parseFloat(text)", "parseFloat"],
      ["const M = Math;", "M.round(1)", "Math.round"],
      ["const M = globalThis.Math;", 'M["floor"](1)', "Math.floor"],
      ["const r = Math.round;", "r(1)", "Math.round"],
      ["const r = window.Math.trunc;", "r.call(null, 1)", "Math.trunc"],
      ["const { round } = Math;", "round(1)", "Math.round"],
      ["const { floor: down } = Math;", "down(1)", "Math.floor"],
      ['const { "ceil": up } = window.Math;', "up(1)", "Math.ceil"],
      ["const { Math: { pow } } = globalThis;", "pow(10, 6)", "Math.pow"],
      ["const M = Math; const r = M.abs; const again = r;", "again(1)", "Math.abs"],
    ];
    for (const [declaration, read, kind] of aliased) {
      const label = `${declaration} ${read}`;
      // Declared at module level, read in a money-named function.
      expect(scanMoney("src/lib/neutral.ts", `${declaration}\nexport function formatMicroUsd(text: string) { return ${read}; }`), label).toMatchObject([{ kind, scope: "formatMicroUsd" }]);
      // Declared in a function that names no money word, read in a money-named one inside it.
      expect(scanMoney("src/lib/neutral.ts", `export function outer(text: string) { ${declaration} function chargeFor() { return ${read}; } return chargeFor(); }`).map((hit) => hit.kind), label).toEqual([kind]);
      // Neither the declaration nor the read is in money scope: nothing is refused.
      expect(scanMoney("src/lib/neutral.ts", `${declaration}\nexport function width(text: string) { return ${read}; }`), label).toEqual([]);
    }
    // Static members through an alias are not conversions.
    expect(scanMoney("src/lib/neutral.ts", "const N = globalThis.Number;\nexport const costOk = (n: number) => N.isInteger(n) && n <= N.MAX_SAFE_INTEGER;")).toEqual([]);
  });

  it("scopes computed, string and plain money keys", () => {
    const cases: [string, string][] = [
      ['export class Report { ["totalCost"]() { return Number("1"); } }', "Report.totalCost"],
      ['export class Report { get ["priceText"]() { return Number("1"); } }', "Report.priceText"],
      ['export const report = { ["totalCost"]() { return Number("1"); } };', "report.totalCost"],
      ['export const report = { ["budgetUsd"]: Number("1") };', "report.budgetUsd"],
      ['export const report = { [`budgetUsd`]: Number("1") };', "report.budgetUsd"],
      ['export const report = { "spend_limit": Number("1") };', "report.spend_limit"],
      ['export const report = { budgetUsd: Number("1") };', "report.budgetUsd"],
      ['export const report = { nested: { ["costMicros"]: [Number("1")] } };', "report.costMicros"],
    ];
    for (const [source, scope] of cases) expect(scanMoney("src/lib/neutral.ts", source), source).toMatchObject([{ kind: "Number", scope }]);
    // A key with no money word and no function value names no scope.
    for (const source of ['export const report = { ["width"]: Number("1") };', 'export const report = { width: Number("1") };', 'export class Report { ["width"]() { return Number("1"); } }']) {
      expect(scanMoney("src/lib/neutral.ts", source), source).toEqual([]);
    }
  });

  it("names the scope of a hit", () => {
    const hits = scanMoney("src/lib/neutral.ts", "export class Report { totalCost() { const inner = () => 0.5; return inner; } }\n");
    expect(hits).toMatchObject([{ scope: "Report.totalCost.inner", kind: "float literal", line: 1 }]);
    expect(scanMoney("src/lib/pricing-x.ts", "export const x = 1.5;\nlet y = +x;\n").map((hit) => `${hit.scope} ${hit.kind}`)).toEqual(["x float literal", "y unary +"]);
    expect(scanMoney("src/lib/pricing-x.ts", "parseFloat('1');\n")[0].scope).toBe("(top level)");
  });

  it("passes BigInt and decimal-string money code", () => {
    const benign = [
      'export const MAX_MICROUSD = 9223372036854775807n;',
      'export function formatMicroUsd(value: string): string { const v = BigInt(value); return `${v / 1000000n}.${(v % 1000000n).toString().padStart(6, "0")}`; }',
      'export function usdToMicroUsd(text: string): bigint { const [w, f = ""] = text.split("."); return BigInt(w) * 1000000n + BigInt(f.padEnd(6, "0")); }',
      'export const priceValid = (text: string) => /^\\d+(?:\\.\\d{1,6})?$/.test(text) && Number.isInteger(text.length) && text.length <= 0x20;',
      'export function costLabel(n: number) { return `${n} items, 0.5 "Number(x)" parseFloat`; } // Math.round(0.5) +x',
      'export const budgetIndex = (xs: string[]) => xs.length - 1 + 2;',
      'export type CostKey = { Number: string; parseFloat: string };',
      'export const costKeys = { Number: "a", parseFloat: "b", round: 1 };',
      'export function chargeBatch(count: bigint, microusd: bigint, batch: bigint) { return (count * microusd + batch - 1n) / batch; }',
      'export const priceStep = Math.max(1, 2) + Math.min(3, 4) + 0x1e + 0b1 + 0o7 + +1;',
      'export const costOk = (n: number) => globalThis.Number.isInteger(n) && n <= window.Number.MAX_SAFE_INTEGER && self.Math.max(n, 0) >= 0;',
      'export const priceSafe = (n: number) => Number.isSafeInteger.call(null, n) && Number["isInteger"](n);',
      'export function chargeOf(text: string) { const round = (n: bigint) => n; return round(BigInt(text)); }',
    ];
    for (const source of benign) {
      expect(scanMoney("src/lib/pricing-x.tsx", source), source).toEqual([]);
    }
  });

  it("matches the allowlist exactly", () => {
    const hits = scanMoney("src/lib/pricing-x.ts", "export const a = 0.5 + 0.25;\nexport const b = Number('1');\n");
    expect(checkAllowed(hits, [])).toHaveLength(3);
    const exact: typeof ALLOWED = [
      ["src/lib/pricing-x.ts", "a", "float literal", 2, "a planted reason long enough"],
      ["src/lib/pricing-x.ts", "b", "Number", 1, "a planted reason long enough"],
    ];
    expect(checkAllowed(hits, exact)).toEqual([]);
    // A count that differs either way fails, so a second float in the same item is not hidden.
    expect(checkAllowed(hits, [[...exact[0].slice(0, 3), 1, exact[0][4]] as (typeof ALLOWED)[number], exact[1]])).toHaveLength(1);
    expect(checkAllowed(hits, [[...exact[0].slice(0, 3), 3, exact[0][4]] as (typeof ALLOWED)[number], exact[1]])).toHaveLength(1);
    // An entry that matches nothing is stale.
    expect(checkAllowed(hits, [...exact, ["src/lib/pricing-x.ts", "c", "unary +", 1, "a planted reason long enough"]])).toEqual([
      "stale allowlist entry (nothing found): src/lib/pricing-x.ts | c | unary +",
    ]);
    // An entry listed twice, or without a reason, fails.
    expect(checkAllowed(hits, [...exact, exact[1]])).toEqual(["allowlist entry listed twice: src/lib/pricing-x.ts | b | Number"]);
    expect(checkAllowed(hits, [exact[0], ["src/lib/pricing-x.ts", "b", "Number", 1, "short"]])).toHaveLength(1);
  });

  it("finds no float money in the production sources", () => {
    const sources = productionSources();
    const hits = [...sources].flatMap(([file, text]) => scanMoney(file, text));
    const moneyFiles = [...sources.keys()].filter(moneyPath);
    // A floor so a walk that misses much of src, or a scope that matches nothing, cannot pass.
    expect(sources.size, "production sources read").toBeGreaterThanOrEqual(150);
    expect(moneyFiles.length, "files in money scope").toBeGreaterThanOrEqual(10);
    expect(sources.has("src/lib/pricing.ts") && sources.has("src/lib/governance.ts") && sources.has("src/lib/usage.ts")).toBe(true);
    expect(checkAllowed(hits, ALLOWED)).toEqual([]);
  }, 20_000);
});
