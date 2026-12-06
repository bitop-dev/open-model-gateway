import { join } from "node:path";
import ts from "typescript";
import { describe, expect, it } from "vitest";
import { checkRatchet, duplicateKeys, parseSource, productionSources, readRegularFile, webRoot, type Ratchet } from "../../test-support/source-tree";

/*
 * `useEffect` only shrinks. An effect synchronises with something outside
 * React; state derived from props, data fetching (useApi and TanStack Query)
 * and event handling do not need one, and an effect used for them renders
 * twice and races. The uses that exist are counted per file in
 * `apps/web/use-effect-allowance.json`, with the ratchet rules of
 * test-support/source-tree.ts and no slack: every production source (as
 * defined there) with a use is listed at exactly its count, so a removed effect
 * lowers the ceiling in the same change and cannot come back, and a new file
 * with an effect, or one effect more, fails.
 *
 * A use is a run-time read of React's `useEffect`, found by the TypeScript
 * parser (strings, comments, JSX text and types are not code), counted once
 * per read:
 *
 * - a member `x.useEffect` or `x["useEffect"]` (`React.useEffect`, a namespace
 *   import), whatever `x` is;
 * - a read of a name bound to the hook, resolved by lexical scope. A name is
 *   bound to the hook by `import { useEffect }` or `import { useEffect as e }`
 *   from "react", or by destructuring the property (`const { useEffect } = React`,
 *   `const { useEffect: e } = React`, `const { "useEffect": e } = React`); a name
 *   `useEffect` that no enclosing scope declares is React's global hook. A
 *   parameter, variable, function or class declared in an inner scope under
 *   the same name shadows the binding, and its reads are not uses;
 * - a re-export from "react" (`export { useEffect } from "react"`).
 *
 * Binding the hook (an import, a destructuring) is not a use on its own; a
 * plain copy (`const effect = useEffect`) is one use, at the read on its right,
 * and the copy's own calls are not counted again. Cannot see: an effect hook
 * reached through a wrapper defined in a dependency or in a file the Bitop lock
 * records, `useLayoutEffect` and `useInsertionEffect` (not counted), a name
 * built at run time (`React["use" + "Effect"]`), and `var` hoisting out of a
 * nested block (a `var` is scoped to the block it is written in).
 */

const LIST = "apps/web/use-effect-allowance.json";
const RATCHET: Ratchet = { list: LIST, limit: 0, slack: 0, unit: "useEffect uses" };
const HOOK = "useEffect";

type Binding = "hook" | "other";
type Scope = Map<string, Binding>;

/** The text of a property name written as an identifier, a string, or a computed string (`["useEffect"]`). */
function keyText(name: ts.PropertyName | undefined): string | undefined {
  if (!name) return undefined;
  if (ts.isIdentifier(name) || ts.isStringLiteralLike(name) || ts.isNumericLiteral(name)) return name.text;
  if (ts.isComputedPropertyName(name) && ts.isStringLiteralLike(name.expression)) return name.expression.text;
  return undefined;
}

/** Declares every name a binding target introduces; a destructured `useEffect` property binds the hook. */
function declareBinding(name: ts.BindingName, scope: Scope, binding: Binding = "other"): void {
  if (ts.isIdentifier(name)) {
    scope.set(name.text, binding);
    return;
  }
  for (const element of name.elements) {
    if (ts.isOmittedExpression(element)) continue;
    const key = ts.isObjectBindingPattern(name) ? keyText(element.propertyName ?? (ts.isIdentifier(element.name) ? element.name : undefined)) : undefined;
    declareBinding(element.name, scope, key === HOOK ? "hook" : "other");
  }
}

/** The names a list of statements declares in its own block (imports, variables, functions, classes, enums, namespaces). */
function declareStatements(statements: readonly ts.Statement[], scope: Scope): void {
  for (const statement of statements) {
    if (ts.isVariableStatement(statement)) {
      for (const declaration of statement.declarationList.declarations) declareBinding(declaration.name, scope);
    } else if ((ts.isFunctionDeclaration(statement) || ts.isClassDeclaration(statement) || ts.isEnumDeclaration(statement)) && statement.name) {
      scope.set(statement.name.text, "other");
    } else if (ts.isModuleDeclaration(statement) && ts.isIdentifier(statement.name)) {
      scope.set(statement.name.text, "other");
    } else if (ts.isImportDeclaration(statement) && statement.importClause) {
      const fromReact = ts.isStringLiteral(statement.moduleSpecifier) && statement.moduleSpecifier.text === "react";
      const { name, namedBindings } = statement.importClause;
      if (name) scope.set(name.text, "other");
      if (namedBindings && ts.isNamespaceImport(namedBindings)) scope.set(namedBindings.name.text, "other");
      if (namedBindings && ts.isNamedImports(namedBindings)) {
        for (const specifier of namedBindings.elements) {
          const imported = (specifier.propertyName ?? specifier.name).text;
          scope.set(specifier.name.text, fromReact && imported === HOOK ? "hook" : "other");
        }
      }
    } else if (ts.isImportEqualsDeclaration(statement)) {
      scope.set(statement.name.text, "other");
    }
  }
}

/** The scope `node` opens, with the names declared directly in it; undefined when it opens none. */
function scopeOf(node: ts.Node): Scope | undefined {
  const scope: Scope = new Map();
  if (ts.isSourceFile(node) || ts.isBlock(node) || ts.isModuleBlock(node)) declareStatements(node.statements, scope);
  else if (ts.isCaseBlock(node)) for (const clause of node.clauses) declareStatements(clause.statements, scope);
  else if (ts.isFunctionLike(node)) {
    if (ts.isFunctionExpression(node) && node.name) scope.set(node.name.text, "other");
    for (const parameter of node.parameters) declareBinding(parameter.name, scope);
  } else if (ts.isClassExpression(node) && node.name) scope.set(node.name.text, "other");
  else if (ts.isCatchClause(node) && node.variableDeclaration) declareBinding(node.variableDeclaration.name, scope);
  else if ((ts.isForStatement(node) || ts.isForInStatement(node) || ts.isForOfStatement(node)) && node.initializer && ts.isVariableDeclarationList(node.initializer)) {
    for (const declaration of node.initializer.declarations) declareBinding(declaration.name, scope);
  } else return undefined;
  return scope;
}

/** Is `id` read at run time, rather than declared, used as a member or key name, or written in a type? */
function isRead(id: ts.Identifier): boolean {
  const parent = id.parent;
  if (ts.isPropertyAccessExpression(parent)) return parent.expression === id;
  if (ts.isQualifiedName(parent) || ts.isTypeReferenceNode(parent) || ts.isTypeQueryNode(parent)) return false;
  if (ts.isImportSpecifier(parent) || ts.isImportClause(parent) || ts.isNamespaceImport(parent) || ts.isExportSpecifier(parent) || ts.isImportEqualsDeclaration(parent)) return false;
  if (ts.isBindingElement(parent)) return parent.initializer === id;
  if (ts.isJsxAttribute(parent) || ts.isLabeledStatement(parent) || ts.isBreakOrContinueStatement(parent)) return false;
  if ("name" in parent && (parent as { name?: ts.Node }).name === id) {
    // Declarations, keys and members: `const useEffect`, `{ useEffect: 1 }`, `useEffect() {}`. A shorthand `{ useEffect }` is a read.
    return ts.isShorthandPropertyAssignment(parent);
  }
  return true;
}

/** The uses of `useEffect` in a source text, with their lines. */
export function effectUses(file: string, text: string): number[] {
  const source = parseSource(file, text);
  const lines: number[] = [];
  const at = (node: ts.Node) => lines.push(source.getLineAndCharacterOfPosition(node.getStart(source)).line + 1);
  const resolve = (name: string, scopes: Scope[]): Binding => {
    for (let i = scopes.length - 1; i >= 0; i -= 1) {
      const binding = scopes[i].get(name);
      if (binding) return binding;
    }
    return name === HOOK ? "hook" : "other";
  };
  const walk = (node: ts.Node, scopes: Scope[]) => {
    if ((ts.isPropertyAccessExpression(node) && node.name.text === HOOK) || (ts.isElementAccessExpression(node) && ts.isStringLiteralLike(node.argumentExpression) && node.argumentExpression.text === HOOK)) {
      at(node);
    } else if (ts.isExportSpecifier(node)) {
      const declaration = node.parent.parent;
      const local = (node.propertyName ?? node.name).text;
      if (declaration.moduleSpecifier) {
        if (ts.isStringLiteral(declaration.moduleSpecifier) && declaration.moduleSpecifier.text === "react" && local === HOOK) at(node);
      } else if (resolve(local, scopes) === "hook") at(node);
    } else if (ts.isIdentifier(node) && isRead(node) && resolve(node.text, scopes) === "hook") {
      at(node);
    }
    const own = scopeOf(node);
    const inner = own ? [...scopes, own] : scopes;
    ts.forEachChild(node, (child) => walk(child, inner));
  };
  walk(source, []);
  return lines;
}

function measure(sources: Map<string, string>): Map<string, number> {
  const counts = new Map<string, number>();
  for (const [file, text] of sources) counts.set(file, effectUses(file, text).length);
  return counts;
}

const allowance = (files: Record<string, number>, baseline: Record<string, number> = files) => ({ limit: 0, files, baseline });

describe("useEffect uses only go down", () => {
  it("counts every form of a use, and nothing in strings or comments", () => {
    const cases: [string, number][] = [
      ['import { useEffect } from "react";\nexport function A() { useEffect(() => {}, []); return null; }', 1],
      ['import React from "react";\nexport function A() { React.useEffect(() => {}); return null; }', 1],
      ['import * as R from "react";\nexport function A() { R.useEffect(() => {}); R["useEffect"](() => {}); return null; }', 2],
      ['import { useEffect as onMount } from "react";\nexport function A() { onMount(() => {}); onMount(() => {}); return null; }', 2],
      ['import React from "react";\nconst { useEffect: later } = React;\nexport function A() { later(() => {}); return null; }', 1],
      ['import { useEffect } from "react";\nconst effect = useEffect;\nexport function A() { effect(() => {}); return null; }', 1],
      ['export { useEffect } from "react";', 1],
      ['import { useEffect, useState } from "react";\nexport function A() { useState(0); return null; }', 0],
      ['// useEffect(() => {})\nexport const a = "useEffect(() => {})";\nexport const b = `React.useEffect`;\n/* useEffect */', 0],
      ['export const A = () => <div title="useEffect">useEffect(() =&gt; {})</div>;', 0],
      ['import { useLayoutEffect, useMemo } from "react";\nexport function A() { useLayoutEffect(() => {}); useMemo(() => 1, []); return null; }', 0],
    ];
    for (const [text, count] of cases) expect(effectUses("src/a.tsx", text).length, text).toBe(count);
  });

  it("resolves destructured, renamed and shadowed names by scope", () => {
    const cases: [string, number][] = [
      // Destructuring binds the hook; each read of the bound name is one use, the binding itself none.
      ['import React from "react";\nconst { useEffect } = React;\nexport function A() { useEffect(() => {}); return null; }', 1],
      ['import React from "react";\nconst { useEffect } = React;\nexport function A() { useEffect(() => {}); useEffect(() => {}); return null; }', 2],
      ['import React from "react";\nconst { useEffect: eff } = React;\nexport function A() { eff(() => {}); eff(() => {}); return null; }', 2],
      ['import React from "react";\nconst { "useEffect": e } = React;\nexport function A() { e(() => {}); return null; }', 1],
      ['import React from "react";\nconst { ["useEffect"]: e } = React;\nexport function A() { e(() => {}); return null; }', 1],
      ['import * as R from "react";\nexport function A() { const { useEffect: e, useState } = R; useState(0); e(() => {}); e(() => {}); e(() => {}); return null; }', 3],
      ['import React from "react";\nconst { useEffect } = React;', 0],
      ['import React from "react";\nexport function A({ hooks: { useEffect: run } } = { hooks: React }) { run(() => {}); return null; }', 1],
      // A destructured binding is shadowed in an inner scope like any other.
      ['import React from "react";\nconst { useEffect: eff } = React;\nexport function A(eff: () => void) { eff(); return null; }', 0],
      // A local parameter, variable, function or catch binding named useEffect is not React's hook.
      ['export function f(useEffect: () => void) { useEffect(); }', 0],
      ['import { useEffect } from "react";\nexport function f(useEffect: () => void) { useEffect(); useEffect(); }', 0],
      ['import { useEffect } from "react";\nexport function f() { const useEffect = () => 1; return useEffect(); }', 0],
      ['import { useEffect } from "react";\nexport function f() { function useEffect() { return 1; } return useEffect(); }', 0],
      ['import { useEffect } from "react";\nexport const f = ({ useEffect: run }: { useEffect: () => void }) => { run(); };', 1],
      ['import { useEffect } from "react";\nexport function f() { try { return 1; } catch (useEffect) { return useEffect; } }', 0],
      ['import { useEffect } from "react";\nexport function f(xs: (() => void)[]) { for (const useEffect of xs) useEffect(); }', 0],
      ['import { useEffect } from "react";\nexport const f = (useEffect: () => void) => useEffect();', 0],
      // Shadowing ends with its scope: the hook outside it still counts.
      ['import { useEffect } from "react";\nfunction f(useEffect: () => void) { useEffect(); }\nexport function A() { useEffect(() => {}); f(() => {}); return null; }', 1],
      ['import { useEffect } from "react";\nexport function A() { { const useEffect = () => {}; useEffect(); } useEffect(() => {}); return null; }', 1],
      // Keys, JSX attribute names and types are not reads; a member named useEffect on any object is.
      ['import { useEffect } from "react";\nexport const o = { useEffect: 1 }; export type T = typeof useEffect; export const A = () => <C useEffect="a" />;', 0],
      ['export const read = (o: { useEffect: number }) => o.useEffect;', 1],
      ['export const o = { useEffect() { return 1; } };', 0],
      // A shorthand property and a re-export of the local binding are reads.
      ['import { useEffect } from "react";\nexport const hooks = { useEffect };', 1],
      ['import { useEffect as e } from "react";\nexport { e as onMount };', 1],
      ['export { useEffect as onMount } from "react";', 1],
      ['export { useState } from "react";\nexport { useEffect } from "./local";', 0],
      // An unbound useEffect is React's global hook.
      ['export function A() { useEffect(() => {}); return null; }', 1],
    ];
    for (const [text, count] of cases) expect(effectUses("src/a.tsx", text).length, text).toBe(count);
    expect(effectUses("src/a.tsx", 'import { useEffect } from "react";\n\nexport function A() {\n  useEffect(() => {});\n}\n')).toEqual([4]);
  });

  it("refuses an unlisted use, an aliased use, a raised count and a stale entry", () => {
    const one = 'import { useEffect } from "react";\nexport function A() { useEffect(() => {}); return null; }';
    const two = 'import React, { useEffect as later } from "react";\nexport function A() { React.useEffect(() => {}); later(() => {}); return null; }';
    const plain = 'export const B = () => null;';
    const sizes = measure(new Map([["src/one.tsx", one], ["src/two.tsx", two], ["src/plain.tsx", plain]]));
    expect(sizes.get("src/two.tsx")).toBe(2);
    expect(checkRatchet(RATCHET, allowance({ "src/one.tsx": 1, "src/two.tsx": 2 }), sizes)).toEqual([]);
    // Unlisted: a plain use and a React.useEffect/aliased use.
    expect(checkRatchet(RATCHET, allowance({ "src/two.tsx": 2 }), sizes)).toEqual([expect.stringContaining("src/one.tsx has 1 useEffect uses")]);
    expect(checkRatchet(RATCHET, allowance({ "src/one.tsx": 1 }), sizes)).toEqual([expect.stringContaining("src/two.tsx has 2 useEffect uses")]);
    // One use more than the ceiling.
    expect(checkRatchet(RATCHET, allowance({ "src/one.tsx": 1, "src/two.tsx": 1 }), sizes)).toEqual([expect.stringContaining("its ceiling is 1")]);
    // No slack: a removed use lowers the ceiling.
    expect(checkRatchet(RATCHET, allowance({ "src/one.tsx": 1, "src/two.tsx": 3 }), sizes)).toEqual([expect.stringContaining("Lower the ceiling to 2")]);
    // A ceiling above its baseline, a file added to "files" alone, a stale baseline entry.
    expect(checkRatchet(RATCHET, allowance({ "src/one.tsx": 1, "src/two.tsx": 2 }, { "src/one.tsx": 1, "src/two.tsx": 1 }), sizes)).toEqual([expect.stringContaining("above its baseline")]);
    expect(checkRatchet(RATCHET, allowance({ "src/one.tsx": 1, "src/two.tsx": 2 }, { "src/two.tsx": 2 }), sizes)).toEqual([expect.stringContaining('not in "baseline"')]);
    expect(checkRatchet(RATCHET, allowance({ "src/one.tsx": 1, "src/two.tsx": 2 }, { "src/one.tsx": 1, "src/three.tsx": 1, "src/two.tsx": 2 }), sizes)).toEqual([expect.stringContaining('src/three.tsx is in "baseline" but not in "files"')]);
    // Stale: a file with no use left, and a file that is gone.
    expect(checkRatchet(RATCHET, allowance({ "src/one.tsx": 1, "src/plain.tsx": 1, "src/two.tsx": 2 }), sizes)).toEqual([expect.stringContaining("src/plain.tsx is listed")]);
    expect(checkRatchet(RATCHET, allowance({ "src/gone.tsx": 1, "src/one.tsx": 1, "src/two.tsx": 2 }), sizes)).toEqual([expect.stringContaining("src/gone.tsx is listed")]);
    // The limit is not a setting, and the tables stay sorted whole numbers.
    expect(checkRatchet(RATCHET, { ...allowance({ "src/one.tsx": 1, "src/two.tsx": 2 }), limit: 1 }, sizes)).toEqual([expect.stringContaining('"limit" must stay 0')]);
    expect(checkRatchet(RATCHET, allowance({ "src/two.tsx": 2, "src/one.tsx": 1 }), sizes)).toEqual([expect.stringContaining("sorted"), expect.stringContaining("sorted")]);
    expect(checkRatchet(RATCHET, allowance({ "src/one.tsx": 1.5, "src/two.tsx": 2 }), sizes)).toHaveLength(2);
  });

  it("finds keys written twice in the raw list", () => {
    expect(duplicateKeys('{"limit": 0, "files": {"a": 1, "b": 2}, "baseline": {"a": 1, "b": 2}}')).toEqual([]);
    expect(duplicateKeys('{"limit": 0, "files": {"a": 1, "a": 2}, "baseline": {"a": 2}}')).toEqual(['"files": "a"']);
    expect(duplicateKeys('{"limit": 0, "limit": 1, "files": {}, "baseline": {}}')).toEqual(['top level: "limit"']);
  });

  it("keeps the production sources within use-effect-allowance.json", () => {
    const raw = readRegularFile(join(webRoot, "use-effect-allowance.json"));
    expect(duplicateKeys(raw), `${LIST} repeats a key; JSON keeps only the last one`).toEqual([]);
    const sources = productionSources();
    const sizes = measure(sources);
    // A floor so a walk or a parser that misses the hook cannot pass.
    expect(sources.size, "production sources read").toBeGreaterThanOrEqual(150);
    expect([...sizes.values()].reduce((a, b) => a + b, 0), "uses found").toBeGreaterThanOrEqual(20);
    expect(checkRatchet(RATCHET, JSON.parse(raw), sizes)).toEqual([]);
  }, 20_000);
});
