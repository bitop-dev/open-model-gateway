import { posix } from "node:path";
import ts from "typescript";
import { parseSource, visit } from "./source-tree";

const fixtures = "src/lib/test-fixtures";
const layers = ["lib", "components", "pages", "router", "main"];

// Count value syntax even when a compiler could elide the import. Explicit
// type-only imports let shared code use UI types without loading the UI.
function dependency(node: ts.Node) {
  if (ts.isImportDeclaration(node)) {
    const clause = node.importClause;
    const bindings = clause?.namedBindings;
    if (clause?.isTypeOnly || (!clause?.name && bindings && ts.isNamedImports(bindings)
      && bindings.elements.length && bindings.elements.every(e => e.isTypeOnly))) return;
    return node.moduleSpecifier;
  }
  if (ts.isExportDeclaration(node)) {
    const bindings = node.exportClause;
    if (node.isTypeOnly || (bindings && ts.isNamedExports(bindings)
      && bindings.elements.length && bindings.elements.every(e => e.isTypeOnly))) return;
    return node.moduleSpecifier;
  }
  if (ts.isCallExpression(node) && node.expression.kind === ts.SyntaxKind.ImportKeyword) return node.arguments[0];
}

export function violations(file: string, text: string): string[] {
  if (file === fixtures + ".tsx") return [];
  const source = parseSource(file, text);
  const errors: string[] = [];
  const from = layers.indexOf(file.replace(/\.tsx?$/, "").split("/")[1]!);
  if (from < 0) return [`${file}:1 Classify this module in the dashboard layers or move it under lib, components or pages.`];
  visit(source, node => {
    const specifier = dependency(node);
    if (!specifier || !ts.isStringLiteralLike(specifier)) return;
    const name = specifier.text.split(/[?#]/)[0]!;
    const target = name.startsWith("@/") ? posix.join("src", name.slice(2))
      : name.startsWith(".") ? posix.join(posix.dirname(file), name)
      : name.startsWith("/") ? posix.normalize(name.slice(1)) : undefined;
    if (!target || target.endsWith(".css")) return;
    const path = target.replace(/\.[jt]sx?$/, "");
    const to = path.startsWith("src/") ? layers.indexOf(path.split("/")[1]!) : -1;
    const location = file + ":" + (source.getLineAndCharacterOfPosition(node.getStart()).line + 1);
    if (path === fixtures || /\.test(?:\.[^/]*)?$/.test(path) || path.startsWith("test-support/")) {
      errors.push(`${location} imports ${name}. Keep test helpers in tests.`);
    } else if (to > from) {
      errors.push(`${location} imports ${name}. Move shared logic down a layer or use an explicit type-only import.`);
    }
  });
  return errors;
}
