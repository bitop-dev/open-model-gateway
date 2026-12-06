import { readFileSync, readdirSync, statSync } from "node:fs";
import ts from "typescript";
import { describe, expect, it } from "vitest";
import { parseDocument } from "yaml";

const repository = new URL("../../../../", import.meta.url);
const skills = ".agents/skills";
const browser = "tests/browser";
const read = (path: string) => readFileSync(new URL(path, repository), "utf8");
const entries = (path: string) => readdirSync(new URL(path, repository), { withFileTypes: true });

function validateFrontmatter(text: string, folder: string) {
  const frontmatter = /^---\r?\n([\s\S]*?)^---[ \t]*(?:\r?\n|$)/m.exec(text);
  if (!frontmatter || frontmatter.index !== 0) throw new Error(`Missing frontmatter for ${folder}`);
  const yaml = parseDocument(frontmatter[1]);
  const issues = [...yaml.errors, ...yaml.warnings];
  if (issues.length) throw new Error(`Invalid YAML for ${folder}: ${issues.map(issue => issue.message).join("\n")}`);
  const fields: unknown = yaml.toJS();
  if (!fields || typeof fields !== "object" || !("name" in fields) || fields.name !== folder) {
    throw new Error(`Skill name must match folder ${folder}`);
  }
  if (!("description" in fields) || typeof fields.description !== "string" || !fields.description.trim()) {
    throw new Error(`Missing description for ${folder}`);
  }
}

function routePaths(text: string): string[] {
  const source = ts.createSourceFile("router.tsx", text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX);
  const declarations = source.statements.filter(ts.isVariableStatement)
    .flatMap(statement => [...statement.declarationList.declarations]);
  const initializer = (name: string) => declarations.find(declaration =>
    ts.isIdentifier(declaration.name) && declaration.name.text === name)?.initializer;
  const tree = initializer("dashboardRouteTree");
  if (!tree || !ts.isCallExpression(tree) || !ts.isPropertyAccessExpression(tree.expression) ||
      tree.expression.name.text !== "addChildren" || tree.arguments.length !== 1 || !ts.isIdentifier(tree.arguments[0])) {
    throw new Error("Expected dashboardRouteTree to register a named route array");
  }
  const routes = initializer(tree.arguments[0].text);
  if (!routes || !ts.isArrayLiteralExpression(routes) || !routes.elements.length) {
    throw new Error("Expected router.tsx to declare a non-empty routes array");
  }
  const extracted = routes.elements.map(entry => {
    if (ts.isCallExpression(entry) && ts.isIdentifier(entry.expression) && entry.expression.text === "route" && entry.arguments.length === 1) {
      const path = entry.arguments[0];
      if (ts.isStringLiteralLike(path) && path.text.startsWith("/")) return path.text;
    }
    throw new Error(`Expected a literal dashboard route in router.tsx: ${entry.getText(source)}`);
  });
  let totalRouteCalls = 0;
  const countCalls = (node: ts.Node) => {
    if (ts.isCallExpression(node) && ts.isIdentifier(node.expression) && node.expression.text === "route") {
      totalRouteCalls += 1;
    }
    ts.forEachChild(node, countCalls);
  };
  countCalls(source);
  if (totalRouteCalls !== extracted.length) {
    throw new Error(`Found ${totalRouteCalls} route() calls in router.tsx but dashboardRouteTree registered ${extracted.length}`);
  }
  return extracted;
}

const tableHeader = "| Route path | Persona / Role access | How to reach it | Observable checks & refusals | Browser spec coverage |";

function sectionLines(markdown: string, heading: string): string[] {
  const lines = markdown.split(/\r?\n/).map(line => line.trim());
  const start = lines.indexOf(`## ${heading}`);
  if (start < 0) throw new Error(`Missing ${heading} section`);
  const end = lines.findIndex((line, index) => index > start && /^#{1,2} /.test(line));
  const section = lines.slice(start + 1, end < 0 ? lines.length : end).join("\n").trim();
  return section ? section.split("\n") : [];
}

function validateFeatureMap(paths: string[], markdown: string, browserSpecs: ReadonlySet<string>) {
  const remaining = new Set(paths);
  if (remaining.size !== paths.length) throw new Error("Duplicate route declaration in router.tsx");

  const [header, separator, ...rows] = sectionLines(markdown, "Routes");
  if (header !== tableHeader || !/^\|(?:\s*-{3,}\s*\|){5}$/.test(separator ?? "")) {
    throw new Error("Missing UI feature map table");
  }
  const mapped = new Set<string>();
  for (const line of rows) {
    const cells = line.slice(1, -1).split("|").map(cell => cell.trim());
    if (!line.startsWith("|") || !line.endsWith("|") || cells.length !== 5 || cells.some(cell => !cell)) {
      throw new Error(`Invalid UI feature map row: ${line}`);
    }
    const path = /^`([^`]+)`$/.exec(cells[0])?.[1];
    if (path && mapped.has(path)) throw new Error(`Duplicate UI feature map row for ${path}`);
    if (!path || !remaining.delete(path)) throw new Error(`Undeclared route in UI feature map: ${cells[0]}`);
    mapped.add(path);

    const coverage = cells[4];
    if (/^not covered —\s*\S/.test(coverage)) continue;
    const spec = /^`(tests\/browser\/[^/`]+\.spec\.ts)`$/.exec(coverage)?.[1];
    if (!spec) throw new Error(`${path} needs a browser spec or a non-empty not covered reason`);
    if (!browserSpecs.has(spec)) throw new Error(`Missing browser spec for ${path}: ${spec}`);
  }
  if (remaining.size) throw new Error(`Missing UI feature map routes: ${[...remaining].join(", ")}`);
}

describe("repository AI skills", () => {
  it("have valid YAML frontmatter for every skill directory", () => {
    const folders = entries(skills).filter(entry => entry.isDirectory()).map(entry => entry.name);
    expect(folders).toEqual(expect.arrayContaining(["verify-gateway", "verify-money-path", "correct", "benchmark-checklist"]));
    for (const folder of folders) validateFrontmatter(read(`${skills}/${folder}/SKILL.md`), folder);
  });

  it("maps every declared dashboard route to a browser spec or a coverage gap", () => {
    const paths = routePaths(read("apps/web/src/router.tsx"));
    const specs = new Set(entries(browser).filter(entry => entry.isFile()).map(entry => `${browser}/${entry.name}`));
    validateFeatureMap(paths, read(`${skills}/verify-gateway/references/ui-feature-map.md`), specs);
  });

  it("names existing repository files and records the money-path sync commit", () => {
    const skill = read(`${skills}/verify-money-path/SKILL.md`);
    expect(skill).toMatch(/^Sync commit: `[0-9a-f]{8,40}`\.?[ \t]*\r?$/im);
    const covered = sectionLines(skill, "Covered files");
    expect(covered.length, "Expected a non-empty Covered files section").toBeGreaterThan(0);
    for (const line of covered) {
      const path = /^- `((?:[\w-]+\/)*[\w.-]+\.(?:rs|sql))`$/.exec(line)?.[1];
      if (!path) throw new Error(`Invalid covered Rust or SQL file entry: ${line}`);
      expect(statSync(new URL(path, repository), { throwIfNoEntry: false })?.isFile(), `Missing covered file: ${path}`).toBe(true);
    }
  });
});

describe("AI skill validators", () => {
  const paths = routePaths(`const routes = [route("/"), route('/workspaces/$ws')];
export const dashboardRouteTree = root.addChildren(routes);`);
  const spec = "tests/browser/example.spec.ts";
  const table = ["## Routes", "", tableHeader, "| --- | --- | --- | --- | --- |"].join("\n");
  const row = (path: string, coverage: string) => `| \`${path}\` | User | Open the page | See the heading | ${coverage} |`;
  const root = row("/", `\`${spec}\``);
  const workspace = row("/workspaces/$ws", "not covered — the fixture has no membership");
  const specs = new Set([spec]);

  it("accepts a complete map and preserves route parameters", () => {
    expect(paths).toEqual(["/", "/workspaces/$ws"]);
    expect(() => validateFeatureMap(paths, [table, root, workspace].join("\n"), specs)).not.toThrow();
  });

  it("rejects a missing route", () => {
    expect(() => validateFeatureMap(paths, [table, root].join("\n"), specs)).toThrow("Missing UI feature map routes: /workspaces/$ws");
  });

  it("rejects a stale route", () => {
    const stale = row("/old", `\`${spec}\``);
    expect(() => validateFeatureMap(paths, [table, root, workspace, stale].join("\n"), specs)).toThrow("Undeclared route in UI feature map: `/old`");
  });

  it("rejects a nonexistent browser spec", () => {
    const absent = row("/", "`tests/browser/absent.spec.ts`");
    expect(() => validateFeatureMap(paths, [table, absent, workspace].join("\n"), specs)).toThrow("Missing browser spec for /: tests/browser/absent.spec.ts");
  });

  it("requires a reason for a coverage gap", () => {
    const unexplained = row("/workspaces/$ws", "not covered —");
    expect(() => validateFeatureMap(paths, [table, root, unexplained].join("\n"), specs)).toThrow("needs a browser spec or a non-empty not covered reason");
  });

  it.each([
    ["name: example\ndescription: [unclosed", "Invalid YAML"],
    ["name: example\nname: example\ndescription: Proof", "Invalid YAML"],
    ["name: different\ndescription: Proof", "Skill name must match folder"],
    ["name: example\ndescription: '  '", "Missing description"],
  ])("rejects invalid frontmatter %j", (yaml, message) => {
    expect(() => validateFrontmatter(`---\n${yaml}\n---\n`, "example")).toThrow(message);
  });
});
