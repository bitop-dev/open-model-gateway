import { describe, expect, it } from "vitest";
import { productionSources } from "../../test-support/source-tree";
import { violations } from "../../test-support/import-boundaries";

describe("dashboard module boundaries", () => {
  it.each([
    ["src/lib/a.ts", 'import { Button } from "@/components/ui"'],
    ["src/lib/a.ts", 'export * from "../pages/home"'],
    ["src/components/a.tsx", 'import("../lib/../pages/logs.tsx")'],
    ["src/components/a.tsx", 'import "../router"'],
    ["src/pages/a.tsx", 'import { session } from "../lib/test-fixtures"'],
    ["src/pages/a.tsx", 'import "./other.test"'],
    ["src/pages/a.tsx", 'import "./other.test.helpers"'],
    ["src/shared/index.ts", 'export * from "../pages/home"'],
    ["src/lib/a.ts", 'import { type Props, Button } from "@/components/ui"'],
    ["src/lib/a.ts", 'import "../../test-support/source-tree"'],
  ])("rejects %s using %s", (file, source) => {
    expect(violations(file, source)).toEqual([expect.stringContaining(file + ":1")]);
  });

  it("permits type-only dependencies, shared styles and imports down the layers", () => {
    expect(violations("src/lib/a.ts", `
      import type { Action } from "../components/ui";
      export { type Action } from "@/components/ui";
      // import "../pages/home";
    `)).toEqual([]);
    expect(violations("src/components/a.tsx", 'import s from "../pages/shared.module.css"')).toEqual([]);
    expect(violations("src/pages/a.tsx", 'import { Button } from "../components/ui"')).toEqual([]);
  });

  it("keeps runtime imports pointing from pages to components to libraries", () => {
    expect([...productionSources()].flatMap(([file, source]) => violations(file, source))).toEqual([]);
  });
});
