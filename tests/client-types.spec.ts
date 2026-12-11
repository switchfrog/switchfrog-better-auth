import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import ts from "typescript";

describe("client source type contract", () => {
  it("preserves Better Auth actions and rejects removed v2 options", () => {
    const root = fileURLToPath(new URL("../", import.meta.url));
    const program = ts.createProgram(
      [
        `${root}tests/public-api-types.ts`,
        `${root}tests/client-v2.spec.ts`,
      ],
      {
        noEmit: true,
        strict: true,
        skipLibCheck: true,
        target: ts.ScriptTarget.ES2022,
        module: ts.ModuleKind.ESNext,
        moduleResolution: ts.ModuleResolutionKind.Bundler,
        types: ["node"],
        paths: { "@switchfrog/better-auth/client": [`${root}src/client.ts`] },
      },
    );
    const diagnostics = ts.getPreEmitDiagnostics(program);
    expect(
      ts.formatDiagnosticsWithColorAndContext(diagnostics, {
        getCanonicalFileName: (name) => name,
        getCurrentDirectory: () => root,
        getNewLine: () => "\n",
      }),
    ).toBe("");
  }, 30_000);
});
