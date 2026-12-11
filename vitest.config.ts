// ABOUTME: Runs the package's tests against its source, including the example's self-import.
// ABOUTME: Maps the published entry points to src so tests and typechecks need no prior build.
import { fileURLToPath } from "node:url";
import { defineConfig } from "vitest/config";

export default defineConfig({
  resolve: {
    alias: {
      "@switchfrog/better-auth/client": fileURLToPath(new URL("./src/client.ts", import.meta.url)),
      "@switchfrog/better-auth": fileURLToPath(new URL("./src/index.ts", import.meta.url)),
    },
  },
});
