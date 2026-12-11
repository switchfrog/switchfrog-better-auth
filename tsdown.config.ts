import { defineConfig } from "tsdown";

export default defineConfig({
  clean: true,
  entry: ["src/index.ts", "src/client.ts", "src/identity-digest.ts"],
  format: ["esm"],
  outDir: "dist",
  platform: "neutral",
  root: "src",
  sourcemap: false,
  target: "es2022",
  unbundle: true,
});
