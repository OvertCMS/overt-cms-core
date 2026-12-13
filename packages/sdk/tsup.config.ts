import { defineConfig } from "tsup";

export default defineConfig([
  {
    entry: {
      index: "src/index.ts",
      agent: "src/agent.ts",
      webhooks: "src/webhooks.ts",
      next: "src/next.ts",
      astro: "src/astro.ts",
      media: "src/media.ts",
      html: "src/html.ts",
    },
    format: ["esm", "cjs"],
    dts: true,
    sourcemap: false,
    clean: true,
    splitting: false,
    treeshake: true,
    target: "es2022",
    platform: "neutral",
    external: ["next", "next/cache", "next/headers", "astro"],
    outExtension({ format }) {
      return {
        js: format === "cjs" ? ".cjs" : ".js",
      };
    },
  },
  {
    entry: {
      cli: "src/cli/index.ts",
    },
    format: ["esm"],
    dts: false,
    sourcemap: false,
    clean: false,
    splitting: false,
    treeshake: true,
    target: "node18",
    platform: "node",
    banner: {
      js: "#!/usr/bin/env node",
    },
    outExtension() {
      return { js: ".js" };
    },
  },
]);
