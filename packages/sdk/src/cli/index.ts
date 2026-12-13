import { mkdirSync, readFileSync, writeFileSync, existsSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import process from "node:process";
import { createAgentClient, type SiteSchemaContract } from "../agent.js";
import { createClient } from "../delivery.js";
import { generateTypeScriptFromSchema } from "./codegen.js";

const VERSION = "0.1.0";

function printHelp(): void {
  process.stdout.write(`@overtcms/sdk CLI v${VERSION}

Usage:
  overtcms <command> [options]

Commands:
  typegen     Generate deterministic TypeScript types from an OvertCMS schema (alias: codegen)
  inspect     Inspect site metadata, schema version/fingerprint, models, and health
  init        Detect framework and scaffold an OvertCMS client starter + .env.example

Global Options:
  -h, --help      Show help
  -v, --version   Show version

Run \`overtcms <command> --help\` for command-specific options.
`);
}

function printTypegenHelp(): void {
  process.stdout.write(`Generate TypeScript types from an OvertCMS schema contract.

Usage:
  overtcms typegen [options]

Options:
  --url <url>               OvertCMS server base URL (env: OVERTCMS_URL)
  --token <key>             Scoped Agent API key (alias: --api-key; env: OVERTCMS_AGENT_KEY or OVERTCMS_API_KEY)
  --site <slug>             Site slug (env: OVERTCMS_SITE)
  --file <path>             Read a SiteSchemaContract or schema-pull JSON file offline (alias: --from-file)
  --lang <ts>               Target language (ts | typescript; default: ts)
  --out <path>              Output TypeScript file path (writes to stdout if omitted or "-")
  --include-instructions    Include editorial instructions in JSDoc comments
  --check                   Exit with status 1 if --out is missing or differs from generated output
  --watch                   Poll for schema changes and regenerate automatically
  --interval <ms>           Watch polling interval in milliseconds (default: 5000)
  -h, --help                Show help
`);
}

function printInspectHelp(): void {
  process.stdout.write(`Inspect an OvertCMS instance (health, site, schema version, collections, singletons, components).

Usage:
  overtcms inspect [options]

Options:
  --url <url>       OvertCMS server base URL (env: OVERTCMS_URL)
  --token <key>     Optional Agent API key for schema inspection (env: OVERTCMS_AGENT_KEY or OVERTCMS_API_KEY)
  --site <slug>     Site slug (env: OVERTCMS_SITE)
  --json            Output machine-readable JSON
  -h, --help        Show help
`);
}

function printInitHelp(): void {
  process.stdout.write(`Detect your JS/TS framework and scaffold a starter OvertCMS client and .env.example.

Usage:
  overtcms init [options]

Options:
  --dir <path>            Target project directory (default: current directory)
  --framework <name>      Override framework detection (next | astro | sveltekit | remix | vite | bun | node)
  --force                 Overwrite existing files
  -h, --help              Show help
`);
}

interface ParsedArgs {
  flags: Record<string, string | boolean>;
  positionals: string[];
}

function parseFlags(args: string[]): ParsedArgs {
  const flags: Record<string, string | boolean> = {};
  const positionals: string[] = [];

  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!;
    if (arg === "--") {
      positionals.push(...args.slice(i + 1));
      break;
    }
    if (arg === "-h" || arg === "--help") {
      flags.help = true;
      continue;
    }
    if (arg === "-v" || arg === "--version") {
      flags.version = true;
      continue;
    }
    if (arg.startsWith("--")) {
      const eqIdx = arg.indexOf("=");
      if (eqIdx !== -1) {
        const key = arg.slice(2, eqIdx);
        const val = arg.slice(eqIdx + 1);
        flags[key] = val;
      } else {
        const key = arg.slice(2);
        const next = args[i + 1];
        if (
          key === "check" ||
          key === "watch" ||
          key === "include-instructions" ||
          key === "json" ||
          key === "force"
        ) {
          flags[key] = true;
        } else if (next !== undefined && !next.startsWith("-")) {
          flags[key] = next;
          i++;
        } else {
          flags[key] = true;
        }
      }
      continue;
    }
    positionals.push(arg);
  }
  return { flags, positionals };
}

function getStringFlag(flags: Record<string, string | boolean>, ...names: string[]): string | undefined {
  for (const name of names) {
    const val = flags[name];
    if (typeof val === "string" && val.trim().length > 0) {
      return val.trim();
    }
  }
  return undefined;
}

function getBoolFlag(flags: Record<string, string | boolean>, name: string): boolean {
  const val = flags[name];
  if (typeof val === "boolean") {
    return val;
  }
  if (typeof val === "string") {
    return val.toLowerCase() === "true" || val === "1";
  }
  return false;
}

async function fetchSchemaContract(opts: {
  file?: string;
  url?: string;
  token?: string;
  site?: string;
}): Promise<SiteSchemaContract> {
  if (opts.file) {
    const raw = readFileSync(resolve(opts.file), "utf8");
    return JSON.parse(raw) as SiteSchemaContract;
  }
  if (!opts.url) {
    throw new Error("Missing --url (or OVERTCMS_URL env var), or pass --file <schema.json>.");
  }
  const agent = createAgentClient({
    baseUrl: opts.url,
    apiKey: opts.token,
    site: opts.site,
  });
  return agent.schema.get();
}

async function runTypegen(args: string[]): Promise<number> {
  const { flags } = parseFlags(args);
  if (getBoolFlag(flags, "help")) {
    printTypegenHelp();
    return 0;
  }

  const lang = getStringFlag(flags, "lang")?.toLowerCase();
  if (lang && lang !== "ts" && lang !== "typescript") {
    process.stderr.write(`Error: unsupported --lang "${lang}". Only "ts" / "typescript" is supported.\n`);
    return 1;
  }

  const file = getStringFlag(flags, "file", "from-file");
  const url = getStringFlag(flags, "url") ?? process.env.OVERTCMS_URL?.trim();
  const token =
    getStringFlag(flags, "token", "api-key") ??
    process.env.OVERTCMS_AGENT_KEY?.trim() ??
    process.env.OVERTCMS_API_KEY?.trim();
  const site = getStringFlag(flags, "site") ?? process.env.OVERTCMS_SITE?.trim();
  const outPath = getStringFlag(flags, "out");
  const includeInstructions = getBoolFlag(flags, "include-instructions");
  const check = getBoolFlag(flags, "check");
  const watch = getBoolFlag(flags, "watch");
  const intervalRaw = getStringFlag(flags, "interval");
  const intervalMs = intervalRaw ? Math.max(500, Number.parseInt(intervalRaw, 10) || 5000) : 5000;

  if (file && getStringFlag(flags, "url")) {
    process.stderr.write("Error: --file and --url are mutually exclusive.\n");
    return 1;
  }
  if (check && (!outPath || outPath === "-")) {
    process.stderr.write("Error: --check requires --out <path>.\n");
    return 1;
  }

  const generateOnce = async (): Promise<{ code: number; fingerprint: string; output: string }> => {
    const contract = await fetchSchemaContract({ file, url, token, site });
    const generated = generateTypeScriptFromSchema(contract, { includeInstructions });

    if (check && outPath) {
      const resolvedOut = resolve(outPath);
      if (!existsSync(resolvedOut)) {
        process.stderr.write(
          `Typegen drift: ${outPath} does not exist. Run \`overtcms typegen --out ${outPath}\`.\n`,
        );
        return { code: 1, fingerprint: contract.schemaFingerprint, output: generated };
      }
      const existing = readFileSync(resolvedOut, "utf8");
      if (existing !== generated) {
        process.stderr.write(
          `Typegen drift: ${outPath} differs from current schema (v${contract.schemaVersion}). Re-run \`overtcms typegen --out ${outPath}\`.\n`,
        );
        return { code: 1, fingerprint: contract.schemaFingerprint, output: generated };
      }
      process.stdout.write(
        `OK: ${outPath} is up to date (schema v${contract.schemaVersion}, ${contract.schemaFingerprint}).\n`,
      );
      return { code: 0, fingerprint: contract.schemaFingerprint, output: generated };
    }

    if (!outPath || outPath === "-") {
      process.stdout.write(generated);
    } else {
      const resolvedOut = resolve(outPath);
      mkdirSync(dirname(resolvedOut), { recursive: true });
      writeFileSync(resolvedOut, generated, "utf8");
      process.stderr.write(
        `Generated ${outPath} (schema v${contract.schemaVersion}, ${contract.postTypes?.length ?? 0} post types, ${contract.components?.length ?? 0} components).\n`,
      );
    }
    return { code: 0, fingerprint: contract.schemaFingerprint, output: generated };
  };

  const first = await generateOnce();
  if (!watch || check) {
    return first.code;
  }

  let lastOutput = first.output;
  process.stderr.write(`Watching schema every ${intervalMs}ms (Ctrl+C to stop)...\n`);

  await new Promise<void>((resolveStop) => {
    const timer = setInterval(() => {
      void (async () => {
        try {
          const contract = await fetchSchemaContract({ file, url, token, site });
          const nextOutput = generateTypeScriptFromSchema(contract, { includeInstructions });
          if (nextOutput !== lastOutput) {
            lastOutput = nextOutput;
            if (!outPath || outPath === "-") {
              process.stdout.write(nextOutput);
            } else {
              const resolvedOut = resolve(outPath);
              mkdirSync(dirname(resolvedOut), { recursive: true });
              writeFileSync(resolvedOut, nextOutput, "utf8");
              process.stderr.write(
                `Updated ${outPath} (schema v${contract.schemaVersion}, ${contract.schemaFingerprint}).\n`,
              );
            }
          }
        } catch (err) {
          process.stderr.write(
            `Watch poll error: ${err instanceof Error ? err.message : String(err)}\n`,
          );
        }
      })();
    }, intervalMs);

    const stop = () => {
      clearInterval(timer);
      resolveStop();
    };
    process.once("SIGINT", stop);
    process.once("SIGTERM", stop);
  });

  return 0;
}

async function runInspect(args: string[]): Promise<number> {
  const { flags } = parseFlags(args);
  if (getBoolFlag(flags, "help")) {
    printInspectHelp();
    return 0;
  }

  const url = getStringFlag(flags, "url") ?? process.env.OVERTCMS_URL?.trim();
  const token =
    getStringFlag(flags, "token", "api-key") ??
    process.env.OVERTCMS_AGENT_KEY?.trim() ??
    process.env.OVERTCMS_API_KEY?.trim();
  const site = getStringFlag(flags, "site") ?? process.env.OVERTCMS_SITE?.trim();
  const asJson = getBoolFlag(flags, "json");

  if (!url) {
    process.stderr.write("Error: --url (or OVERTCMS_URL) is required for `overtcms inspect`.\n");
    return 1;
  }

  const delivery = createClient({ baseUrl: url, apiKey: token, site });
  const agent = createAgentClient({ baseUrl: url, apiKey: token, site });

  const [health, publicSite, discovery] = await Promise.all([
    delivery.health().catch(() => undefined),
    delivery.site().catch(() => undefined),
    agent.discovery().catch(() => undefined),
  ]);

  let schema: SiteSchemaContract | undefined;
  try {
    schema = await agent.schema.get();
  } catch {
    schema = undefined;
  }

  if (asJson) {
    process.stdout.write(
      `${JSON.stringify({ health, site: publicSite, discovery, schema }, null, 2)}\n`,
    );
    return 0;
  }

  const collections = (schema?.postTypes ?? []).filter((p) => p.kind !== "singleton");
  const singletons = (schema?.postTypes ?? []).filter((p) => p.kind === "singleton");
  const components = schema?.components ?? [];

  process.stdout.write(`OvertCMS Instance: ${delivery.baseUrl}\n`);
  if (health) {
    process.stdout.write(
      `Health:            ${health.status} (db: ${health.database}, driver: ${health.driver}, version: ${health.version})\n`,
    );
  }
  if (publicSite) {
    process.stdout.write(
      `Site:              ${publicSite.name} (${publicSite.slug}) — locales: ${publicSite.locales.join(", ")}\n`,
    );
    if (publicSite.baseUrl) {
      process.stdout.write(`Base URL:          ${publicSite.baseUrl}\n`);
    }
  }
  if (discovery) {
    process.stdout.write(
      `Schema:            v${discovery.schemaVersion} (${discovery.schemaFingerprint})\n`,
    );
    process.stdout.write(
      `Agent Writes:      ${discovery.agentWritesPaused ? "PAUSED" : "active"}\n`,
    );
  }
  if (schema) {
    process.stdout.write(`\nCollections (${collections.length}):\n`);
    for (const c of collections) {
      process.stdout.write(`  - ${c.slug} (${c.fields.length} fields)\n`);
    }
    process.stdout.write(`\nSingletons (${singletons.length}):\n`);
    for (const s of singletons) {
      process.stdout.write(`  - ${s.slug} (${s.fields.length} fields)\n`);
    }
    process.stdout.write(`\nComponents (${components.length}):\n`);
    for (const comp of components) {
      process.stdout.write(`  - ${comp.slug} (${comp.fields.length} fields)\n`);
    }
  } else {
    process.stdout.write(
      `\nTip: pass --token (or set OVERTCMS_AGENT_KEY) to list collections, singletons, and components.\n`,
    );
  }

  return 0;
}

export type SupportedFramework =
  | "next"
  | "astro"
  | "sveltekit"
  | "remix"
  | "vite"
  | "bun"
  | "node";

export function detectFramework(projectDir: string): SupportedFramework {
  const pkgPath = join(projectDir, "package.json");
  if (existsSync(pkgPath)) {
    try {
      const pkg = JSON.parse(readFileSync(pkgPath, "utf8")) as {
        dependencies?: Record<string, string>;
        devDependencies?: Record<string, string>;
      };
      const allDeps = {
        ...(pkg.dependencies ?? {}),
        ...(pkg.devDependencies ?? {}),
      };
      if ("next" in allDeps) return "next";
      if ("astro" in allDeps) return "astro";
      if ("@sveltejs/kit" in allDeps) return "sveltekit";
      if ("@remix-run/node" in allDeps || "@remix-run/react" in allDeps || "react-router" in allDeps) {
        return "remix";
      }
      if ("vite" in allDeps) return "vite";
      if ("bun-types" in allDeps || "@types/bun" in allDeps) return "bun";
    } catch {
      // Ignore malformed package.json
    }
  }
  if (existsSync(join(projectDir, "bun.lock")) || existsSync(join(projectDir, "bun.lockb"))) {
    return "bun";
  }
  return "node";
}

function renderStarterClient(framework: SupportedFramework): { filePath: string; content: string } {
  switch (framework) {
    case "next":
      return {
        filePath: "lib/overtcms.ts",
        content: `import { createNextClient } from "@overtcms/sdk/next";
// Run \`npx overtcms typegen --out lib/overtcms.types.ts\` to generate OvertSchema.
// import type { OvertSchema } from "./overtcms.types";

export const cms = createNextClient({
  baseUrl: process.env.OVERTCMS_URL ?? "https://demo.overtcms.app",
  apiKey: process.env.OVERTCMS_DELIVERY_KEY,
  site: process.env.OVERTCMS_SITE,
  revalidate: 60,
});
`,
      };
    case "astro":
      return {
        filePath: "src/lib/overtcms.ts",
        content: `import { createClient } from "@overtcms/sdk";
export { overtcmsLoader } from "@overtcms/sdk/astro";
// Run \`npx overtcms typegen --out src/lib/overtcms.types.ts\` to generate OvertSchema.

export const cms = createClient({
  baseUrl: import.meta.env.OVERTCMS_URL ?? "https://demo.overtcms.app",
  apiKey: import.meta.env.OVERTCMS_DELIVERY_KEY,
  site: import.meta.env.OVERTCMS_SITE,
});
`,
      };
    case "sveltekit":
    case "vite":
      return {
        filePath: "src/lib/overtcms.ts",
        content: `import { createClient } from "@overtcms/sdk";

export const cms = createClient({
  baseUrl: import.meta.env.VITE_OVERTCMS_URL ?? "https://demo.overtcms.app",
  apiKey: import.meta.env.VITE_OVERTCMS_DELIVERY_KEY,
  site: import.meta.env.VITE_OVERTCMS_SITE,
});
`,
      };
    case "remix":
    case "bun":
    case "node":
    default:
      return {
        filePath: "src/overtcms.ts",
        content: `import { createClient } from "@overtcms/sdk";

export const cms = createClient({
  baseUrl: process.env.OVERTCMS_URL ?? "https://demo.overtcms.app",
  apiKey: process.env.OVERTCMS_DELIVERY_KEY,
  site: process.env.OVERTCMS_SITE,
});
`,
      };
  }
}

function renderEnvExample(framework: SupportedFramework): string {
  const prefix = framework === "vite" || framework === "sveltekit" ? "VITE_" : "";
  return `# OvertCMS Connection Configuration
${prefix}OVERTCMS_URL=https://demo.overtcms.app
${prefix}OVERTCMS_SITE=default
${prefix}OVERTCMS_DELIVERY_KEY=
OVERTCMS_AGENT_KEY=
OVERTCMS_WEBHOOK_SECRET=
`;
}

async function runInit(args: string[]): Promise<number> {
  const { flags } = parseFlags(args);
  if (getBoolFlag(flags, "help")) {
    printInitHelp();
    return 0;
  }

  const targetDir = resolve(getStringFlag(flags, "dir") ?? process.cwd());
  const requestedFramework = getStringFlag(flags, "framework") as SupportedFramework | undefined;
  const force = getBoolFlag(flags, "force");

  const validFrameworks = new Set<SupportedFramework>([
    "next",
    "astro",
    "sveltekit",
    "remix",
    "vite",
    "bun",
    "node",
  ]);
  if (requestedFramework && !validFrameworks.has(requestedFramework)) {
    process.stderr.write(
      `Error: unsupported --framework "${requestedFramework}". Supported: ${Array.from(validFrameworks).join(", ")}.\n`,
    );
    return 1;
  }

  const framework = requestedFramework ?? detectFramework(targetDir);
  const starter = renderStarterClient(framework);
  const clientDest = join(targetDir, starter.filePath);
  const envDest = join(targetDir, ".env.example");

  const written: string[] = [];
  const skipped: string[] = [];

  if (force || !existsSync(clientDest)) {
    mkdirSync(dirname(clientDest), { recursive: true });
    writeFileSync(clientDest, starter.content, "utf8");
    written.push(starter.filePath);
  } else {
    skipped.push(starter.filePath);
  }

  if (force || !existsSync(envDest)) {
    mkdirSync(dirname(envDest), { recursive: true });
    writeFileSync(envDest, renderEnvExample(framework), "utf8");
    written.push(".env.example");
  } else {
    skipped.push(".env.example");
  }

  process.stdout.write(`Detected framework: ${framework}\n`);
  if (written.length > 0) {
    process.stdout.write(`Created:\n${written.map((f) => `  - ${f}`).join("\n")}\n`);
  }
  if (skipped.length > 0) {
    process.stdout.write(
      `Skipped (already exists; use --force to overwrite):\n${skipped.map((f) => `  - ${f}`).join("\n")}\n`,
    );
  }
  return 0;
}

export async function main(argv: string[] = process.argv.slice(2)): Promise<number> {
  const [command, ...rest] = argv;
  if (!command || command === "-h" || command === "--help" || command === "help") {
    printHelp();
    return 0;
  }
  if (command === "-v" || command === "--version" || command === "version") {
    process.stdout.write(`${VERSION}\n`);
    return 0;
  }

  try {
    switch (command) {
      case "typegen":
      case "codegen":
        return await runTypegen(rest);
      case "inspect":
        return await runInspect(rest);
      case "init":
        return await runInit(rest);
      default:
        process.stderr.write(`Unknown command "${command}". Run \`overtcms --help\` for usage.\n`);
        return 1;
    }
  } catch (err) {
    process.stderr.write(`Error: ${err instanceof Error ? err.message : String(err)}\n`);
    return 1;
  }
}

void main().then((code) => {
  process.exitCode = code;
});
