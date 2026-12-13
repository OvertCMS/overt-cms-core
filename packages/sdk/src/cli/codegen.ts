import { createHash } from "node:crypto";
import type {
  ComponentDefinition,
  FieldConstraints,
  FieldDefinition,
  ListItemSpec,
  ListVariant,
  PostTypeDefinition,
  SiteSchemaContract,
} from "../agent.js";

const MAX_TYPE_WALK_DEPTH = 16;

export interface TypegenOptions {
  /** Append field/component/post-type editorial instructions to JSDoc comments. */
  includeInstructions?: boolean;
}

const RESERVED_TS_IDENTIFIERS = new Set<string>([
  "Array", "Boolean", "Date", "Error", "Function",
  "Map", "Number", "Object", "Promise", "Record",
  "RegExp", "Set", "String", "Symbol",
  "Partial", "Required", "Readonly", "Pick", "Omit",
  "Exclude", "Extract", "NonNullable", "ReturnType",
  "any", "unknown", "never", "void", "null", "undefined",
  "string", "number", "boolean", "symbol", "bigint", "object",
  "class", "interface", "type", "enum", "namespace",
  "default", "export", "import", "const", "let", "var",
  "OvertFocalPoint", "OvertImageValue", "OvertAudioValue",
  "OvertVideoValue", "OvertFileValue", "OvertRef",
  "OvertHTMLHeading", "OvertHTMLProjection", "OvertEntry",
  "OvertCollectionResponse", "OvertSingleResponse",
  "OvertComponents", "OvertCollections", "OvertSingletons",
  "OvertPostTypes", "OvertSchema",
]);

function isASCIIAlpha(code: number): boolean {
  return (code >= 65 && code <= 90) || (code >= 97 && code <= 122);
}

function isASCIIDigit(code: number): boolean {
  return code >= 48 && code <= 57;
}

function pascalCase(input: string): string {
  let out = "";
  let upperNext = true;
  for (const ch of input) {
    const code = ch.codePointAt(0) ?? 0;
    if (isASCIIAlpha(code) || isASCIIDigit(code)) {
      if (upperNext) {
        out += ch.toUpperCase();
        upperNext = false;
      } else {
        out += ch;
      }
    } else {
      upperNext = true;
    }
  }
  if (!out) {
    return "Type";
  }
  const firstCode = out.charCodeAt(0);
  if (isASCIIDigit(firstCode)) {
    return `T${out}`;
  }
  return out;
}

function slugHashSuffix(slug: string): string {
  return createHash("sha256")
    .update(slug, "utf8")
    .digest("hex")
    .slice(0, 16)
    .toUpperCase();
}

function isValidJSIdentifier(s: string): boolean {
  if (!s) {
    return false;
  }
  for (let i = 0; i < s.length; i++) {
    const code = s.charCodeAt(i);
    if (i === 0) {
      if (!isASCIIAlpha(code) && code !== 95 && code !== 36) {
        return false;
      }
    } else {
      if (!isASCIIAlpha(code) && !isASCIIDigit(code) && code !== 95 && code !== 36) {
        return false;
      }
    }
  }
  return true;
}

const CONTROL_OR_FORMAT_RE = /[\p{Cc}\p{Cf}\u2028\u2029]/gu;

function tsStringLiteral(s: string): string {
  const raw = JSON.stringify(s);
  return raw.replace(CONTROL_OR_FORMAT_RE, (ch) => {
    const cp = ch.codePointAt(0)!;
    if (cp <= 0xffff) {
      return `\\u${cp.toString(16).padStart(4, "0")}`;
    }
    const offset = cp - 0x10000;
    const r1 = 0xd800 + (offset >> 10);
    const r2 = 0xdc00 + (offset & 0x3ff);
    return `\\u${r1.toString(16).padStart(4, "0")}\\u${r2.toString(16).padStart(4, "0")}`;
  });
}

function formatPropertyKey(key: string): string {
  if (isValidJSIdentifier(key)) {
    return key;
  }
  return tsStringLiteral(key);
}

function cleanDocLine(input?: string): string {
  if (!input) {
    return "";
  }
  let s = input.replace(/[\r\n\t\u2028\u2029]/g, " ");
  s = s.replace(/[\p{Cc}\p{Cf}]/gu, "");
  s = s.trim().replace(/\s+/g, " ");
  if (!s) {
    return "";
  }
  while (s.includes("*/")) {
    s = s.replaceAll("*/", "*\\/");
  }
  return s;
}

function effectiveKind(pt: PostTypeDefinition): "collection" | "singleton" {
  return pt.kind === "singleton" ? "singleton" : "collection";
}

function fieldsHaveKey(fields: FieldDefinition[] | undefined, key: string): boolean {
  return Boolean(fields?.some((f) => f.key === key));
}

function jsonFieldTypeExpr(raw: unknown): string {
  if (!raw || typeof raw !== "object") {
    return "unknown";
  }
  const schemaType = (raw as { type?: unknown }).type;
  if (typeof schemaType === "string") {
    switch (schemaType) {
      case "object":
        return "Record<string, unknown>";
      case "array":
        return "unknown[]";
      case "string":
        return "string";
      case "number":
      case "integer":
        return "number";
      case "boolean":
        return "boolean";
      case "null":
        return "null";
    }
  }
  return "unknown";
}

/**
 * Generates a deterministic, self-contained TypeScript module matching
 * `internal/codegen/typescript.go` byte-for-byte in naming, collision suffixing,
 * field optionality, and runtime shapes, plus `export interface OvertSchema`.
 */
export function generateTypeScriptFromSchema(
  contract: SiteSchemaContract,
  opts: TypegenOptions = {},
): string {
  const comps = [...(contract.components ?? [])].sort((a, b) =>
    a.slug < b.slug ? -1 : a.slug > b.slug ? 1 : 0,
  );
  const pts = [...(contract.postTypes ?? [])].sort((a, b) =>
    a.slug < b.slug ? -1 : a.slug > b.slug ? 1 : 0,
  );

  const usedNames = new Set<string>(RESERVED_TS_IDENTIFIERS);
  const compByKey = new Map<string, ComponentDefinition>();
  const compNames = new Map<string, string>();
  const ptData = new Map<string, string>();
  const ptEntry = new Map<string, string>();

  function allocName(candidate: string, slug: string): string {
    const cleanCandidate = candidate || "GeneratedType";
    if (!usedNames.has(cleanCandidate)) {
      usedNames.add(cleanCandidate);
      return cleanCandidate;
    }
    if (slug) {
      const hashed = `${cleanCandidate}_${slugHashSuffix(slug)}`;
      if (!usedNames.has(hashed)) {
        usedNames.add(hashed);
        return hashed;
      }
    }
    for (let i = 2; ; i++) {
      const alt = `${cleanCandidate}${i}`;
      if (!usedNames.has(alt)) {
        usedNames.add(alt);
        return alt;
      }
    }
  }

  const seenCompBase = new Set<string>();
  for (const c of comps) {
    compByKey.set(c.slug, c);
    let base = pascalCase(c.slug);
    if (seenCompBase.has(base)) {
      base += `_${slugHashSuffix(c.slug)}`;
    } else {
      seenCompBase.add(base);
    }
    compNames.set(c.slug, allocName(`${base}Component`, c.slug));
  }

  const seenPTBase = new Set<string>();
  for (const pt of pts) {
    let base = pascalCase(pt.slug);
    if (seenPTBase.has(base)) {
      base += `_${slugHashSuffix(pt.slug)}`;
    } else {
      seenPTBase.add(base);
    }
    ptData.set(pt.slug, allocName(`${base}Data`, pt.slug));
    ptEntry.set(pt.slug, allocName(`${base}Entry`, pt.slug));
  }

  const out: string[] = [];

  function writeJSDoc(
    indent: string,
    label?: string,
    description?: string,
    instruction?: string,
    deprecated?: boolean,
    replacedBy?: string,
  ): void {
    const lines: string[] = [];
    const cleanLabel = cleanDocLine(label);
    const cleanDesc = cleanDocLine(description);
    if (cleanLabel) {
      lines.push(cleanLabel);
    }
    if (cleanDesc && cleanDesc !== cleanLabel) {
      lines.push(cleanDesc);
    }
    if (opts.includeInstructions) {
      const cleanInstr = cleanDocLine(instruction);
      if (cleanInstr) {
        lines.push(`Instruction: ${cleanInstr}`);
      }
    }
    if (deprecated) {
      const rb = cleanDocLine(replacedBy);
      lines.push(rb ? `@deprecated Replaced by ${rb}` : "@deprecated");
    }
    if (lines.length === 0) {
      return;
    }
    if (lines.length === 1) {
      out.push(`${indent}/** ${lines[0]} */\n`);
      return;
    }
    out.push(`${indent}/**\n`);
    for (const line of lines) {
      out.push(`${indent} * ${line}\n`);
    }
    out.push(`${indent} */\n`);
  }

  function selectTypeExpr(c?: FieldConstraints): string {
    let elem: string;
    const options = c?.options ?? [];
    if (options.length === 0) {
      elem = "string";
    } else {
      const vals: string[] = [];
      const seen = new Set<string>();
      for (const opt of options) {
        const q = tsStringLiteral(opt.value);
        if (seen.has(q)) {
          continue;
        }
        seen.add(q);
        vals.push(q);
      }
      if (c?.allowCustom) {
        vals.push("(string & {})");
      }
      elem = vals.join(" | ");
    }
    return c?.multiple ? `Array<${elem}>` : elem;
  }

  function referenceTypeExpr(c?: FieldConstraints): string {
    const targets = c?.targets ?? [];
    let single: string;
    if (targets.length === 0) {
      single = "OvertRef";
    } else {
      const resolved: string[] = [];
      const seen = new Set<string>();
      for (const slug of targets) {
        const entryName = ptEntry.get(slug) ?? "OvertEntry<Record<string, unknown>>";
        if (seen.has(entryName)) {
          continue;
        }
        seen.add(entryName);
        resolved.push(entryName);
      }
      resolved.sort();
      single = `OvertRef<${resolved.join(" | ")}>`;
    }
    return c?.multiple ? `Array<${single}>` : single;
  }

  function objectTypeExpr(
    compRef: string | undefined,
    inlineFields: FieldDefinition[] | undefined,
    indent: string,
    depth: number,
  ): string {
    if (compRef) {
      const name = compNames.get(compRef);
      if (name) {
        return name;
      }
    }
    if (!inlineFields || inlineFields.length === 0) {
      return "Record<string, unknown>";
    }
    const buf: string[] = ["{\n"];
    writeFieldListInto(buf, inlineFields, `${indent}  `, depth);
    buf.push(`${indent}}`);
    return buf.join("");
  }

  function variantTypeExpr(v: ListVariant, indent: string, depth: number): string {
    const tag = tsStringLiteral(v.type);
    if (v.componentRef) {
      const compName = compNames.get(v.componentRef);
      if (compName) {
        const comp = compByKey.get(v.componentRef);
        if (comp && fieldsHaveKey(comp.fields, "type")) {
          return `({ type: ${tag} } & Omit<${compName}, "type">)`;
        }
        return `({ type: ${tag} } & ${compName})`;
      }
    }
    const nonTypeFields = (v.fields ?? []).filter((f) => f.key !== "type");
    if (nonTypeFields.length === 0) {
      return `{ type: ${tag} }`;
    }
    const buf: string[] = ["{\n", `${indent}  type: ${tag};\n`];
    writeFieldListInto(buf, nonTypeFields, `${indent}  `, depth);
    buf.push(`${indent}}`);
    return buf.join("");
  }

  function listTypeExpr(spec: ListItemSpec | undefined, indent: string, depth: number): string {
    if (!spec || depth > MAX_TYPE_WALK_DEPTH) {
      return "unknown[]";
    }
    if (spec.variants && spec.variants.length > 0) {
      const parts = spec.variants.map((v) => variantTypeExpr(v, indent, depth + 1));
      return `Array<${parts.join(" | ")}>`;
    }
    let effType = spec.type;
    if (!effType) {
      if (spec.componentRef || (spec.fields && spec.fields.length > 0)) {
        effType = "object";
      } else if (
        spec.constraints &&
        (spec.constraints.componentRef ||
          (spec.constraints.fields && spec.constraints.fields.length > 0))
      ) {
        effType = "object";
      } else if (spec.constraints?.of) {
        effType = "list";
      }
    }
    if (effType === "object") {
      let compRef = spec.componentRef;
      let fields = spec.fields;
      if (!compRef && (!fields || fields.length === 0) && spec.constraints) {
        compRef = spec.constraints.componentRef;
        fields = spec.constraints.fields;
      }
      return `Array<${objectTypeExpr(compRef, fields, indent, depth + 1)}>`;
    }
    if (!effType) {
      return "unknown[]";
    }
    const elem = fieldTypeExpr(effType, spec.constraints, indent, depth + 1);
    return `Array<${elem}>`;
  }

  function fieldTypeExpr(
    ft: FieldDefinition["type"],
    c: FieldConstraints | undefined,
    indent: string,
    depth: number,
  ): string {
    if (depth > MAX_TYPE_WALK_DEPTH) {
      return "unknown";
    }
    switch (ft) {
      case "string":
      case "text":
      case "slug":
      case "rich_html":
      case "date":
      case "datetime":
      case "time":
      case "url":
        return "string";
      case "number":
        return "number";
      case "boolean":
        return "boolean";
      case "select":
        return selectTypeExpr(c);
      case "reference":
        return referenceTypeExpr(c);
      case "image":
        return "OvertImageValue";
      case "audio":
        return "OvertAudioValue";
      case "video":
        return "OvertVideoValue";
      case "file":
        return "OvertFileValue";
      case "object":
        return objectTypeExpr(c?.componentRef, c?.fields, indent, depth);
      case "list":
        return listTypeExpr(c?.of, indent, depth);
      case "json":
        return jsonFieldTypeExpr(c?.jsonSchema);
      default:
        return "unknown";
    }
  }

  function writeFieldListInto(
    target: string[],
    fields: FieldDefinition[] | undefined,
    indent: string,
    depth: number,
  ): void {
    for (const f of fields ?? []) {
      const savedOutLen = out.length;
      writeJSDoc(indent, f.label, f.description, f.instruction, f.deprecated, f.replacedBy);
      if (target !== out && out.length > savedOutLen) {
        target.push(...out.splice(savedOutLen));
      }
      const isWritable = f.writable !== false;
      const reqOn = f.requiredOn || "publish";
      const hasDefault = f.defaultValue !== undefined && f.defaultValue !== null;
      const opt =
        f.required && reqOn === "draft" && ((isWritable && !f.readOnly) || hasDefault)
          ? ""
          : "?";
      const tsType = fieldTypeExpr(f.type, f.constraints, indent, depth + 1);
      target.push(`${indent}${formatPropertyKey(f.key)}${opt}: ${tsType};\n`);
    }
  }

  const schemaVersion =
    typeof contract.schemaVersion === "number" && Number.isFinite(contract.schemaVersion)
      ? contract.schemaVersion
      : 0;

  out.push("// Code generated by overtcms typegen. DO NOT EDIT.\n");
  if (contract.site?.slug) {
    out.push(`// Site: ${cleanDocLine(contract.site.slug)}\n`);
  }
  out.push(`// Schema Version: ${schemaVersion}\n`);
  if (contract.schemaFingerprint) {
    out.push(`// Schema Fingerprint: ${cleanDocLine(contract.schemaFingerprint)}\n`);
  }
  out.push("\n");
  out.push(`export const OVERTCMS_SCHEMA_VERSION = ${schemaVersion} as const;\n`);
  out.push(
    `export const OVERTCMS_SCHEMA_FINGERPRINT = ${tsStringLiteral(contract.schemaFingerprint ?? "")} as const;\n\n`,
  );

  out.push(`export interface OvertFocalPoint {
  x: number;
  y: number;
}

export interface OvertImageValue {
  assetId: string;
  alt?: string;
  caption?: string;
  title?: string;
  focalPoint?: OvertFocalPoint;
}

export interface OvertAudioValue {
  assetId: string;
  alt?: string;
  title?: string;
  caption?: string;
  transcript?: string;
  durationMs?: number;
}

export interface OvertVideoValue {
  assetId: string;
  alt?: string;
  title?: string;
  caption?: string;
  posterAssetId?: string;
  durationMs?: number;
}

export interface OvertFileValue {
  assetId: string;
  alt?: string;
  title?: string;
  description?: string;
}

/** Reference value: entry ID string by default, expanded target entry when ?expand= is requested, or null when an expanded target is unpublished/unavailable. */
export type OvertRef<T = OvertEntry<Record<string, unknown>>> = string | T | null;

export interface OvertHTMLHeading {
  level: number;
  id: string;
  text: string;
}

export interface OvertHTMLProjection {
  plainText?: string;
  wordCount?: number;
  readingTime?: number;
  headings?: OvertHTMLHeading[];
}

export interface OvertEntry<TData = Record<string, unknown>> {
  id: string;
  postType: string;
  locale: string;
  slug: string;
  publicUrl: string;
  publishedAt?: string;
  updatedAt: string;
  data: TData;
  projections?: Record<string, OvertHTMLProjection>;
  children?: Array<OvertEntry<TData>>;
}

export interface OvertCollectionResponse<TData = Record<string, unknown>> {
  items: Array<OvertEntry<TData>>;
  nextCursor?: string;
  hasMore: boolean;
}

export interface OvertSingleResponse<TData = Record<string, unknown>> {
  entry: OvertEntry<TData>;
  preview?: boolean;
}
`);

  if (comps.length > 0) {
    out.push("\n// --- Reusable Components ---\n");
    for (const comp of comps) {
      out.push("\n");
      writeJSDoc("", comp.label, "", comp.instruction, false, "");
      out.push(`export interface ${compNames.get(comp.slug)} {\n`);
      writeFieldListInto(out, comp.fields, "  ", 0);
      out.push("}\n");
    }
  }

  if (pts.length > 0) {
    out.push("\n// --- Post Types ---\n");
    for (const pt of pts) {
      out.push("\n");
      const title = pt.singularName || pt.slug;
      writeJSDoc("", title, `Kind: ${effectiveKind(pt)}`, pt.instruction, false, "");
      out.push(`export interface ${ptData.get(pt.slug)} {\n`);
      writeFieldListInto(out, pt.fields, "  ", 0);
      out.push("}\n\n");
      out.push(`export type ${ptEntry.get(pt.slug)} = OvertEntry<${ptData.get(pt.slug)}>;\n`);
    }
  }

  out.push("\n// --- Schema Maps ---\n\n");
  out.push("export interface OvertComponents {\n");
  for (const comp of comps) {
    out.push(`  ${formatPropertyKey(comp.slug)}: ${compNames.get(comp.slug)};\n`);
  }
  out.push("}\n\n");

  out.push("export interface OvertCollections {\n");
  for (const pt of pts) {
    if (effectiveKind(pt) === "collection") {
      out.push(`  ${formatPropertyKey(pt.slug)}: ${ptData.get(pt.slug)};\n`);
    }
  }
  out.push("}\n\n");

  out.push("export interface OvertSingletons {\n");
  for (const pt of pts) {
    if (effectiveKind(pt) === "singleton") {
      out.push(`  ${formatPropertyKey(pt.slug)}: ${ptData.get(pt.slug)};\n`);
    }
  }
  out.push("}\n\n");

  out.push("export interface OvertPostTypes {\n");
  for (const pt of pts) {
    out.push(`  ${formatPropertyKey(pt.slug)}: ${ptData.get(pt.slug)};\n`);
  }
  out.push("}\n\n");

  out.push("export interface OvertSchema {\n");
  out.push("  collections: OvertCollections;\n");
  out.push("  singletons: OvertSingletons;\n");
  out.push("  components: OvertComponents;\n");
  out.push("}\n");

  return out.join("");
}
