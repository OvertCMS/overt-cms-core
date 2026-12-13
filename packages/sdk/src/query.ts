import type { FilterInput, FilterOperatorMap, FilterPrimitive } from "./types.js";

const ALLOWED_FILTER_OPS = new Set<keyof FilterOperatorMap>([
  "eq",
  "in",
  "contains",
  "gte",
  "lte",
]);

function stringifyPrimitive(value: FilterPrimitive): string {
  if (value instanceof Date) {
    return value.toISOString();
  }
  return String(value);
}

function isFilterPrimitive(value: unknown): value is FilterPrimitive {
  return (
    typeof value === "string" ||
    typeof value === "number" ||
    typeof value === "boolean" ||
    value instanceof Date
  );
}

function isFilterOperatorMap(value: unknown): value is FilterOperatorMap {
  return typeof value === "object" && value !== null && !(value instanceof Date) && !Array.isArray(value);
}

/**
 * Builds a deterministic URL query string with lexicographically sorted keys so CDN/L2
 * cache keys remain stable regardless of JS object property insertion order.
 */
export function buildQueryString(params: Record<string, string | number | boolean | string[] | undefined>): string {
  const pairs: Array<[string, string]> = [];
  for (const [key, raw] of Object.entries(params)) {
    if (raw === undefined) {
      continue;
    }
    if (Array.isArray(raw)) {
      const cleaned = raw.map((item) => item.trim()).filter((item) => item.length > 0);
      if (cleaned.length > 0) {
        pairs.push([key, cleaned.join(",")]);
      }
      continue;
    }
    if (typeof raw === "string") {
      if (raw.length > 0) {
        pairs.push([key, raw]);
      }
      continue;
    }
    pairs.push([key, String(raw)]);
  }
  return serializeSortedPairs(pairs);
}

/**
 * Serializes OvertCMS `filter[field]=value` / `filter[field][op]=value` query pairs.
 * Supports the exact 5 server operators: eq (or direct primitive shorthand), in, contains, gte, lte.
 */
export function serializeFilterPairs<TData>(filter?: FilterInput<TData>): Array<[string, string]> {
  if (!filter) {
    return [];
  }
  const pairs: Array<[string, string]> = [];
  for (const [rawField, rawValue] of Object.entries(filter)) {
    if (rawValue === undefined) {
      continue;
    }
    const field = rawField.trim();
    if (!field) {
      continue;
    }
    if (isFilterPrimitive(rawValue)) {
      pairs.push([`filter[${field}]`, stringifyPrimitive(rawValue)]);
      continue;
    }
    if (isFilterOperatorMap(rawValue)) {
      for (const [op, opVal] of Object.entries(rawValue)) {
        if (opVal === undefined) {
          continue;
        }
        if (!ALLOWED_FILTER_OPS.has(op as keyof FilterOperatorMap)) {
          throw new Error(
            `Unsupported OvertCMS filter operator "${op}" on field "${field}". Supported operators: eq, in, contains, gte, lte.`,
          );
        }
        if (op === "in") {
          if (!Array.isArray(opVal)) {
            throw new Error(`Filter "${field}[in]" expects an array of primitive values.`);
          }
          const formatted = opVal
            .map((v) => stringifyPrimitive(v as FilterPrimitive).trim())
            .filter((v) => v.length > 0);
          if (formatted.length > 0) {
            pairs.push([`filter[${field}][in]`, formatted.join(",")]);
          }
          continue;
        }
        if (!isFilterPrimitive(opVal)) {
          throw new Error(`Filter "${field}[${op}]" expects a string, number, boolean, or Date value.`);
        }
        pairs.push([`filter[${field}][${op}]`, stringifyPrimitive(opVal)]);
      }
    }
  }
  return pairs;
}

export function serializeSortedPairs(pairs: Array<[string, string]>): string {
  if (pairs.length === 0) {
    return "";
  }
  const sorted = [...pairs].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  const usp = new URLSearchParams();
  for (const [k, v] of sorted) {
    usp.append(k, v);
  }
  return usp.toString();
}

export function appendQuery(path: string, pairs: Array<[string, string]>): string {
  const qs = serializeSortedPairs(pairs);
  if (!qs) {
    return path;
  }
  return path.includes("?") ? `${path}&${qs}` : `${path}?${qs}`;
}
