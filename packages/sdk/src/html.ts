import type { OvertEntry, OvertHTMLHeading, OvertHTMLProjection } from "./types.js";

export interface OvertTocNode extends OvertHTMLHeading {
  children: OvertTocNode[];
}

/**
 * Builds a nested table-of-contents tree from the flat `headings` array returned by
 * OvertCMS Delivery API HTML projections (`?include=headings`).
 */
export function buildTocTree(headings: ReadonlyArray<OvertHTMLHeading>): OvertTocNode[] {
  const roots: OvertTocNode[] = [];
  const stack: OvertTocNode[] = [];

  for (const heading of headings) {
    const node: OvertTocNode = {
      level: heading.level,
      id: heading.id,
      text: heading.text,
      children: [],
    };

    while (stack.length > 0 && stack[stack.length - 1]!.level >= node.level) {
      stack.pop();
    }

    if (stack.length === 0) {
      roots.push(node);
    } else {
      stack[stack.length - 1]!.children.push(node);
    }
    stack.push(node);
  }

  return roots;
}

/**
 * Safely retrieves the derived HTML projection for a `rich_html` field from a Delivery entry.
 */
export function getProjection<TData = Record<string, unknown>>(
  entry: Pick<OvertEntry<TData>, "projections"> | null | undefined,
  fieldKey: string,
): OvertHTMLProjection | undefined {
  if (!entry?.projections) {
    return undefined;
  }
  return entry.projections[fieldKey];
}

/**
 * Serializes a JSON-LD value safely for embedding inside `<script type="application/ld+json">`,
 * escaping `<`, `>`, `&`, `\u2028`, and `\u2029` to prevent script breakout / XSS.
 */
export function serializeJsonLd(jsonLd: unknown): string {
  const raw = JSON.stringify(jsonLd);
  if (raw === undefined) {
    return "null";
  }
  return raw
    .replace(/</g, "\\u003c")
    .replace(/>/g, "\\u003e")
    .replace(/&/g, "\\u0026")
    .replace(/\u2028/g, "\\u2028")
    .replace(/\u2029/g, "\\u2029");
}

export interface ReadingTimeEstimate {
  words: number;
  minutes: number;
}

/**
 * Estimates reading time from plain text (default: 200 words per minute, matching OvertCMS server projection).
 */
export function estimateReadingTime(
  plainText: string,
  wordsPerMinute: number = 200,
): ReadingTimeEstimate {
  const trimmed = plainText.trim();
  if (!trimmed) {
    return { words: 0, minutes: 0 };
  }
  const words = trimmed.split(/\s+/).filter(Boolean).length;
  const wpm = wordsPerMinute > 0 && Number.isFinite(wordsPerMinute) ? wordsPerMinute : 200;
  const minutes = Math.max(1, Math.ceil(words / wpm));
  return { words, minutes };
}
