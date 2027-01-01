import { Fragment, type ReactNode } from "react";

const REDACTION = /\[REDACTED_(SSN|CC|EMAIL)\]/g;
const REDACTION_LABEL: Record<string, string> = {
  SSN: "Social Security number hidden",
  CC: "Card number hidden",
  EMAIL: "Email address hidden",
};

/** Replace scrubber tokens like [REDACTED_SSN] with an ink bar that screen readers announce. */
export function renderRedactions(text: string, keyPrefix = "r"): ReactNode[] {
  const out: ReactNode[] = [];
  let last = 0;
  let i = 0;
  for (const m of text.matchAll(REDACTION)) {
    const at = m.index ?? 0;
    if (at > last) out.push(text.slice(last, at));
    const label = REDACTION_LABEL[m[1]] ?? "Hidden";
    out.push(
      <span key={`${keyPrefix}-${i++}`} className="redacted" role="img" aria-label={label} title={label} />
    );
    last = at + m[0].length;
  }
  if (last < text.length) out.push(text.slice(last));
  return out;
}

export interface CitationRef {
  name: string;
  page: number;
}

// Matches the model's inline citations: [cafe_report.pdf, Page 1], also with full-width
// brackets 【…】 (gpt-oss writes those), "page 1" or "p. 1".
const CITATION = /\s*[\[【]([^\[\]【】]+?),\s*(?:page|p\.)\s*(\d+)\s*[\]】]/gi;

/**
 * Split an answer into text and citation markers. `resolve` maps a cited
 * name + page to a footnote number (or null if it isn't one of the returned sources).
 */
export function renderAnswer(
  text: string,
  resolve: (ref: CitationRef) => number | null,
  renderMarker: (n: number, ref: CitationRef, key: string) => ReactNode
): ReactNode[] {
  // 1. Tokenise into text runs and resolved citation markers.
  type Tok = { kind: "text"; s: string } | { kind: "cite"; n: number; ref: CitationRef; key: string };
  const toks: Tok[] = [];
  let last = 0;
  let i = 0;
  for (const m of text.matchAll(CITATION)) {
    const at = m.index ?? 0;
    if (at > last) toks.push({ kind: "text", s: text.slice(last, at) });
    const ref = { name: m[1].trim(), page: Number(m[2]) };
    const n = resolve(ref);
    if (n !== null) toks.push({ kind: "cite", n, ref, key: `c-${i}` });
    last = at + m[0].length;
    i++;
  }
  if (last < text.length) toks.push({ kind: "text", s: text.slice(last) });

  // 2. Render. A marker is a box (a button), and the line may break on either side of a box,
  //    so the word before it, the marker(s) and any punctuation right after go in one no-wrap group.
  const out: ReactNode[] = [];
  let carry = ""; // leading punctuation already placed inside the previous group
  for (let t = 0; t < toks.length; t++) {
    const tok = toks[t];
    if (tok.kind !== "text") continue;
    const s = tok.s.slice(carry.length);
    carry = "";
    if (toks[t + 1]?.kind !== "cite") {
      out.push(<Fragment key={`t-${t}`}>{renderRedactions(s, `t${t}`)}</Fragment>);
      continue;
    }
    const split = s.search(/\S+$/);
    const head = split > 0 ? s.slice(0, split) : split === 0 ? "" : s;
    const lastWord = split >= 0 ? s.slice(split) : "";
    if (head) out.push(<Fragment key={`t-${t}`}>{renderRedactions(head, `t${t}`)}</Fragment>);
    const group: ReactNode[] = [lastWord];
    let u = t + 1;
    while (toks[u]?.kind === "cite") {
      const c = toks[u] as Extract<Tok, { kind: "cite" }>;
      group.push(renderMarker(c.n, c.ref, c.key));
      u++;
    }
    const next = toks[u];
    if (next?.kind === "text") {
      carry = next.s.match(/^[.,;:!?)\]”’"']+/)?.[0] ?? "";
      group.push(carry);
    }
    out.push(
      <span key={`g-${t}`} className="whitespace-nowrap">
        {group}
      </span>
    );
    t = u - 1;
  }
  // Markers at the very start (no preceding text)
  if (toks[0]?.kind === "cite") {
    const lead: ReactNode[] = [];
    for (const tok of toks) {
      if (tok.kind !== "cite") break;
      lead.push(renderMarker(tok.n, tok.ref, tok.key));
    }
    out.unshift(<Fragment key="lead">{lead}</Fragment>);
  }
  return out;
}

/** gpt-oss writes narrow no-break spaces (U+202F) and non-breaking hyphens (U+2011),
 *  which the serif draws as hairlines ("was4,85,000rupees"). Use plain ones. */
export function normalizeModelText(text: string): string {
  return text.replace(/[\u202F\u00A0\u2007]/g, " ").replace(/\u2011/g, "-");
}

export const NOT_FOUND_PHRASE = "I do not know based on the uploaded documents";
