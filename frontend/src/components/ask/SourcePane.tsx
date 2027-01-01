"use client";

import { useEffect, useState } from "react";
import { useReducedMotion } from "framer-motion";
import { ExternalLink, FileText } from "lucide-react";
import { authHeaders, safeHttpUrl, type SourceMeta, sourceName } from "@/lib/api";
import { renderRedactions } from "@/lib/text";

/* The evidence side: the cited page, and the exact passage the answer used,
   marked once by the amber highlighter. */
export function SourcePane({ source, footnote }: { source: SourceMeta | null; footnote: number | null }) {
  const reduce = useReducedMotion();
  const key = source ? `${source.file_id}-${source.page}-${footnote}` : "empty";
  const imageUrl = safeHttpUrl(source?.image_url);

  return (
    <>
      {source ? (
        // CSS entrance (re-keyed per source): runs on the compositor, so it stays smooth while the page is busy
        <article
          key={key}
          className="pane-in flex min-h-0 flex-col"
          aria-label={`Source ${footnote ?? ""}: ${sourceName(source)}, page ${source.page ?? 1}`}
        >
          <header className="mb-6 flex items-center justify-between gap-4">
            <div className="flex min-w-0 items-center gap-2.5">
              {footnote && (
                <span className="grid size-6 shrink-0 place-items-center rounded-[7px] bg-highlighter text-[0.72rem] font-semibold text-on-highlighter shadow-[0_0_18px_-4px_rgb(47_107_255/0.9)]">
                  {footnote}
                </span>
              )}
              <h2 className="display min-w-0 truncate text-[1.5rem] leading-tight" title={sourceName(source)}>
                {sourceName(source)}
              </h2>
            </div>
            <span className="shrink-0 rounded-full border border-rule bg-glass px-2.5 py-1 text-[0.75rem] font-medium text-graphite">Page {source.page ?? 1}</span>
          </header>

          <div className="flex min-h-0 justify-center">
            {imageUrl ? (
              <AuthedPageImage url={imageUrl} label={`Page ${source.page ?? 1} of ${sourceName(source)}`} />
            ) : (
              <p className="py-16 text-graphite">No page image for this document.</p>
            )}
          </div>

          {source.passage && (
            <figure className="mt-8">
              <figcaption className="mb-2.5 text-[0.75rem] font-medium text-graphite">The passage this answer used</figcaption>
              <blockquote className="serif max-h-[10em] overflow-y-auto pr-2 text-[1.22rem] leading-[1.6]">
                <span className={reduce ? "highlight" : "highlight highlight-sweep"}>
                  <span className="highlight-text">{renderRedactions(trimPassage(source.passage))}</span>
                </span>
              </blockquote>
            </figure>
          )}
        </article>
      ) : (
        <div key="empty" className="pane-in flex h-full flex-col items-center justify-center text-center">
          <span className="edge glass mb-5 grid size-12 place-items-center rounded-2xl text-graphite" aria-hidden="true">
            <FileText className="size-5" strokeWidth={1.6} />
          </span>
          <p className="display text-[1.6rem] leading-tight">Cited pages open here</p>
          <p className="mt-2 max-w-[34ch] text-[0.9rem] text-graphite">Select a citation number in an answer to see the page and the exact passage behind it.</p>
        </div>
      )}
    </>
  );
}

/* Chunks are cut every 500 characters, so mark clipped ends with an ellipsis. */
function trimPassage(p: string): string {
  let t = p.trim().replace(/\s+/g, " ");
  if (t && !/^[A-Z0-9"“(\[]/.test(t)) t = `…${t}`;
  if (t && !/[.!?"”)\]]$/.test(t)) t = `${t}…`;
  return t;
}

/* Page images need the bearer token (an <img> tag can't send one), so they are
   fetched with it and shown from memory as a blob: URL, released on unmount. */
function AuthedPageImage({ url, label }: { url: string; label: string }) {
  const [src, setSrc] = useState<string | null>(null);
  const [failed, setFailed] = useState(false);

  useEffect(() => {
    let cancelled = false;
    let objectUrl: string | null = null;
    (async () => {
      try {
        const res = await fetch(url, { headers: await authHeaders() });
        if (!res.ok) throw new Error(String(res.status));
        const blob = await res.blob();
        if (!blob.type.startsWith("image/")) throw new Error("not an image");
        objectUrl = URL.createObjectURL(blob);
        if (!cancelled) setSrc(objectUrl);
      } catch {
        if (!cancelled) setFailed(true);
      }
    })();
    return () => {
      cancelled = true;
      if (objectUrl) URL.revokeObjectURL(objectUrl);
    };
  }, [url]);

  if (failed) return <p className="py-16 text-graphite">The page image couldn&apos;t be loaded.</p>;
  if (!src) return <div className="h-[34dvh] w-[min(100%,24rem)] animate-pulse rounded-[10px] bg-rule/60 lg:h-[min(50dvh,540px)]" aria-label="Loading page image" />;

  return (
    <a
      href={src}
      target="_blank"
      rel="noreferrer"
      className="group relative block rounded-[10px] bg-sheet p-0 shadow-[0_0_0_1px_rgb(255_255_255/0.06),0_30px_70px_-24px_rgb(0_0_0/0.8),0_0_80px_-30px_rgb(47_107_255/0.35)]"
      aria-label={`Open ${label} full size`}
    >
      {/* eslint-disable-next-line @next/next/no-img-element */}
      <img src={src} alt={label} className="block max-h-[34dvh] w-auto max-w-full rounded-[10px] object-contain lg:max-h-[min(50dvh,540px)]" />
      <span className="absolute right-2.5 top-2.5 flex items-center gap-1 rounded-full bg-black/70 px-2 py-1 text-[0.7rem] font-medium text-white opacity-0 transition-opacity duration-150 group-hover:opacity-100 group-focus-visible:opacity-100">
        <ExternalLink className="size-3" /> Full size
      </span>
    </a>
  );
}
