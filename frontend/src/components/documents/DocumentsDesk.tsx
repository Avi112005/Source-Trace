"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import Link from "next/link";
import { AnimatePresence, motion, useReducedMotion } from "framer-motion";
import { AlertCircle, Check, FileText, Loader2, UploadCloud } from "lucide-react";
import { listDocuments } from "@/lib/api";
import { AuthError } from "@/lib/supabase";
import { ACCEPT_ATTR, uploadAndIndex, type UploadStatus } from "@/lib/upload";

interface Row {
  key: string;
  name: string;
  pages: number | null;
  status: UploadStatus;
  error?: string;
}

const STATUS_LABEL: Record<UploadStatus, string> = {
  uploading: "Uploading",
  reading: "Reading and indexing",
  ready: "Ready",
  failed: "Failed",
};

export function DocumentsDesk() {
  const reduce = useReducedMotion();
  const [rows, setRows] = useState<Row[]>([]);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [dragging, setDragging] = useState(false);
  const inputRef = useRef<HTMLInputElement>(null);
  const dragDepth = useRef(0);

  useEffect(() => {
    listDocuments()
      .then((docs) =>
        setRows((prev) => {
          const existing = new Set(prev.map((r) => r.key));
          const loaded = docs.filter((d) => !existing.has(d.file_id)).map<Row>((d) => ({ key: d.file_id, name: d.filename, pages: d.pages, status: "ready" }));
          return [...prev, ...loaded];
        })
      )
      .catch((e) =>
        setLoadError(e instanceof AuthError ? e.message : "Couldn't load your documents. Check that the backend is running, then reload the page.")
      );
  }, []);

  const ingest = useCallback(
    async (file: File) => {
      const key = crypto.randomUUID();
      const patch = (p: Partial<Row>) => setRows((prev) => prev.map((r) => (r.key === key ? { ...r, ...p } : r)));
      setRows((prev) => [{ key, name: file.name, pages: null, status: "uploading" }, ...prev]);
      const res = await uploadAndIndex(file, (status) => patch({ status }));
      patch(res.ok ? { status: "ready", pages: res.pages ?? null } : { status: "failed", error: res.error });
    },
    []
  );

  const addFiles = (list: FileList | null) => list && Array.from(list).forEach((f) => ingest(f));
  const readyCount = rows.filter((r) => r.status === "ready").length;

  return (
    <div className="relative isolate flex-1">
      <div className="atmos-glow atmos-glow-center pointer-events-none absolute inset-x-0 top-0 -z-10 h-[820px] [mask-image:linear-gradient(to_bottom,black_60%,transparent)]" aria-hidden="true" />
      <div className="atmos-grid pointer-events-none absolute inset-x-0 top-0 -z-10 h-[760px]" aria-hidden="true" />

      <div className="mx-auto w-full max-w-[1100px] px-5 pb-24 pt-14 md:px-12 md:pt-20">
        <div className="grid gap-6 lg:grid-cols-[minmax(0,1fr)_minmax(0,0.8fr)] lg:items-end">
          <h1 className="display text-[clamp(2.8rem,6vw,4.8rem)]">
            <span className="line-mask">
              <span className="line-rise" style={{ animationDelay: "100ms" }}>
                Your documents
              </span>
            </span>
          </h1>
          <p className="fade-in max-w-[44ch] text-[1rem] leading-relaxed text-graphite lg:pb-2" style={{ animationDelay: "300ms" }}>
            Source Trace reads the text, tables and photos you add here. Card and Social Security numbers are hidden before anything is stored.
          </p>
        </div>

        {/* Drop area */}
        <div
          data-drag={dragging}
          onDragEnter={(e) => {
            e.preventDefault();
            dragDepth.current++;
            setDragging(true);
          }}
          onDragOver={(e) => e.preventDefault()}
          onDragLeave={() => {
            dragDepth.current = Math.max(0, dragDepth.current - 1);
            if (dragDepth.current === 0) setDragging(false);
          }}
          onDrop={(e) => {
            e.preventDefault();
            dragDepth.current = 0;
            setDragging(false);
            addFiles(e.dataTransfer.files);
          }}
          className="fade-in edge glass command mt-12 flex flex-col items-center px-6 py-14 text-center md:py-16"
          style={{ animationDelay: "400ms" }}
        >
          <motion.span
            animate={dragging && !reduce ? { y: -4, scale: 1.04 } : { y: 0, scale: 1 }}
            transition={{ type: "spring", duration: 0.35, bounce: 0.2 }}
            className={`mb-5 grid size-14 place-items-center rounded-2xl border transition-colors duration-200 ${
              dragging ? "border-highlighter/60 bg-accent-soft text-accent" : "border-rule bg-glass-2 text-graphite"
            }`}
            aria-hidden="true"
          >
            <UploadCloud className="size-6" strokeWidth={1.5} />
          </motion.span>
          <p className="display text-[clamp(1.7rem,3vw,2.3rem)] leading-tight">{dragging ? "Let go to add them" : "Drop PDFs or photos here"}</p>
          <p className="mt-3 text-[0.9rem] text-graphite">PDF, PNG or JPG, up to 10 MB each.</p>
          <button
            type="button"
            onClick={() => inputRef.current?.click()}
            className="press lift mt-6 rounded-full bg-[linear-gradient(180deg,#5b8cff,#2258f0)] text-white shadow-[0_8px_20px_-8px_rgb(47_107_255/0.75),inset_0_1px_0_rgb(255_255_255/0.35)] px-5 py-2.5 text-[0.875rem] font-semibold"
          >
            Choose files
          </button>
          <input
            ref={inputRef}
            type="file"
            multiple
            accept={ACCEPT_ATTR}
            className="sr-only"
            tabIndex={-1}
            aria-label="Choose documents to add"
            onChange={(e) => {
              addFiles(e.target.files);
              e.target.value = "";
            }}
          />
        </div>

        {/* List */}
        <section className="mt-14" aria-labelledby="doc-list">
          <div className="mb-3 flex items-baseline justify-between gap-4 px-1">
            <h2 id="doc-list" className="label">
              In this browser
            </h2>
            <p className="label" aria-live="polite">
              {readyCount} ready
            </p>
          </div>

          {loadError && (
            <p role="alert" className="mb-3 rounded-xl border border-stamp/30 bg-stamp/5 px-4 py-3 text-[0.9rem] text-stamp">
              {loadError}
            </p>
          )}

          {rows.length === 0 && !loadError ? (
            <p className="edge glass rounded-2xl px-5 py-8 text-center text-[0.95rem] text-graphite">
              Nothing here yet. Add a report, an invoice or a photo of your notes, then{" "}
              <Link href="/" className="trace-link text-ink">
                ask about it
              </Link>
              .
            </p>
          ) : (
            rows.length > 0 && (
              <ul className="edge glass divide-y divide-rule overflow-hidden rounded-2xl">
                <AnimatePresence initial={false}>
                  {rows.map((r, idx) => (
                    <motion.li
                      key={r.key}
                      layout={reduce ? false : "position"}
                      initial={reduce ? { opacity: 0 } : { opacity: 0, y: -6 }}
                      animate={{ opacity: 1, y: 0 }}
                      exit={{ opacity: 0 }}
                      transition={{ duration: 0.25, ease: [0.23, 1, 0.32, 1] }}
                      className="grid grid-cols-[auto_auto_minmax(0,1fr)_auto] items-center gap-x-4 gap-y-1 px-4 py-3.5 md:grid-cols-[auto_auto_minmax(0,1fr)_6rem_12rem] md:px-5"
                    >
                      <span className="label w-5 text-ink/40">{String(idx + 1).padStart(2, "0")}</span>
                      <span className="grid size-9 place-items-center rounded-[10px] border border-rule bg-glass-2 text-graphite" aria-hidden="true">
                        <FileText className="size-4" strokeWidth={1.7} />
                      </span>
                      <p className="min-w-0 truncate text-[0.95rem] font-medium" title={r.name}>
                        {r.name}
                      </p>
                      <p className="hidden text-[0.85rem] text-graphite md:block">{r.pages ? `${r.pages} ${r.pages === 1 ? "page" : "pages"}` : ""}</p>
                      <p
                        className={`flex items-center justify-end gap-1.5 text-[0.82rem] font-medium ${
                          r.status === "failed" ? "text-stamp" : r.status === "ready" ? "text-accent" : "text-graphite"
                        }`}
                      >
                        {(r.status === "uploading" || r.status === "reading") && <Loader2 className="size-3.5 animate-spin" aria-hidden="true" />}
                        {r.status === "ready" && <Check className="size-3.5" strokeWidth={2.5} aria-hidden="true" />}
                        {r.status === "failed" && <AlertCircle className="size-3.5" aria-hidden="true" />}
                        {STATUS_LABEL[r.status]}
                      </p>
                      {r.error && <p className="col-span-full pl-[5.5rem] text-[0.85rem] text-stamp">{r.error}</p>}
                    </motion.li>
                  ))}
                </AnimatePresence>
              </ul>
            )
          )}
        </section>
      </div>
    </div>
  );
}
