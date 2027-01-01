"use client";

import { Fragment, useCallback, useEffect, useMemo, useRef, useState } from "react";
import Link from "next/link";
import { AnimatePresence, motion, useReducedMotion } from "framer-motion";
import { FileText, X } from "lucide-react";
import { API_URL, authHeaders, type ChatReply, type IndexedDocument, listDocuments, type SourceMeta, sourceName } from "@/lib/api";
import { AuthError } from "@/lib/supabase";
import { normalizeModelText, NOT_FOUND_PHRASE, renderAnswer, renderRedactions, type CitationRef } from "@/lib/text";
import { CommandBar } from "./CommandBar";
import { DocPreviewCard } from "./DocPreviewCard";
import { SourcePane } from "./SourcePane";

interface Message {
  id: string;
  role: "user" | "assistant";
  content: string;
  sources: SourceMeta[];
  error?: boolean;
  /** Server-issued signature for this question/answer pair (forged history is dropped server-side). */
  sig?: string;
  /** The answer exactly as the server signed it (display text may be tidied). */
  wire?: string;
  /** The position the server signed this question/answer pair with. */
  turn?: number;
}

interface Selection {
  messageId: string;
  index: number; // 0-based index into message.sources
}

/** The last signed question/answer pairs plus the new question. The server uses at most
 *  six earlier pairs, so older ones are not sent (keeps requests small in long chats). */
const HISTORY_PAIRS = 6;
function recentHistory(all: Message[]): Message[] {
  const ok = all.filter((m) => !m.error);
  const question = ok[ok.length - 1];
  const pairs: Message[] = [];
  for (let i = ok.length - 2; i > 0 && pairs.length < HISTORY_PAIRS * 2; i--) {
    const a = ok[i];
    const q = ok[i - 1];
    if (a.role === "assistant" && q.role === "user" && a.sig && a.turn !== undefined) {
      pairs.unshift(q, a);
      i--;
    }
  }
  return [...pairs, question];
}

export function AskDesk() {
  const reduce = useReducedMotion();
  const [messages, setMessages] = useState<Message[]>([]);
  // One random id per page session; the server binds signed history to it.
  const conversationId = useRef<string>(crypto.randomUUID());
  const [input, setInput] = useState("");
  const [pending, setPending] = useState(false);
  const [docs, setDocs] = useState<IndexedDocument[] | null>(null);
  const [authError, setAuthError] = useState<string | null>(null);
  const [selected, setSelected] = useState<Selection | null>(null);
  const [sheetOpen, setSheetOpen] = useState(false);
  const scrollRef = useRef<HTMLDivElement>(null);

  const refreshDocs = useCallback(() => {
    listDocuments()
      .then((d) => {
        setDocs(d);
        setAuthError(null);
      })
      .catch((e) => {
        setDocs(null);
        if (e instanceof AuthError) setAuthError(e.message);
      });
  }, []);

  useEffect(refreshDocs, [refreshDocs]);

  useEffect(() => {
    const el = scrollRef.current;
    if (el) el.scrollTo({ top: el.scrollHeight, behavior: reduce ? "auto" : "smooth" });
  }, [messages, pending, reduce]);

  const selectedSource = useMemo(() => {
    if (!selected) return null;
    const m = messages.find((x) => x.id === selected.messageId);
    return m?.sources[selected.index] ?? null;
  }, [selected, messages]);

  const choose = useCallback((messageId: string, index: number) => {
    setSelected({ messageId, index });
    if (window.matchMedia("(max-width: 1023px)").matches) setSheetOpen(true);
  }, []);

  const ask = useCallback(
    async (question: string) => {
      const q = question.trim();
      if (!q || pending) return;
      const userMsg: Message = { id: crypto.randomUUID(), role: "user", content: q, sources: [] };
      const history = [...messages, userMsg];
      setMessages(history);
      setInput("");
      setPending(true);
      try {
        const res = await fetch(`${API_URL}/chat/`, {
          method: "POST",
          headers: { "Content-Type": "application/json", ...(await authHeaders()) },
          body: JSON.stringify({
            messages: recentHistory(history).map((m) =>
              m.role === "assistant"
                ? { role: m.role, content: m.wire ?? m.content, sig: m.sig, turn: m.turn }
                : { role: m.role, content: m.content },
            ),
            conversation_id: conversationId.current,
          }),
        });
        if (res.status === 429) throw new Error("rate");
        if (!res.ok) throw new Error("server");
        const data: ChatReply = await res.json();
        const sources = dedupe(data.sources ?? []);
        const reply: Message = { id: crypto.randomUUID(), role: "assistant", content: normalizeModelText(data.answer || ""), sources, sig: data.sig, wire: data.answer, turn: data.turn };
        setMessages((prev) => [...prev, reply]);
        if (sources.length) setSelected({ messageId: reply.id, index: 0 });
      } catch (e) {
        const rate = e instanceof Error && e.message === "rate";
        const authFailed = e instanceof AuthError;
        setMessages((prev) => [
          ...prev,
          {
            id: crypto.randomUUID(),
            role: "assistant",
            content: authFailed
              ? `${(e as AuthError).message} Reload the page to try again.`
              : rate
              ? "Too many questions in a minute. Wait a moment, then ask again."
              : "Couldn't reach the Source Trace server. Check that the backend is running, then ask again.",
            sources: [],
            error: true,
          },
        ]);
      } finally {
        setPending(false);
      }
    },
    [messages, pending]
  );

  const suggestions = useMemo(() => buildSuggestions(docs), [docs]);

  if (messages.length === 0) {
    return <Landing input={input} setInput={setInput} onAsk={ask} docs={docs} suggestions={suggestions} onIndexed={refreshDocs} authError={authError} />;
  }

  return (
    <div className="mx-auto grid h-[calc(100dvh-4rem-1px)] w-full max-w-[1440px] lg:grid-cols-[minmax(0,1fr)_minmax(0,0.95fr)]">
      {/* Conversation */}
      <section aria-label="Conversation" className="relative flex min-h-0 flex-col">
        <div ref={scrollRef} className="min-h-0 flex-1 overflow-y-auto px-5 pb-10 pt-10 md:px-12" aria-live="polite" aria-busy={pending}>
          <ol className="mx-auto flex max-w-[44rem] flex-col gap-12">
            {messages.map((m) => (
              <li key={m.id}>
                <MessageView message={m} selected={selected} onChoose={choose} />
              </li>
            ))}
            {pending && (
              <li className="flex items-center gap-3 text-[0.9rem] text-graphite">
                <span className="reading-rule" aria-hidden="true" />
                Reading your documents
              </li>
            )}
          </ol>
        </div>
        {/* command bar floats over a fade, not a hard divider */}
        <div className="relative px-5 pb-5 md:px-12 md:pb-7">
          <div className="pointer-events-none absolute inset-x-0 -top-10 h-10 bg-gradient-to-t from-paper to-transparent" aria-hidden="true" />
          <div className="mx-auto max-w-[44rem]">
            <CommandBar value={input} onChange={setInput} onSubmit={() => ask(input)} disabled={pending} onIndexed={refreshDocs} autoFocus />
          </div>
        </div>
      </section>

      {/* Evidence (desktop): a glass light table */}
      <aside aria-label="Source page" className="hidden min-h-0 p-4 pl-0 lg:block">
        <div className="edge glass relative h-full overflow-hidden rounded-[22px]">
          <div className="atmos-grid pointer-events-none absolute inset-0 opacity-70" aria-hidden="true" />
          <div className="relative h-full overflow-y-auto px-10 py-9">
            <SourcePane source={selectedSource} footnote={selected ? selected.index + 1 : null} />
          </div>
        </div>
      </aside>

      {/* Evidence (phone / tablet): a sheet that slides up */}
      <SourceSheet open={sheetOpen} onClose={() => setSheetOpen(false)}>
        <SourcePane source={selectedSource} footnote={selected ? selected.index + 1 : null} />
      </SourceSheet>
    </div>
  );
}

/* ───────────────────────── Landing ───────────────────────── */

function Landing({
  input,
  setInput,
  onAsk,
  docs,
  suggestions,
  onIndexed,
  authError,
}: {
  authError: string | null;
  input: string;
  setInput: (v: string) => void;
  onAsk: (q: string) => void;
  docs: IndexedDocument[] | null;
  suggestions: string[];
  onIndexed: () => void;
}) {
  const lines = ["Every answer,", "traced back", "to its page."];
  return (
    <section className="relative isolate flex flex-1 flex-col overflow-hidden">
      {/* atmosphere: soft warmth on the paper (plus a fading grid in dark mode) */}
      <div className="atmos-glow pointer-events-none absolute inset-0 -z-10" aria-hidden="true" />
      <div className="atmos-grid pointer-events-none absolute inset-0 -z-10" aria-hidden="true" />

      {/* metadata strip: what the product does, as quiet index entries */}
      <div className="fade-in mx-auto w-full max-w-[1440px] px-5 md:px-12" style={{ animationDelay: "60ms" }}>
        <ul className="flex flex-wrap gap-x-10 gap-y-2 border-b border-rule py-3.5">
          {["Reads PDF, PNG and JPG", "Every answer cited to its page", "Personal numbers hidden"].map((t, i) => (
            <li key={t} className="label flex items-center gap-3">
              <span className="text-ink/40">{String(i + 1).padStart(2, "0")}</span>
              {t}
            </li>
          ))}
        </ul>
      </div>

      <div className="mx-auto grid w-full max-w-[1440px] flex-1 items-center gap-16 px-5 pb-16 pt-12 md:px-12 lg:grid-cols-[minmax(0,1.05fr)_minmax(0,1fr)] lg:gap-10 lg:pb-20">
        <div className="max-w-[40rem]">
          <h1 className="display text-[clamp(3.4rem,7vw,6rem)] !leading-[0.92] !tracking-[-0.02em]" aria-label={lines.join(" ")}>
            {lines.map((l, i) => (
              <span key={l} className="line-mask" aria-hidden="true">
                <span className="line-rise" style={{ animationDelay: `${120 + i * 90}ms` }}>
                  {l}
                </span>
              </span>
            ))}
          </h1>
          <p className="fade-in mt-6 max-w-[42ch] text-[1.0625rem] leading-relaxed text-graphite" style={{ animationDelay: "450ms" }}>
            Upload PDFs or photos of documents, then ask in plain words. Each answer links to the page and passage it came from.
          </p>

          <div className="fade-in mt-9 max-w-[36rem]" style={{ animationDelay: "560ms" }}>
            <CommandBar value={input} onChange={setInput} onSubmit={() => onAsk(input)} size="large" onIndexed={onIndexed} />
            <div className="mt-5 min-h-8">
              {authError && (
                <p role="alert" className="mb-3 rounded-xl border border-stamp/30 bg-stamp/5 px-4 py-3 text-[0.9rem] text-stamp">
                  {authError}
                </p>
              )}
              {docs && docs.length === 0 && (
                <p className="px-1 text-[0.9rem] text-graphite">
                  Nothing uploaded yet. Attach a file above, or{" "}
                  <Link href="/documents" className="trace-link text-ink">
                    add several at once
                  </Link>
                  .
                </p>
              )}
              {suggestions.length > 0 && (
                <>
                <p className="label mb-2.5 px-1">Try asking</p>
                <ul className="flex flex-wrap gap-2" aria-label="Suggested questions">
                  {suggestions.map((s) => (
                    <li key={s}>
                      <button
                        type="button"
                        onClick={() => onAsk(s)}
                        className="press lift rounded-full border border-rule bg-glass px-3.5 py-1.5 text-left text-[0.82rem] text-graphite hover:border-rule-strong hover:bg-glass-2 hover:text-ink"
                      >
                        {s}
                      </button>
                    </li>
                  ))}
                </ul>
                </>
              )}
            </div>
          </div>
        </div>

        <div className="fade-in mx-auto w-full max-w-[30rem] px-6 sm:px-10 lg:max-w-[33rem] lg:px-0" style={{ animationDelay: "300ms" }}>
          <DocPreviewCard />
        </div>
      </div>
    </section>
  );
}

/* ───────────────────────── One message ───────────────────────── */

function MessageView({
  message,
  selected,
  onChoose,
}: {
  message: Message;
  selected: Selection | null;
  onChoose: (messageId: string, index: number) => void;
}) {
  if (message.role === "user") {
    return (
      <div>
        <p className="label mb-2.5">Question</p>
        <h2 className="display text-[2.15rem] leading-[1.08] tracking-[-0.01em] text-ink">{message.content}</h2>
      </div>
    );
  }

  if (message.error) {
    return (
      <p role="alert" className="rounded-xl border border-stamp/30 bg-stamp/5 px-4 py-3 text-[0.95rem] text-stamp">
        {message.content}
      </p>
    );
  }

  const notFound = message.content.includes(NOT_FOUND_PHRASE);
  const resolve = (ref: CitationRef) => {
    const i = message.sources.findIndex(
      (s) => (sourceName(s) === ref.name || s.filename === ref.name || ref.name.includes(sourceName(s))) && (s.page ?? 1) === ref.page
    );
    return i >= 0 ? i + 1 : null;
  };

  return (
    <div className="-mt-6">
      {notFound && (
        <p className="mb-3 inline-flex items-center rounded-full border border-stamp/40 px-3 py-1 text-[0.78rem] font-medium text-stamp">
          Not in your documents
        </p>
      )}
      <p className="text-[1.0625rem] leading-[1.75] text-ink/90">
        {notFound
          ? renderRedactions(message.content)
          : renderAnswer(message.content, resolve, (n, ref, key) => {
              const isSel = selected?.messageId === message.id && selected.index === n - 1;
              // Word joiners (U+2060) keep the number on the same line as its word and the punctuation after it.
              return (
                <Fragment key={key}>
                {"\u2060"}
                <button
                  type="button"
                  onClick={() => onChoose(message.id, n - 1)}
                  aria-label={`Source ${n}: ${ref.name}, page ${ref.page}`}
                  aria-pressed={isSel}
                  className={`press relative ml-1 inline rounded-[6px] px-[0.42em] py-[0.18em] align-[1px] text-[0.72rem] font-semibold leading-none tabular-nums after:absolute after:-inset-1.5 after:content-[""] ${
                    isSel
                      ? "bg-highlighter text-on-highlighter shadow-[0_0_16px_-4px_rgb(47_107_255/0.9)]"
                      : "bg-accent-soft text-accent hover:bg-highlighter hover:text-on-highlighter"
                  }`}
                >
                  {n}
                </button>
                {"\u2060"}
                </Fragment>
              );
            })}
      </p>

      {message.sources.length > 0 && (
        <>
        <p className="label mb-2.5 mt-6">Sources</p>
        <ul className="flex flex-wrap gap-2" aria-label="Sources">
          {message.sources.map((s, i) => {
            const isSel = selected?.messageId === message.id && selected.index === i;
            return (
              <li key={`${s.file_id}-${s.page}`}>
                <button
                  type="button"
                  onClick={() => onChoose(message.id, i)}
                  aria-pressed={isSel}
                  className={`press lift flex max-w-[20rem] items-center gap-2 rounded-xl border px-3 py-2 text-left text-[0.8rem] ${
                    isSel ? "border-highlighter/50 bg-accent-soft text-ink" : "border-rule bg-glass text-graphite hover:border-rule-strong hover:text-ink"
                  }`}
                >
                  <span className={`grid size-5 shrink-0 place-items-center rounded-[5px] text-[0.68rem] font-semibold ${isSel ? "bg-highlighter text-on-highlighter" : "bg-glass-2 text-ink"}`}>
                    {i + 1}
                  </span>
                  <FileText className="size-3.5 shrink-0 opacity-70" strokeWidth={1.8} aria-hidden="true" />
                  <span className="min-w-0 truncate">{sourceName(s)}</span>
                  <span className="shrink-0 text-graphite">p.{s.page ?? 1}</span>
                </button>
              </li>
            );
          })}
        </ul>
        </>
      )}
    </div>
  );
}

/* ───────────────────────── Phone sheet ───────────────────────── */

function SourceSheet({ open, onClose, children }: { open: boolean; onClose: () => void; children: React.ReactNode }) {
  const reduce = useReducedMotion();
  const closeRef = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    if (!open) return;
    const prev = document.activeElement as HTMLElement | null;
    closeRef.current?.focus();
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", onKey);
    const overflow = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    return () => {
      window.removeEventListener("keydown", onKey);
      document.body.style.overflow = overflow;
      prev?.focus();
    };
  }, [open, onClose]);

  return (
    <AnimatePresence>
      {open && (
        <div className="fixed inset-0 z-50 lg:hidden">
          <motion.button
            type="button"
            aria-label="Close source"
            tabIndex={-1}
            className="absolute inset-0 bg-black/60 backdrop-blur-[2px]"
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            onClick={onClose}
          />
          <motion.div
            role="dialog"
            aria-modal="true"
            aria-label="Source page"
            className="absolute inset-x-0 bottom-0 flex max-h-[88dvh] flex-col rounded-t-[22px] border-t border-rule-strong bg-paper-raised shadow-[0_-20px_60px_-20px_rgb(0_0_0/0.7)]"
            initial={reduce ? { opacity: 0 } : { y: "100%" }}
            animate={reduce ? { opacity: 1 } : { y: 0 }}
            exit={reduce ? { opacity: 0 } : { y: "100%", transition: { duration: 0.24, ease: [0.32, 0.72, 0, 1] } }}
            transition={{ duration: 0.42, ease: [0.32, 0.72, 0, 1] }}
          >
            <div className="flex items-center justify-between px-3 pt-2">
              <span className="size-11" aria-hidden="true" />
              <span className="h-1 w-10 rounded-full bg-rule-strong" aria-hidden="true" />
              <button ref={closeRef} type="button" onClick={onClose} className="press grid size-11 place-items-center rounded-full text-graphite hover:text-ink" aria-label="Close source">
                <X className="size-5" strokeWidth={1.6} />
              </button>
            </div>
            <div className="min-h-0 overflow-y-auto px-5 pb-[max(1.5rem,env(safe-area-inset-bottom))]">{children}</div>
          </motion.div>
        </div>
      )}
    </AnimatePresence>
  );
}

/* ───────────────────────── Helpers ───────────────────────── */

function dedupe(sources: SourceMeta[]): SourceMeta[] {
  const seen = new Set<string>();
  return sources.filter((s) => {
    const k = `${s.file_id}_${s.page}`;
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
}

function prettyName(filename: string): string {
  return filename.replace(/\.[a-z0-9]+$/i, "").replace(/[_-]+/g, " ").trim();
}

function buildSuggestions(docs: IndexedDocument[] | null): string[] {
  if (!docs || docs.length === 0) return [];
  const [a, b] = docs.slice(-2).reverse().map((d) => prettyName(d.filename));
  const out = [`What is ${a} about?`, `What are the key figures in ${a}?`];
  out.push(b ? `How does ${a} differ from ${b}?` : `Summarise page 1 of ${a}`);
  return out;
}
