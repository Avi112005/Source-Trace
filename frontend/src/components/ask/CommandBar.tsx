"use client";

import { useRef, useState } from "react";
import { AnimatePresence, motion, useReducedMotion } from "framer-motion";
import { AlertCircle, ArrowUp, Check, FileText, Loader2, Mic, Paperclip, Square, X } from "lucide-react";
import { API_URL, authHeaders } from "@/lib/api";
import { ACCEPT_ATTR, uploadAndIndex, type UploadStatus } from "@/lib/upload";

interface Attachment {
  key: string;
  name: string;
  status: UploadStatus;
  error?: string;
}

interface CommandBarProps {
  value: string;
  onChange: (v: string) => void;
  onSubmit: () => void;
  onIndexed?: () => void;
  disabled?: boolean;
  size?: "large" | "regular";
  autoFocus?: boolean;
}

const STATUS_TEXT: Record<UploadStatus, string> = {
  uploading: "Uploading",
  reading: "Reading",
  ready: "Ready to ask",
  failed: "Failed",
};

/* The floating command box: ask in words, attach or drop a document, or speak.
   Glass surface, 1px gradient edge, amber glow on focus or while a file is dragged over. */
export function CommandBar({ value, onChange, onSubmit, onIndexed, disabled, size = "regular", autoFocus }: CommandBarProps) {
  const large = size === "large";
  const reduce = useReducedMotion();
  const taRef = useRef<HTMLTextAreaElement>(null);
  const fileRef = useRef<HTMLInputElement>(null);
  const dragDepth = useRef(0);
  const [dragging, setDragging] = useState(false);
  const [attachments, setAttachments] = useState<Attachment[]>([]);
  const [recording, setRecording] = useState(false);
  const [voiceError, setVoiceError] = useState<string | null>(null);
  const recorderRef = useRef<MediaRecorder | null>(null);
  const chunksRef = useRef<Blob[]>([]);

  const grow = (el: HTMLTextAreaElement) => {
    const max = large ? 200 : 168;
    el.style.height = "auto";
    el.style.height = `${Math.min(el.scrollHeight, max)}px`;
    el.style.overflowY = el.scrollHeight > max ? "auto" : "hidden";
  };

  const attach = (files: FileList | null) => {
    if (!files) return;
    Array.from(files).forEach(async (file) => {
      const key = crypto.randomUUID();
      setAttachments((prev) => [...prev, { key, name: file.name, status: "uploading" }]);
      const patch = (p: Partial<Attachment>) => setAttachments((prev) => prev.map((a) => (a.key === key ? { ...a, ...p } : a)));
      const res = await uploadAndIndex(file, (status) => patch({ status }));
      if (res.ok) {
        patch({ status: "ready" });
        onIndexed?.();
      } else {
        patch({ status: "failed", error: res.error });
      }
    });
  };

  const toggleRecording = async () => {
    setVoiceError(null);
    if (recording) {
      recorderRef.current?.stop();
      recorderRef.current?.stream.getTracks().forEach((t) => t.stop());
      setRecording(false);
      return;
    }
    try {
      const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
      const rec = new MediaRecorder(stream, { mimeType: "audio/webm" });
      recorderRef.current = rec;
      chunksRef.current = [];
      rec.ondataavailable = async (e) => {
        if (e.data.size === 0) return;
        chunksRef.current.push(e.data);
        const form = new FormData();
        form.append("file", new Blob(chunksRef.current, { type: "audio/webm" }), "audio.webm");
        try {
          const res = await fetch(`${API_URL}/chat/transcribe`, { method: "POST", headers: await authHeaders(), body: form });
          if (res.ok) {
            const data = await res.json();
            if (data.text) {
              onChange(data.text);
              if (taRef.current) grow(taRef.current);
            }
          }
        } catch {
          setVoiceError("Voice input couldn't reach the server. Type your question instead.");
        }
      };
      rec.start(1500);
      setRecording(true);
    } catch {
      setVoiceError("Microphone access is blocked. Allow it in your browser, or type your question.");
    }
  };

  const canSend = !disabled && value.trim().length > 0;

  return (
    <div>
      <div
        data-drag={dragging}
        className="edge glass command"
        onDragEnter={(e) => {
          if (!e.dataTransfer.types.includes("Files")) return;
          e.preventDefault();
          dragDepth.current++;
          setDragging(true);
        }}
        onDragOver={(e) => e.dataTransfer.types.includes("Files") && e.preventDefault()}
        onDragLeave={() => {
          dragDepth.current = Math.max(0, dragDepth.current - 1);
          if (dragDepth.current === 0) setDragging(false);
        }}
        onDrop={(e) => {
          if (!e.dataTransfer.files.length) return;
          e.preventDefault();
          dragDepth.current = 0;
          setDragging(false);
          attach(e.dataTransfer.files);
        }}
      >
        <form
          onSubmit={(e) => {
            e.preventDefault();
            if (canSend) onSubmit();
          }}
        >
          <label htmlFor="ask" className="sr-only">
            Ask about your documents
          </label>
          <textarea
            id="ask"
            ref={taRef}
            value={value}
            rows={1}
            autoFocus={autoFocus}
            onChange={(e) => {
              onChange(e.target.value);
              grow(e.target);
            }}
            onKeyDown={(e) => {
              if (e.key === "Enter" && !e.shiftKey && !e.nativeEvent.isComposing) {
                e.preventDefault();
                if (canSend) onSubmit();
              }
            }}
            placeholder={dragging ? "Drop to add it to your documents" : "Ask about your documents"}
            className={`block w-full resize-none overflow-hidden bg-transparent px-4 text-ink outline-none placeholder:text-graphite/80 focus-visible:outline-none ${
              large ? "min-h-[3.75rem] pt-4 text-[1.0625rem] leading-7 sm:text-[1.125rem]" : "min-h-[3.25rem] pt-3.5 text-[1rem] leading-6"
            }`}
          />

          {attachments.length > 0 && (
            <ul className="flex flex-wrap gap-1.5 px-3 pb-1 pt-1" aria-label="Attached documents" aria-live="polite">
              <AnimatePresence initial={false}>
                {attachments.map((a) => (
                  <motion.li
                    key={a.key}
                    initial={reduce ? { opacity: 0 } : { opacity: 0, scale: 0.96 }}
                    animate={{ opacity: 1, scale: 1 }}
                    exit={{ opacity: 0, scale: 0.96, transition: { duration: 0.15 } }}
                    transition={{ duration: 0.2, ease: [0.23, 1, 0.32, 1] }}
                    className={`flex max-w-full items-center gap-1.5 rounded-full border py-1 pl-2 pr-1 text-[0.78rem] ${
                      a.status === "failed" ? "border-stamp/40 text-stamp" : "border-rule bg-glass-2 text-ink"
                    }`}
                    title={a.error}
                  >
                    <FileText className="size-3.5 shrink-0 text-graphite" strokeWidth={1.8} aria-hidden="true" />
                    <span className="max-w-[11rem] truncate">{a.name}</span>
                    <span className={`flex items-center gap-1 ${a.status === "ready" ? "text-accent" : a.status === "failed" ? "" : "text-graphite"}`}>
                      {(a.status === "uploading" || a.status === "reading") && <Loader2 className="size-3 animate-spin" aria-hidden="true" />}
                      {a.status === "ready" && <Check className="size-3" strokeWidth={2.5} aria-hidden="true" />}
                      {a.status === "failed" && <AlertCircle className="size-3" aria-hidden="true" />}
                      {STATUS_TEXT[a.status]}
                    </span>
                    {(a.status === "ready" || a.status === "failed") && (
                      <button
                        type="button"
                        onClick={() => setAttachments((prev) => prev.filter((x) => x.key !== a.key))}
                        className="press grid size-5 place-items-center rounded-full text-graphite hover:bg-glass-2 hover:text-ink"
                        aria-label={`Remove ${a.name} from this list`}
                      >
                        <X className="size-3" />
                      </button>
                    )}
                  </motion.li>
                ))}
              </AnimatePresence>
            </ul>
          )}

          <div className="flex items-center justify-between gap-2 px-2.5 pb-2.5 pt-1.5">
            <button
              type="button"
              onClick={() => fileRef.current?.click()}
              className="press flex min-h-9 items-center gap-1.5 rounded-full border border-rule bg-glass px-3 text-[0.8rem] font-medium text-graphite hover:border-rule-strong hover:text-ink"
            >
              <Paperclip className="size-3.5" strokeWidth={1.8} aria-hidden="true" />
              <span className="hidden min-[400px]:inline">Drop PDF or click to attach</span>
              <span className="min-[400px]:hidden">Attach PDF</span>
            </button>
            <div className="flex items-center gap-1">
              <button
                type="button"
                onClick={toggleRecording}
                aria-pressed={recording}
                aria-label={recording ? "Stop voice input" : "Ask with your voice"}
                className={`press grid size-9 place-items-center rounded-full ${recording ? "bg-stamp/15 text-stamp" : "text-graphite hover:bg-glass-2 hover:text-ink"}`}
              >
                {recording ? <Square className="size-3.5" fill="currentColor" strokeWidth={0} /> : <Mic className="size-[18px]" strokeWidth={1.6} />}
              </button>
              <motion.button
                type="submit"
                disabled={!canSend}
                aria-label="Send question"
                whileHover={canSend && !reduce ? { scale: 1.06 } : undefined}
                whileTap={canSend && !reduce ? { scale: 0.94 } : undefined}
                transition={{ type: "spring", duration: 0.3, bounce: 0.25 }}
                className={`grid size-10 place-items-center rounded-full transition-colors duration-150 ${
                  canSend ? "bg-[linear-gradient(180deg,#5b8cff,#2258f0)] text-white shadow-[0_8px_20px_-8px_rgb(47_107_255/0.75),inset_0_1px_0_rgb(255_255_255/0.35)]" : "bg-rule text-graphite/70"
                }`}
              >
                <ArrowUp className="size-[18px]" strokeWidth={2.2} />
              </motion.button>
            </div>
          </div>
        </form>
        <input
          ref={fileRef}
          type="file"
          multiple
          accept={ACCEPT_ATTR}
          className="sr-only"
          tabIndex={-1}
          aria-label="Attach documents"
          onChange={(e) => {
            attach(e.target.files);
            e.target.value = "";
          }}
        />
      </div>
      {voiceError && (
        <p role="alert" className="mt-2 px-1 text-sm text-stamp">
          {voiceError}
        </p>
      )}
    </div>
  );
}
