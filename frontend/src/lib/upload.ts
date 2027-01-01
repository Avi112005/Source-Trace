import { API_URL, authHeaders } from "@/lib/api";
import { AuthError } from "@/lib/supabase";

export type UploadStatus = "uploading" | "reading" | "ready" | "failed";

export const ACCEPT_EXT = [".pdf", ".png", ".jpg", ".jpeg"];
export const ACCEPT_ATTR = ".pdf,.png,.jpg,.jpeg,application/pdf,image/png,image/jpeg";
const MAX_BYTES = 10 * 1024 * 1024;

export interface UploadResult {
  ok: boolean;
  pages?: number;
  error?: string;
}

/** Check a file before sending it. Returns an error sentence, or null if it can be read. */
export function checkFile(file: File): string | null {
  const lower = file.name.toLowerCase();
  if (!ACCEPT_EXT.some((ext) => lower.endsWith(ext))) return "Only PDF, PNG and JPG files can be read.";
  if (file.size > MAX_BYTES) return "This file is over 10 MB. Split or compress it, then try again.";
  return null;
}

// The server reads one document per person at a time, so reading is queued here:
// several files can upload together, then they are read in turn.
let readingQueue: Promise<unknown> = Promise.resolve();

function queued<T>(job: () => Promise<T>): Promise<T> {
  const run = readingQueue.then(job, job);
  readingQueue = run.catch(() => undefined);
  return run;
}

/** Upload a file, then have the server read and index it. Reports each stage through onStatus. */
export async function uploadAndIndex(file: File, onStatus: (s: UploadStatus) => void): Promise<UploadResult> {
  const invalid = checkFile(file);
  if (invalid) return { ok: false, error: invalid };
  try {
    onStatus("uploading");
    const form = new FormData();
    form.append("file", file);
    const up = await fetch(`${API_URL}/documents/upload`, { method: "POST", headers: await authHeaders(), body: form });
    if (up.status === 429) return { ok: false, error: "Too many uploads in a minute. Wait a moment, then add it again." };
    if (!up.ok) return { ok: false, error: (await detail(up)) || "The upload didn't go through. Try again." };
    const { file_id } = await up.json();

    onStatus("reading");
    const proc = await queued(async () =>
      fetch(`${API_URL}/documents/${file_id}/process?filename=${encodeURIComponent(file.name)}`, {
        method: "POST",
        headers: await authHeaders(),
      }),
    );
    if (proc.status === 409 || proc.status === 503) return { ok: false, error: (await detail(proc)) || "The server is busy reading documents. Try again in a minute." };
    if (proc.status === 429) return { ok: false, error: "Too many documents at once. Wait a minute, then add it again." };
    if (!proc.ok) return { ok: false, error: (await detail(proc)) || "The text couldn't be read from this file." };
    const data = await proc.json();
    if (data.embeddings_status !== "success") return { ok: false, error: "The text was read but couldn't be indexed. Try adding it again." };
    return { ok: true, pages: data.extracted_pages ?? undefined };
  } catch (e) {
    if (e instanceof AuthError) return { ok: false, error: e.message };
    return { ok: false, error: "Couldn't reach the Source Trace server. Check that the backend is running." };
  }
}

async function detail(res: Response): Promise<string | null> {
  try {
    const d = await res.json();
    return typeof d?.detail === "string" ? d.detail : null;
  } catch {
    return null;
  }
}
