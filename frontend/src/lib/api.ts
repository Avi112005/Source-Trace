import { getAccessToken } from "@/lib/supabase";

export const API_URL = process.env.NEXT_PUBLIC_API_URL ?? "http://127.0.0.1:8000/api/v1";

export interface SourceMeta {
  file_id?: string;
  filename?: string;
  page?: number;
  image_url?: string;
  passage?: string;
}

export interface ChatReply {
  answer?: string;
  sources?: SourceMeta[];
  /** Server signature for this answer; sent back so it can be trusted as history. */
  sig?: string;
  /** Position of this question/answer pair, signed with it. */
  turn?: number;
  blocked?: boolean;
  grounded?: boolean;
}

export interface IndexedDocument {
  file_id: string;
  filename: string;
  pages: number;
}

/** Authorization header with this visitor's verified Supabase access token. */
export async function authHeaders(): Promise<Record<string, string>> {
  return { Authorization: `Bearer ${await getAccessToken()}` };
}

export async function listDocuments(): Promise<IndexedDocument[]> {
  const res = await fetch(`${API_URL}/documents/`, { headers: await authHeaders() });
  if (!res.ok) throw new Error(`List failed (${res.status})`);
  const data = await res.json();
  return data.documents ?? [];
}

/** Human name for a source: the real filename, or a short id when the name is unknown. */
export function sourceName(s: SourceMeta): string {
  return s.filename || (s.file_id ? `Document ${s.file_id.slice(0, 8)}` : "Source document");
}

/** Only allow http(s) links from the API into href/src (defence in depth against javascript: URLs). */
export function safeHttpUrl(url: string | undefined | null): string | null {
  if (!url) return null;
  try {
    const u = new URL(url);
    return u.protocol === "https:" || u.protocol === "http:" ? u.toString() : null;
  } catch {
    return null;
  }
}
