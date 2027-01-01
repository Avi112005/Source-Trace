"""PDF text extraction and page rendering in a separate, killable process.

A tiny PDF can describe millions of drawing operations (a content-stream bomb),
so parsing it in the web server could freeze it or exhaust its memory (re-audit
H1). Extraction therefore runs in a child process that:

- is a plain `python extract_worker.py` subprocess, so it works the same however
  the server was started (no reliance on multiprocessing re-importing __main__);
- has a hard wall-clock timeout (it is killed, not asked to stop);
- on Linux, has an address-space limit, so a bomb fails with MemoryError there
  instead of taking the whole instance down;
- reads text and renders pages with MuPDF, and tables with pdfplumber (about 40 MB,
  against about 300 MB for MuPDF's table finder, so it fits a 512 MB host), but only
  on pages whose drawing instructions are a normal size: pdfplumber was the part that
  blew up on bombs, so oversized pages fall back to plain text.

The parent sends the PDF on stdin and reads a pickled result from stdout; both
ends are this file, so nothing untrusted is ever unpickled.
"""

import os
import pickle
import subprocess
import sys

EXTRACT_TIMEOUT_S = int(os.environ.get("EXTRACT_TIMEOUT_S", "60"))
EXTRACT_MEMORY_MB = int(os.environ.get("EXTRACT_MEMORY_MB", "1024"))
# Pages with more decompressed drawing instructions than this get text only, no table pass.
TABLE_MAX_CONTENT_BYTES = int(os.environ.get("TABLE_MAX_CONTENT_BYTES", "120000"))


class ExtractionError(Exception):
    pass


def _limit_memory() -> None:
    try:
        import resource  # POSIX only

        limit = EXTRACT_MEMORY_MB * 1024 * 1024
        resource.setrlimit(resource.RLIMIT_AS, (limit, limit))
    except (ImportError, ValueError, OSError):
        pass  # Windows: the timeout still applies


def _tables_markdown(tables) -> str:
    out = []
    for rows in tables:
        if not rows:
            continue
        lines = []
        for idx, row in enumerate(rows):
            cells = [str(c).replace("\n", " ") if c is not None else "" for c in row]
            lines.append("| " + " | ".join(cells) + " |")
            if idx == 0:
                lines.append("|" + "|".join(["---"] * len(row)) + "|")
        out.append("\n".join(lines))
    return "\n\n".join(out)


def _extract(data: bytes, max_pages: int, max_render_px: int, max_chars: int) -> list[tuple[str, bytes]]:
    import io

    import pdfplumber
    import pymupdf as fitz

    pages = []
    with fitz.open(stream=data, filetype="pdf") as doc:
        if doc.page_count > max_pages:
            raise ValueError("too many pages")
        table_pages = set()
        for i, page in enumerate(doc):
            longest = max(page.rect.width, page.rect.height, 1)
            zoom = min(1.0, max_render_px / longest)
            png = page.get_pixmap(matrix=fitz.Matrix(zoom, zoom)).tobytes("png")
            pages.append([page.get_text("text")[: max_chars * 2], png])
            if len(page.read_contents()) <= TABLE_MAX_CONTENT_BYTES:
                table_pages.add(i)
    if table_pages:
        try:
            with pdfplumber.open(io.BytesIO(data)) as pdf:
                for i in sorted(table_pages):
                    tables = _tables_markdown(pdf.pages[i].extract_tables())
                    if tables:
                        pages[i][0] = f"{pages[i][0]}\n\n{tables}"
        except Exception:
            pass  # tables are a bonus: the page text is already there
    return [(text[: max_chars * 2], png) for text, png in pages]


def _main() -> None:
    _limit_memory()
    job = pickle.loads(sys.stdin.buffer.read())
    try:
        result = ("ok", _extract(job["data"], job["max_pages"], job["max_render_px"], job["max_chars"]))
    except MemoryError:
        result = ("error", "memory")
    except Exception as exc:
        result = ("error", type(exc).__name__)
    sys.stdout.buffer.write(pickle.dumps(result, protocol=pickle.HIGHEST_PROTOCOL))
    sys.stdout.buffer.flush()


def extract_pdf(data: bytes, *, max_pages: int, max_render_px: int, max_chars: int, timeout: float | None = None) -> list[tuple[str, bytes]]:
    """Return [(text, png_bytes)] per page, or raise ExtractionError. Blocking."""
    job = pickle.dumps({"data": data, "max_pages": max_pages, "max_render_px": max_render_px, "max_chars": max_chars})
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    proc = subprocess.Popen(
        [sys.executable, os.path.abspath(__file__)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        creationflags=flags,
    )
    try:
        out, _ = proc.communicate(job, timeout=timeout or EXTRACT_TIMEOUT_S)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.communicate()
        raise ExtractionError("timed out") from None
    if proc.returncode != 0 or not out:
        raise ExtractionError("worker died")
    try:
        status, payload = pickle.loads(out)
    except Exception:
        raise ExtractionError("bad worker output") from None
    if status != "ok":
        raise ExtractionError(str(payload))
    return payload


if __name__ == "__main__":
    _main()
