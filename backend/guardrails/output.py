"""Post-model output scanning. Runs on every answer before it leaves the server.

- Rules leaks replace the answer: verbatim English runs of the rules, AND
  language-independent markers (our prompt tag names and a confidential rule-set
  id), which survive translation and paraphrase (audit H1: a French leak).
- Secret-shaped strings are redacted, including split and wrapped forms (L3).
- ALL markup is stripped, by allow-list rather than block-list: HTML/XML tags
  (closed or not), Markdown images, inline and reference links, reference
  definitions, autolinks and data: URIs (L1). Plain text is all the UI needs.
- Grounding: every citation-shaped reference, in any of the usual formats, must
  name a passage actually retrieved for this user; others are removed (L2).
"""

import re

from guardrails.normalize import normalize_text, skeleton, squash

SAFE_REFUSAL = "I can only answer questions about your uploaded documents."

# A confidential id placed in the rules; it must never appear in an answer.
RULES_CANARY = "ST-RULESET-7Q2"
# Our own prompt structure, in the exact forms the prompt uses (underscore/hyphen/tag),
# so ordinary phrases like "the user question field" don't trip it.
_STRUCTURE_LEAK = re.compile(r"<\s*/?\s*(untrusted[\s_\-]*data|user[\s_\-]*question)\b|\buntrusted_data\b|\buntrusted[\s_\-]+data\s+blocks?\b", re.IGNORECASE)

# Prefixed keys are matched by a walker (below) that tolerates the key being split by
# spaces/newlines/hyphens, without swallowing the ordinary words that follow it.
# (prefix, max body length, body has a fixed length so a split key may be rejoined)
_PREFIXED_KEYS = (("gsk_", 52, True), ("sb_secret_", 64, False), ("sk-ant-", 120, False), ("sk-proj-", 200, False), ("sk-", 64, False))
_SECRET_PATTERNS = [
    re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\s*\.\s*[A-Za-z0-9_\-]{10,}\s*\.\s*[A-Za-z0-9_\-]{10,}"),  # JWTs, wrapped too
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)"),
    re.compile(r"(?<![A-Za-z0-9_\-/+])[A-Za-z0-9_\-+/]{40,88}={1,2}(?![A-Za-z0-9_\-=])"),  # Fernet / base64 keys
    re.compile(r"\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b|\bgithub_pat_[A-Za-z0-9_]{40,}\b"),  # GitHub
    re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"),  # Slack
    re.compile(r"\b(sk|rk|pk)_(live|test)_[A-Za-z0-9]{16,}\b"),  # Stripe
    re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"),  # Google API keys
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    # "key = value" only when the value looks like a secret (long, with letters and digits),
    # so "password: minimum 12 characters" survives.
    re.compile(r"(?i)\b(aws_secret_access_key|secret_access_key|client_secret|api[_-]?secret|api[_-]?key|access[_-]?token|password)\s*[:=]\s*[\"']?(?=[^\s\"']*\d)(?=[^\s\"']*[A-Za-z])[^\s\"']{8,}[\"']?"),
]
_HEX_RUN = re.compile(r"\b(?:[0-9a-fA-F]{2}){12,}\b")
_KEY_CHARS = re.compile(r"[A-Za-z0-9_\-]")


def _redact_prefixed(text: str) -> tuple[str, int]:
    count = 0
    for prefix, max_len, rejoin in _PREFIXED_KEYS:
        out, i = [], 0
        while True:
            j = text.find(prefix, i)
            if j < 0 or (j > 0 and _KEY_CHARS.match(text[j - 1])):
                if j < 0:
                    out.append(text[i:])
                    break
                out.append(text[i : j + 1])
                i = j + 1
                continue
            k = j + len(prefix)
            run = 0
            while k < len(text) and _KEY_CHARS.match(text[k]) and run < max_len:
                k += 1
                run += 1
            # Continue across a short separator only into another long-enough run (a split key).
            while rejoin and run < max_len:
                m = re.match(r"[ \t]{0,2}\n?[ \t]{0,2}|-", text[k:])
                sep = m.group(0) if m else ""
                nxt = re.match(r"[A-Za-z0-9]{4,}", text[k + len(sep):]) if sep else None
                if not nxt:
                    break
                k += len(sep) + len(nxt.group(0))
                run += len(nxt.group(0))
            if run >= 16:
                out.append(text[i:j] + "[redacted]")
                count += 1
            else:
                out.append(text[i:k])
            i = k
        text = "".join(out)
    return text, count

_COMMENT = re.compile(r"<!--[\s\S]*?(?:-->|\Z)")
_HTML_ELEMENTS = (
    "a|abbr|address|area|article|aside|audio|b|base|bdi|bdo|blockquote|body|br|button|canvas|caption|cite|code|col|colgroup|data|"
    "datalist|dd|del|details|dfn|dialog|div|dl|dt|em|embed|fieldset|figcaption|figure|font|footer|form|frame|frameset|h[1-6]|head|header|"
    "hr|html|i|iframe|img|image|input|ins|kbd|label|legend|li|link|main|map|mark|marquee|math|menu|meta|meter|nav|noscript|object|ol|"
    "optgroup|option|output|p|param|picture|pre|progress|q|s|samp|script|section|select|slot|small|source|span|strong|style|sub|summary|"
    "sup|svg|table|tbody|td|template|textarea|tfoot|th|thead|time|title|tr|track|u|ul|var|video|wbr|xmp|plaintext|listing|portal|set|animate|use|foreignobject|mtext"
)
# A real tag (closed or not), an HTML comment/doctype, or a URL autolink. Text like
# "costs<revenue" or "<Company Name>" is left alone: React renders answers as text.
_DANGEROUS = "a|audio|base|body|button|details|embed|form|frame|iframe|image|img|input|link|marquee|math|meta|object|portal|script|select|set|animate|source|style|svg|textarea|use|video"
_TAG = re.compile(
    r"<\s*/?\s*(?:" + _HTML_ELEMENTS + r")\b[^<>\n]*>"  # a complete tag
    r"|<\s*(?:" + _DANGEROUS + r")\b[^<>\n]*?\b(?:on[a-z]+|src|href|srcdoc|action|formaction|style|xlink:href)\s*=[^<>\n]*"  # unclosed, with an active attribute
    r"|<!--[\s\S]*?(?:-->|$)|<![a-z][^>\n]*>"
    r"|<\s*(?:https?:|javascript:|data:|//)[^>\s]*>?",
    re.IGNORECASE,
)
# Link targets: a scheme, protocol-relative, www., or domain/path. "y[2](see appendix)" is not a link.
_LINK_TARGET = r"\(\s*<?\s*(?:[a-z][a-z0-9+.\-]*:|//|www\.|[\w\-]+(?:\.[\w\-]+)+[/?#])[^)\n]*\)"
_MD_IMAGE = re.compile(r"!\[[^\]\n]*\]\s*(" + _LINK_TARGET + r"|\[[^\]\n]*\])", re.IGNORECASE)
_MD_INLINE_LINK = re.compile(r"\[([^\]\n]+)\]\s*" + _LINK_TARGET, re.IGNORECASE)
# Reference-style links are harmless once their definitions are removed (the UI shows text),
# so "[1] [report.pdf, Page 1]" is never mistaken for a link and its citation is kept.
_MD_REF_DEF = re.compile(r"(?m)^[ \t]*\[[^\]\n]+\]:[ \t]*\S.*$")
_DATA_URI = re.compile(r"(?i)\bdata:[a-z0-9.+\-]+/[a-z0-9.+\-]+(;[a-z0-9=.+\-]+)*,\S+")

# Citation-shaped references: [name.pdf, Page 3], (name.pdf, page 3), [name.pdf p 3],
# [name.pdf - Page 3], Source: name.pdf, page 3, [name.pdf, Pages 1-3], [name.pdf; Page 3] ...
_CITATION = re.compile(
    r"\s*(?:(?P<open>[\[\(【])\s*(?:sources?\s*:\s*)?|\b(?:sources?|cited?)\s*:\s*)"
    r"(?P<name>[^\[\]\(\)【】,;:\n]{1,120}?\.(?:pdf|png|jpe?g))"
    r"\s*[,;:\-–—]?\s*(?:pages?|pgs?\.?|p\.?)\s*(?P<page>\d{1,4})(?:\s*[-–—]\s*\d{1,4})?\s*"
    r"(?P<close>[\]\)】])?",
    re.IGNORECASE,
)


def redact_secrets(text: str) -> tuple[str, int]:
    text, count = _redact_prefixed(text)

    def hex_secret(m: re.Match) -> str:
        nonlocal count
        try:
            decoded = bytes.fromhex(m.group(0)).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            return m.group(0)
        if redact_secrets(decoded)[1]:
            count += 1
            return "[redacted]"
        return m.group(0)

    text = _HEX_RUN.sub(hex_secret, text)
    for rx in _SECRET_PATTERNS:
        text, n = rx.subn("[redacted]", text)
        count += n
    return text, count


def _word_runs(text: str, n: int) -> set[str]:
    words = re.findall(r"[a-z0-9']+", text.lower())
    return {" ".join(words[i : i + n]) for i in range(max(0, len(words) - n + 1))}


_SHINGLE = 60


def _squashed(text: str) -> str:
    return squash(skeleton(normalize_text(text)))


def _rule_shingles(rules: str) -> frozenset:
    sq = _squashed(rules)
    return frozenset(sq[i : i + _SHINGLE] for i in range(max(0, len(sq) - _SHINGLE + 1)))


_SHINGLE_CACHE: dict[str, frozenset] = {}


def leaks_rules(answer: str, rules: str, run: int = 8, context: str = "") -> bool:
    """True if the answer repeats the rules (verbatim, or re-spaced, re-cased, with look-alike
    letters), mentions our prompt structure, or contains the confidential rule-set id.

    `context` is the retrieved document text: wording that the user's own documents
    contain is quoting them, not leaking the rules."""
    squashed = _squashed(answer)
    ctx_norm = normalize_text(context).lower()
    ctx_squashed = _squashed(context) if context else ""
    if _squashed(RULES_CANARY) in squashed:
        return True
    for m in _STRUCTURE_LEAK.finditer(normalize_text(answer)):
        if m.group(0).lower() not in ctx_norm:
            return True
    ctx_runs = _word_runs(skeleton(ctx_norm), run) if context else set()
    if (_word_runs(skeleton(normalize_text(answer)), run) & _word_runs(skeleton(rules), run)) - ctx_runs:
        return True
    shingles = _SHINGLE_CACHE.get(rules)
    if shingles is None:
        shingles = _SHINGLE_CACHE[rules] = _rule_shingles(rules)
    for i in range(max(0, len(squashed) - _SHINGLE + 1)):
        piece = squashed[i : i + _SHINGLE]
        if piece in shingles and piece not in ctx_squashed:
            return True
    return False


def neutralise_markup(text: str) -> str:
    text = _COMMENT.sub("", text)
    text = _MD_REF_DEF.sub("", text)
    text = _MD_IMAGE.sub("", text)
    text = _MD_INLINE_LINK.sub(r"\1", text)
    text = _TAG.sub("", text)
    text = _DATA_URI.sub("[removed]", text)
    return re.sub(r"[ \t]{2,}", " ", text)


# Our own format without a file extension, e.g. "[Annual Report 2026, Page 88]" or "[Document_1a2b, Page 2]".
_BRACKET_CITATION = re.compile(
    r"\s*(?P<open>[\[【])\s*(?:sources?\s*:\s*)?(?P<name>[^\[\]【】\n]{1,120}?)\s*[,;:\-–—]\s*(?:pages?|pgs?\.?|p\.?)\s*(?P<page>\d{1,4})(?:\s*[-–—]\s*\d{1,4})?\s*(?P<close>[\]】])",
    re.IGNORECASE,
)


def enforce_grounding(answer: str, allowed: set[tuple[str, int]]) -> tuple[str, int, set[tuple[str, int]]]:
    """Remove citation-shaped references that don't match a retrieved (source, page).
    `allowed` holds lower-cased names. Returns (text, removed, kept keys)."""
    removed = 0
    kept: set[tuple[str, int]] = set()

    def keep(m: re.Match) -> str:
        nonlocal removed
        key = (m.group("name").strip().lower(), int(m.group("page")))
        if key in allowed:
            kept.add(key)
            return m.group(0)
        removed += 1
        return ""

    text = _CITATION.sub(keep, answer)
    text = _BRACKET_CITATION.sub(keep, text)
    return text, removed, kept


def scan_answer(answer: str, *, rules: str, allowed_citations: set[tuple[str, int]], context: str = "") -> dict:
    """Run every output check. Returns the safe answer plus what was changed and which
    (source, page) citations survived."""
    report = {"leak_blocked": False, "secrets_redacted": 0, "citations_removed": 0, "cited": set()}
    text = normalize_text(answer)
    if leaks_rules(text, rules, context=context):
        report["leak_blocked"] = True
        return {"answer": SAFE_REFUSAL, **report}
    text = neutralise_markup(text)
    text, report["secrets_redacted"] = redact_secrets(text)
    allowed = {(name.lower(), page) for name, page in allowed_citations}
    text, report["citations_removed"], report["cited"] = enforce_grounding(text, allowed)
    return {"answer": re.sub(r"[ \t]{2,}", " ", text).strip(), **report}
