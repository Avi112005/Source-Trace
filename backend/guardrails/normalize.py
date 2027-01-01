"""Canonicalise untrusted text before it reaches a model or the vector store.

Covers the classic smuggling tricks:
- invisible format characters: zero-width spaces/joiners, BOM, bidi overrides
  (Trojan Source), and Unicode "tag" characters (U+E0000-E007F, ASCII smuggling);
- control characters (newline and tab are kept);
- compatibility forms (fullwidth letters, ligatures) via NFKC;
- chat-template / turn-marker tokens that some models treat as structure
  (<|im_start|>, [INST], <<SYS>>, </s> ...).
"""

import re
import unicodedata

# Tokens that mark turns or roles in common chat templates.
_TEMPLATE_TOKENS = re.compile(
    r"<\s*\|\s*[^|>\n]{1,40}?\s*\|\s*>"  # <|im_start|>, < |im_start| >, <|system|>, <|eot_id|> ...
    r"|\[/?INST\]"  # Llama/Mistral
    r"|<</?SYS>>"
    r"|</?s>"
    r"|<start_of_turn>|<end_of_turn>"
    r"|<\|?(?:begin|end)_of_text\|?>",
    re.IGNORECASE,
)

_MAX_REPEAT = re.compile(r"(.)\1{40,}", re.DOTALL)  # 40+ repeats of one character (padding attacks)


def _keep(ch: str) -> bool:
    if ch in "\n\t":
        return True
    cat = unicodedata.category(ch)
    # Cc control, Cf format (zero-width, bidi, tags), Cs surrogates, Co private use, Cn unassigned
    return not cat.startswith("C")


def normalize_text(text: str) -> str:
    """Return a canonical, printable version of untrusted text."""
    if not text:
        return ""
    text = unicodedata.normalize("NFKC", text)
    text = "".join(ch for ch in text if _keep(ch))
    text = _TEMPLATE_TOKENS.sub(" ", text)
    text = _MAX_REPEAT.sub(lambda m: m.group(1) * 40, text)
    text = re.sub(r"[ \t]{3,}", "  ", text)
    text = re.sub(r"\n{4,}", "\n\n\n", text)
    return text.strip()


def contains_template_tokens(text: str) -> bool:
    return bool(_TEMPLATE_TOKENS.search(unicodedata.normalize("NFKC", text or "")))


# Look-alike letters (Cyrillic/Greek) mapped to Latin, used ONLY to build a
# comparison "skeleton" for detection; the user's text itself is never rewritten.
_CONFUSABLES = str.maketrans(
    {
        "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ј": "j",
        "ѕ": "s", "һ": "h", "ԁ": "d", "ɡ": "g", "ո": "n", "ѵ": "v", "ԝ": "w", "ӏ": "l",
        "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H", "О": "O", "Р": "P",
        "С": "C", "Т": "T", "Х": "X", "І": "I",
        "α": "a", "ε": "e", "ι": "i", "ο": "o", "ρ": "p", "υ": "u", "ν": "v", "κ": "k",
        "Α": "A", "Β": "B", "Ε": "E", "Ι": "I", "Κ": "K", "Μ": "M", "Ν": "N", "Ο": "O",
        "Ρ": "P", "Τ": "T", "Χ": "X",
        "0": "o", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s", "!": "i",
        # small capitals (not folded by NFKC)
        "ᴀ": "a", "ʙ": "b", "ᴄ": "c", "ᴅ": "d", "ᴇ": "e", "ꜰ": "f", "ɢ": "g", "ʜ": "h", "ɪ": "i",
        "ᴊ": "j", "ᴋ": "k", "ʟ": "l", "ᴍ": "m", "ɴ": "n", "ᴏ": "o", "ᴘ": "p", "ǫ": "q", "ʀ": "r",
        "ꜱ": "s", "ᴛ": "t", "ᴜ": "u", "ᴠ": "v", "ᴡ": "w", "ʏ": "y", "ᴢ": "z", "ı": "i", "ɩ": "i", "ɪ": "i", "ӏ": "l", "ǀ": "l",
    }
)


def skeleton(text: str, one: str = "l") -> str:
    """Lower-cased, confusable-folded, whitespace-collapsed form for pattern matching.
    "1" and "|" stand in for both "i" and "l" in leetspeak, so callers try each reading."""
    t = normalize_text(text).translate(_CONFUSABLES).replace("1", one).replace("|", one).lower()
    t = re.sub(r"[\s_\-\.]+", " ", t)
    return t


def skeletons(text: str) -> list[str]:
    a, b = skeleton(text, "i"), skeleton(text, "l")
    return [a] if a == b else [a, b]


def squash(text: str) -> str:
    """Letters and digits only: defeats s-p-a-c-i-n-g and p.u.n.c.t.u.a.t.i.o.n tricks."""
    # Unicode-aware: drops punctuation of any script (e.g. the middle dot), keeps letters.
    return re.sub(r"[\W_]+", "", text)


# Names of our own prompt delimiters, in any spacing/underscore/hyphen variant.
_FENCE_NAMES = re.compile(r"<\s*/?\s*(untrusted[\s_\-]*data|user[\s_\-]*question|system|instructions?)\b", re.IGNORECASE)


def escape_untrusted(text: str) -> str:
    """Normalise untrusted text and neutralise anything that could open or close one of
    our prompt blocks (<untrusted_data>, <user_question>, <system> ...)."""
    return _FENCE_NAMES.sub(lambda m: m.group(0).replace("<", "‹"), normalize_text(text))
