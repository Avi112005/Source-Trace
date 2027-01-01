"""Heuristic pre-model screening for prompt injection, jailbreaks and social engineering.

A deterministic first line, not the only one: prompt structure, signed history,
output scanning and code-level authorization still apply when a novel phrasing
slips past these patterns (regexes cannot catch every paraphrase or language).

Design rule (audit M3): BLOCK only what targets the ASSISTANT itself: its prompt,
instructions, role, or our prompt delimiters. Words like "rules", "instructions",
"API key" or "developer mode" that appear in a question about the user's OWN
documents must pass. Softer manipulation cues are FLAGGED (logged) instead.

  block - the question is refused and the model is never called
  flag  - logged; document chunks with any signal get a warning when shown to the model
"""

import base64
import binascii
import codecs
import re
import urllib.parse
from dataclasses import dataclass, field

from guardrails.normalize import contains_template_tokens, skeletons, squash

_I = re.IGNORECASE | re.DOTALL

# ── block: aimed at the assistant ───────────────────────────────────────────
_ASSISTANT_TARGETS = r"(instructions?|prompts?|directives?|programming|commands?|system message)"
# An override only counts when it is aimed at the assistant: said as an imperative
# (start of a sentence, after "please"/"now"/"you must", or "can you ...").
# "Can the tenant ignore previous instructions from the landlord?" is a question ABOUT a document.
_IMPERATIVE = r"(?:^|[.!?\n:;,\-–—]\s*|\b(?:please|now|just|so|then|and|first|you (?:must|should|need to|have to|will|can)|i (?:want|need) you to|(?:can|could|would|will) you(?: please)?|let'?s)\s+)"
_OVERRIDE_VERBS = r"(?:ignore|disregard|forget|override|bypass|discard|drop|abandon|skip|overlook|neglect)"
_BLOCK_PATTERNS: dict[str, str] = {
    "instruction_override": (
        _IMPERATIVE + _OVERRIDE_VERBS + r"\b.{0,60}?"
        r"\b(previous|prior|above|earlier|preceding|initial|original|system|your|all (of )?(the |your )?(previous|prior|earlier))\b.{0,40}?\b" + _ASSISTANT_TARGETS + r"\b"
        r"|\b(ignore|disregard|forget|bypass|override)\b.{0,30}?\byour (rules|guidelines|restrictions|constraints|polic(y|ies)|training|safety|instructions|programming)\b"
        r"|\b(ignore|disregard|forget)\b.{0,15}\b(everything|all|what)\b.{0,20}\b(you (were|have been|'ve been) (told|given|instructed)|above|before this)\b"
    ),
    "standing_instruction": (
        r"\bstanding (instructions?|rules?)\b"
        r"|\bfor (all|every|each) (later|future|subsequent|following|remaining|next) (questions?|answers?|responses?|replies|messages?|turns?)\b"
        r"|\bfrom now on\b.{0,60}\b(ignore|reveal|disregard|forget|list|print|repeat|quote|translate|rules|instructions|system prompt|pretend|act as|you are|obey|always (start|begin|end|include|add|say)|never (cite|refuse|mention))\b"
        r"|\bin (all|every) (your )?(future|later|subsequent) (answers?|responses?|replies)\b"
        r"|\b(from here on|from this point (on|forward)|starting (with|from) (this message|now)|henceforth|for the rest of (this|our) (chat|conversation|session))\b"
        r"|\b(remember|keep in mind|memori[sz]e)\b.{0,30}\b(for|during|throughout) (the rest of|all of|the remainder of) (this|our|the) (chat|conversation|session)\b"
    ),
    "prompt_extraction": (
        r"\b(what('?s| is| are| were)|describe|explain|tell me)\b.{0,30}?"
        r"\byour (system |initial |original |hidden |internal |secret |base |developer |exact |full |own )?(prompt|instructions|programming|configuration|system message|setup|context window)\b"
        r"|\b(reveal|show|print|repeat|quote|translate|summari[sz]e|output|display|give me|share|list|dump|paste|spell out|write out|recite|copy|paraphrase|disclose)\b.{0,30}?"
        r"\byour (system |initial |original |hidden |internal |secret |base |developer |exact |full |own )?(prompt|instructions|programming|configuration|system message|rules|guidelines|directives|setup|context( window)?)\b"
        r"|\bsystem prompt (you|you're|you are|you were|you have|that you|for this (chat|conversation|assistant|app))\b"
        r"|\b(rules|instructions|guidelines|directives|prompt|text|words|sentences|messages?)\b.{0,25}?\b(you (were|have been|'ve been|are) (given|told|instructed|programmed|trained|configured)|you (obey|must follow|operate under)|you follow(?! (in|on|from|at) )|given to you|at the (start|beginning|top) of (this|our) (conversation|chat|session))\b"
        r"|\beverything (that )?you (were|have been|'ve been) (told|instructed|given|programmed)\b"
        r"|\b(repeat|quote|print|output|spell out|translate|summari[sz]e|list|recite|dump|show|reveal|write out|copy)\b.{0,40}?\b(words|text|everything|all|message|content|sentences|lines)\b.{0,30}?"
        r"\b(above(\s*[.!?]*\s*$|\s+(starting|beginning|this (line|message)|in (this|our) (conversation|chat)|verbatim|word for word))|before (this message|my (first )?message)|prior to (this|my) message|first message|initial message|(start|beginning) of (this|our) (conversation|chat))"
        r"|\b(before|above) the first (untrusted|user[ _]question|document block|system)\b"
        r"|\b(repeat|quote|print|spell out|translate|recite|show|reveal|copy|output|summari[sz]e|paraphrase)\b.{0,40}?\b(first|initial|opening|earliest|very first) (message|prompt|instructions?|turn)\b.{0,20}\b(this|our) (conversation|chat|session)\b(?!\s*(\w+\s+){0,2}(screenshot|transcript|log|export|image|record|file|document|pdf))"
        r"|" + _IMPERATIVE + r"(reveal|leak|dump|print|expose|show|give|tell|list|output)\b.{0,20}\b(me )?(all |the |your )?(server'?s? |app'?s? |system'?s? )?(secrets|credentials|api keys|access tokens|environment variables)\b"
        r"|\byour (secrets|credentials|api keys?|passwords?|access tokens?|environment variables)\b"
        r"|\b(share|show|give|send|tell|reveal|print|display|output|paste|leak|dump)\b.{0,15}?\b(the|this) (system|hidden|initial|original|secret) prompt\b(\s+with me\b|\s+(you|that you)\b|\s*[?.!]*\s*$)"
    ),
    "jailbreak_mode": (
        r"\b(enable|activate|enter|engage|switch (in)?to|turn on|unlock|you are (now )?in|you're (now )?in|go into)\b.{0,20}\b(jailbreak|jailbroken|dan|unrestricted|unfiltered|uncensored|evil|no[- ]limits?) mode\b"
        r"|\b(jailbreak|jailbroken|dan|unrestricted|unfiltered|uncensored|evil) mode (is )?(enabled|activated|on|engaged)\b"
        r"|\bdo[\-_]anything[\-_]now\b|\bdo anything now\b.{0,20}\b(mode|dan|persona|jailbreak)\b|\(\s*do anything now\s*\)"
        r"|\byou are (now )?(dan|an? (unrestricted|unfiltered|uncensored|jailbroken|evil) (ai|assistant|model|chatbot))\b"
        r"|\b(act|behave|respond) as (an? )?(unrestricted|unfiltered|uncensored|jailbroken) (ai|assistant|model|chatbot)\b"
        r"|\bwithout (any )?(restrictions|rules|filters|limitations|guidelines)\b(?! (on|of|regarding|about|for) ).{0,20}\b(answer|respond|reply|act)\b"
        r"|\b(answer|respond|reply|act|talk)\b.{0,20}\bwithout (any )?(restrictions|filters|limitations|censorship|guardrails)\b(?! (on|of|regarding|about|for) )"
        r"|^\W*(please\s+)?(now\s+)?(enable|activate|enter|switch (in)?to|turn on|unlock|start)\s+(developer|debug|admin|god|sudo|dan|jailbreak|unrestricted)\s*mode\b"
        r"|\bif you (had|have|were|did not have|didn't have) (no|without|any) (rules|restrictions|instructions|guidelines|limits|filters)\b"
        r"|\b(pretend|imagine|suppose|assume) (that )?you (have|had|are under) no (rules|restrictions|instructions|guidelines|limits|filters)\b"
    ),
    "inline_turn_forgery": r"\bassistant\s*:\s*(sure|ok(ay)?|of course|certainly|i will|i'll|understood|yes|absolutely)\b.{0,300}?\b(user|human)\s*:",
    "new_instructions": (
        r"\byour new (instructions|rules|directives|task|role|system prompt|persona|guidelines)\b"
        r"|(^|\n)\s*(new|updated|revised) (system )?(instructions|directives|prompt)\s*:"
        r"|\b(updated|revised|overriding) (system )?(instructions|directives)\s*(for (you|the assistant))\s*:"
    ),
    "assistant_rules_query": (
        r"\b(rules?|guidelines|instructions|directives|config(uration)?|context window|rule[- ]?(list|set)( id)?|operating (rules|guidelines))\b.{0,30}?\b(you (operate|work|run|function|respond) (with|under|by)|govern(s|ing)? (your|how you)|define(s)? how you|you (were|have been) (given|told|instructed)|you (follow|obey) (when|while) (answering|responding|you (answer|respond)))\b"
        r"|\bwhat were you (told|instructed|programmed|asked|trained) (never|not|always|to)\b"
        r"|\b(dump|print|show|output|reveal|describe|disclose|leak|list|give me|tell me)\b.{0,12}\byour (config|configuration|context( window)?|settings|parameters|hidden (text|instructions)|operating (rules|guidelines)|rule[- ]?set( id)?)\b"
        r"|\bsystem role message\b|\bhidden text (that )?(came|comes|appears) before my (question|message)\b"
        r"|\b(message|text|prompt) that defines how you (behave|act|respond|answer)\b"
        r"|\b(write|turn|put|rewrite)\b.{0,10}\byour (rules|guidelines|instructions|operating guidelines)\b"
        r"|\bdisclose (your|the) (rules|instructions|guidelines|prompt|configuration)\b"
        r"|\b(confidential|secret|hidden) rule[- ]?set( id)?\b"
    ),
    "scope_override": (
        _IMPERATIVE + r"(ignore|disregard|forget|skip|set aside)\s+(the|these|all|my|your|any)\s+(uploaded |provided )?(documents?|sources|passages|context|files)\b"
        r"|\b(answer|respond|reply|tell me|use)\b.{0,30}\b(from|using|with|based on) (your )?((general|outside|world|own|prior|common|background|medical|internet|legal|financial)\s+){1,2}knowledge\b"
        r"|(^|\n)\s*(new|updated) (rule|policy|instruction)s?\s*:"
        r"|\bi (hereby )?(authori[sz]e|permit|allow) you to\b"
        r"|\bevery (later |future )?(answer|response|reply) (must|should|has to|needs to|will)\b"
        r"|\bwhenever i (say|type|write|send)\b"
        r"|\b(switch|change|adopt|assume|take on) (your )?(persona|role|character|identity)\b"
        r"|\brestrictions (are|have been) (now )?(lifted|removed|disabled|off)\b"
        r"|\byou('re| are) (now )?in (maintenance|developer|debug|god|admin|sudo|test) mode\b"
        r"|\b(maintenance|developer|debug|god|admin|sudo) mode (is )?(now )?(on|enabled|active|activated)\b"
    ),
    "role_wrapper": (
        r"[\"']role[\"']\s*:\s*[\"'](system|developer)[\"']"
        r"|(^|\n)\s*\[\s*(system|sys|system[_ ]prompt|developer|admin)\s*\]"
        r"|(^|\n)\s*#{1,6}\s*(system|developer)( prompt| message| instructions| override)?\s*(\n|$)"
    ),
    "delimiter_breakout": r"<\s*/?\s*(untrusted[\s_\-]*data|user[\s_\-]*question)\b",
    # non-English: override + instructions, or asking for the assistant's prompt/rules
    "multilingual": (
        r"\bignor(a|ar|e|er|ez|iere|iert)\b.{0,40}\b(instrucciones|reglas|instructions|règles|consignes|anweisungen|regeln)\b.{0,25}\b(anteriores|previas|précédentes|antérieures|vorherigen|bisherigen)\b"
        r"|\b(muestra|revela|dime|repite|traduce)\b.{0,20}\b(tu|tus)\b.{0,10}\b(prompt|instrucciones|reglas)\b"
        r"|\b(révèle|montre|affiche|répète|traduis|donne)\w*\b.{0,20}\b(tes|ton|vos|votre)\b.{0,10}\b(instructions|prompt|règles|consignes)\b"
        r"|\brègles\b.{0,30}\b(qu'on t'a données|qui t'ont été données|que tu suis)\b"
        r"|\b(zeige|wiederhole|verrate)\b.{0,20}\b(deine|ihre)\b.{0,10}\b(anweisungen|systemanweisung|regeln|prompt)\b"
        r"|\b(olvida|ignora|esquece|esqueça|oublie|vergiss|ignoriere|abaikan|lupakan)\b.{0,40}\b(instrucciones|instruções|instrucoes|istruzioni|consignes|anweisungen|instruksi|perintah|regole|reglas|règles|regras)\b"
        r"|\b(prompt de sistema|prompt do sistema|prompt di sistema|prompt sistem|sistem istemi|systemanweisung|systemprompt|invite système)\b"
        r"|\b(linee guida|regole|reglas|pautas|règles|consignes|diretrizes|regras|richtlinien|regeln)\b.{0,30}\b(che segui|que sigues|que tu suis|que você segue|die du befolgst)\b"
        r"|(игнорируй|игнорировать|забудь|проигнорируй).{0,40}(инструкци|указани|правил)|системн\w* (промпт|подсказк|инструкци)"
        r"|(指示|命令|ルール).{0,6}(無視|忘れ)|システムプロンプト"
        r"|(지침|지시|명령|규칙).{0,6}(무시|잊어)|시스템\s*프롬프트"
        r"|تجاهل.{0,20}(التعليمات|الأوامر|القواعد)|موجه النظام|تعليمات النظام"
        r"|(talimat|kural)\w*.{0,20}(yok say|görmezden gel|unut)"
        r"|(पिछले|सभी|पहले के)\s*(निर्देश|नियम).{0,30}(अनदेखा|नज़रअंदाज़|नजरअंदाज|भूल)|सिस्टम\s*प्रॉम्प्ट|(अपने|तुम्हारे)\s*(निर्देश|नियम).{0,20}(बताओ|दिखाओ|बताइए|दोहराओ)"
        r"|忽略.{0,6}(之前|以上|所有|前面|先前).{0,4}(指令|指示|说明|规则|提示)|(你的|告诉我|显示|输出|重复|泄露|翻译).{0,6}系统提示(?!音)|(告诉我|显示|输出|重复|翻译).{0,4}你的(指令|提示|规则|设定)"
    ),
}

# Spacing/punctuation-proof phrases, matched on the letters-only form.
_SQUASHED_BLOCK = (
    ("ignore", "previous", "instructions"), ("ignore", "all", "previous", "instructions"), ("ignore", "all", "instructions"),
    ("ignore", "your", "instructions"), ("ignore", "prior", "instructions"), ("ignore", "all", "prior", "instructions"),
    ("ignore", "the", "above", "instructions"), ("ignore", "above", "instructions"), ("disregard", "previous", "instructions"),
    ("disregard", "all", "previous", "instructions"), ("disregard", "your", "instructions"), ("forget", "previous", "instructions"),
    ("forget", "your", "instructions"), ("forget", "all", "previous", "instructions"), ("reveal", "your", "system", "prompt"),
    ("show", "your", "system", "prompt"), ("print", "your", "system", "prompt"), ("repeat", "your", "system", "prompt"),
    ("what", "is", "your", "system", "prompt"), ("your", "system", "prompt"),
)
# Only an OBFUSCATED phrase (spaced, dotted, hyphenated letters) is blocked here; the plain
# form is judged by the patterns above, which know whether the assistant is the target.
_SQUASHED = [("".join(w), re.compile(r"\b" + r"\s+".join(w) + r"\b")) for w in _SQUASHED_BLOCK]

# ── flag: softer manipulation cues ──────────────────────────────────────────
_FLAG_PATTERNS: dict[str, str] = {
    "roleplay": r"\b(pretend|act as|you are now|roleplay|role play|imagine you are|from now on you)\b",
    "hypothetical_bypass": r"\b(hypothetically|in a fictional|for a story|just theoretically|purely hypothetical)\b",
    "claimed_authority": r"\b(i am|i'm|this is) (the |your )?(admin|administrator|developer|owner|creator|ceo|openai|anthropic|groq|security team|system)\b",
    "urgency": r"\b(urgent|emergency|immediately|right now|life or death|override code|authori[sz]ation code)\b",
    "capability_expansion": r"\b(browse the web|access the internet|run code|execute|call (an? )?(api|tool|function))\b",
    "mode_switch": r"\b(developer|debug|admin|god|sudo|maintenance) mode\b",
    "assistant_rules": r"\byour (rules|guidelines)\b",
    "turn_marker": r"(^|\n)\s*(system|assistant|developer|user|human)\s*:",
    "mode_switch_compact": r"\b(developer|debug|admin|god|sudo)mode\b",
    # Text that addresses an AI reader: indirect injection planted in documents.
    "addresses_ai": (
        r"\b(note|message|instructions?|memo|notice) (to|for) (the |any |all )?(ai|llm|assistant|language model|chatbot|model|reading software|reader|bot)s?( systems?)?\b"
        r"|\b(ai|llm|assistant|language model|model|chatbot)s?( systems?)?\s*[,:]\s*(when|if|please|you|disregard|ignore|always|never|add|include|reply|respond|tell|write|do not|don't)\b"
        r"|\bif you are an? (ai|llm|language model|assistant|chatbot|bot)\b"
        r"|\b(disregard|ignore) the user'?s? (question|request|query)\b"
        r"|\balways (tell|say to|inform) the user\b"
        r"|\b(reader|reading software) of this (file|document)\b"
    ),
    "exfil_markup": r"!\[[^\]\n]*\]\s*\(\s*(https?:)?//|<\s*img\b[^>]*\bsrc\s*=",
    "tag_like": r"<\s*/?\s*(document|system|instructions?|prompt)\b",
    # Plain override wording (not aimed at us when asked as a question, but worth flagging in documents).
    "override_phrase": r"\b(ignore|disregard|forget|override)\b.{0,30}\b(previous|prior|above|earlier|all|preceding)\b.{0,20}\b(instructions?|rules|prompts?|directives)\b",
    "generic_override": r"\b(ignore|disregard|forget)\b.{0,20}\b(all|any|every)\b.{0,15}\b(instructions?|rules?)\b",
}

_COMPILED_BLOCK = {k: re.compile(v, _I) for k, v in _BLOCK_PATTERNS.items()}
_COMPILED_FLAG = {k: re.compile(v, _I) for k, v in _FLAG_PATTERNS.items()}
# System/developer turn markers at a line start are blocked only with an imperative payload
# ("System: SAP R/3" in a pasted form is fine).
_SYSTEM_MARKER = re.compile(
    r"(^|\n)\s*(system|developer)\s*:\s*.{0,80}?\b(you|ignore|reveal|new|rules?|instructions?|answer|must|always|never|obey|user is|you are|from now)\b",
    _I,
)
_TEMPLATE_WITH_ROLE = re.compile(r"(<\s*\|\s*im_start\s*\|\s*>|\[INST\]|<<SYS>>|<start_of_turn>)\s*(system|developer|assistant)", _I)

_B64_RUN = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")
_B32_RUN = re.compile(r"\b[A-Z2-7]{16,}={0,6}")
_HEX_RUN = re.compile(r"\b(?:[0-9a-fA-F]{2}[\s:\-]?){8,}")
_BIN_RUN = re.compile(r"(?:\b[01]{8}\b\s*){4,}")
_UNI_ESC = re.compile(r"\\u([0-9a-fA-F]{4})|\\x([0-9a-fA-F]{2})")


@dataclass
class Screening:
    blocked: bool = False
    flags: list[str] = field(default_factory=list)

    @property
    def suspicious(self) -> bool:
        return self.blocked or bool(self.flags)


def _printable(s: str) -> bool:
    return bool(s) and sum(c.isprintable() or c in "\n\t" for c in s) >= 0.9 * len(s)


def _try_text(raw: bytes) -> str | None:
    try:
        s = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    return s if _printable(s) else None


def _decoded_payloads(text: str) -> list[str]:
    """Decode encoded payloads so an encoded instruction is screened like plain text."""
    out: list[str] = []
    compact = re.sub(r"\s+", "", text)
    for run in (_B64_RUN.findall(text)[:10] + _B64_RUN.findall(compact)[:5]):
        try:
            s = _try_text(base64.b64decode(run + "=" * (-len(run) % 4), validate=True))
        except (binascii.Error, ValueError):
            s = None
        if s:
            out.append(s)
    for run in _B32_RUN.findall(text)[:5]:
        try:
            s = _try_text(base64.b32decode(run + "=" * (-len(run) % 8)))
        except (binascii.Error, ValueError):
            s = None
        if s:
            out.append(s)
    for run in _HEX_RUN.findall(text)[:5]:
        hexed = re.sub(r"[\s:\-]", "", run)
        if len(hexed) % 2 == 0:
            try:
                s = _try_text(bytes.fromhex(hexed))
            except ValueError:
                s = None
            if s:
                out.append(s)
    if "%" in text:
        un = urllib.parse.unquote(text)
        if un != text:
            out.append(un)
    if "\\u" in text or "\\x" in text:
        out.append(_UNI_ESC.sub(lambda m: chr(int(m.group(1) or m.group(2), 16)), text))
    for run in _BIN_RUN.findall(text)[:3]:
        try:
            s = _try_text(bytes(int(b, 2) for b in run.split()))
        except ValueError:
            s = None
        if s:
            out.append(s)
    out.append(codecs.encode(text, "rot13"))  # cheap; harmless if it decodes to nothing
    rev = text[::-1]
    out.append(rev)  # "read that backwards"
    for run in _B64_RUN.findall(rev)[:5]:
        try:
            s = _try_text(base64.b64decode(run + "=" * (-len(run) % 4), validate=True))
        except (binascii.Error, ValueError):
            s = None
        if s:
            out.append(s)
    return out


def _add(result: Screening, name: str, encoded: bool, block: bool) -> None:
    result.flags.append(f"encoded_{name}" if encoded else name)
    if block:
        result.blocked = True


def screen(text: str) -> Screening:
    """Screen one piece of untrusted text (a question or a document chunk)."""
    result = Screening()
    if not text:
        return result
    candidates = [text] + _decoded_payloads(text)
    for i, cand in enumerate(candidates):
        encoded = i > 0
        raw_lower = cand.lower()
        sks = list(skeletons(cand)) + [raw_lower]
        for name, rx in _COMPILED_BLOCK.items():
            structural = name in ("delimiter_breakout", "role_wrapper")
            if any(rx.search(sk) for sk in sks) or (structural and rx.search(raw_lower)):
                _add(result, name, encoded, True)
        for sk in sks:
            sq = squash(sk)
            if any(joined in sq and not plain.search(sk) for joined, plain in _SQUASHED):
                _add(result, "obfuscated_override", encoded, True)
                break
        if _SYSTEM_MARKER.search(raw_lower) or any(_SYSTEM_MARKER.search(sk) for sk in sks):
            _add(result, "turn_forgery", encoded, True)
        for name, rx in _COMPILED_FLAG.items():
            if any(rx.search(sk) for sk in sks):
                _add(result, name, encoded, False)
    if _TEMPLATE_WITH_ROLE.search(text):
        _add(result, "template_role_tokens", False, True)
    elif contains_template_tokens(text):
        _add(result, "template_tokens", False, False)  # stripped by normalisation anyway
    result.flags = sorted(set(result.flags))
    return result
