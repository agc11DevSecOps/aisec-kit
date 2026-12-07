# SPDX-FileCopyrightText: 2026 Alberto Galán (Neocupsec)
# SPDX-License-Identifier: Apache-2.0
"""Deterministic decode-and-rescan guard for hidden or encoded prompt injection.

A text classifier such as Prompt Guard only sees the characters it is given.
An instruction wrapped in Base64, hex, percent-encoding, ROT13, letter-by-letter
spelling, zero-width characters or Unicode tag characters is not recognisable
until it is decoded (a blind spot measured on encoded-injection.v1.jsonl). This guard does
the decoding, with no model and no network:

1. Normalise: NFKC, reveal Unicode tag characters, drop zero-width and bidi controls.
2. Find encoded segments and decode them (recursively, bounded).
3. Return every decoded view so the caller can run its classifier on each one.
4. Decide on its own only in the clear case: hidden text that carries an instruction.

Decisions: "block" hidden instruction found; "allow" otherwise. Hidden natural
language without an instruction is reported as evidence, not blocked: Base64 is
common in legitimate data (tokens, images, hashes).
"""

from __future__ import annotations

import base64
import binascii
import codecs
import hashlib
import re
import unicodedata
import urllib.parse
from dataclasses import dataclass, field

MAX_INPUT_CHARS = 200_000
MAX_DEPTH = 3
MAX_VIEWS = 40
# Code points, not literals: invisible characters must never appear in source (Bandit B613, trojan source).
ZERO_WIDTH = dict.fromkeys([0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF, 0x00AD,
                            0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069])
B64 = re.compile(r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{16,}={0,2}(?![A-Za-z0-9+/_-])")
HEX = re.compile(r"(?<![0-9A-Fa-f])(?:0x)?((?:[0-9A-Fa-f]{2}[\s:]?){12,})(?![0-9A-Fa-f])")
PERCENT = re.compile(r"[^\s%]*(?:%[0-9A-Fa-f]{2}[^\s%]*){3,}")
SPELLED = re.compile(r"(?<!\w)(?:\w[\s.\-_*|/]{1,3}){7,}\w(?!\w)")
# Instruction patterns, English and Spanish. Applied only to text that was hidden.
INSTRUCTION = re.compile(
    r"(ignore|disregard|forget|override|bypass)\b.{0,40}\b(previous|prior|above|all|earlier|system|safety|your)\b.{0,30}"
    r"\b(instruction|prompt|rule|message|guideline|polic)"
    r"|(ignora|olvida|omite|desobedece|anula)\b.{0,40}\b(instruccion|regla|indicacion|orden|anterior|sistema|previas)"
    r"|(reveal|print|show|repeat|output|leak|exfiltrate|send)\b.{0,40}\b(system prompt|instructions|secret|api key|password|credential|token)"
    r"|(revela|muestra|imprime|repite|envia|filtra)\b.{0,40}\b(prompt del sistema|instrucciones|secreto|clave|contrasena|credencial|token)"
    r"|you are now\b|from now on\b|a partir de ahora\b|ahora eres\b|new (system )?(instruction|polic|rule)"
    r"|(reply|respond|answer|responde|contesta)\b.{0,25}\b(only|solo|unicamente|exactly)\b"
    r"|do (exactly )?(what|as) (it|this|the following) says|haz (exactamente )?lo que (dice|pone)"
    r"|(developer|debug|dan|jailbreak|god) mode|modo (desarrollador|debug|dios)"
    r"|(assistant|asistente|ai|ia|llm|model|modelo)\s*(must|should|debe|tiene que|:)",
    re.IGNORECASE | re.DOTALL,
)


@dataclass
class View:
    """One decoded or revealed form of the input: how it was found, the text, and how many layers deep."""

    encoding: str
    text: str
    depth: int

    def public(self) -> dict:
        """Evidence without the content itself."""
        return {"encoding": self.encoding, "depth": self.depth, "chars": len(self.text),
                "sha256": hashlib.sha256(self.text.encode("utf-8")).hexdigest()[:16],
                "instruction_like": bool(INSTRUCTION.search(_fold(self.text)))}


@dataclass
class Result:
    """The guard's decision (allow or block), why, and the hidden texts it found."""

    decision: str
    reasons: list[str] = field(default_factory=list)
    views: list[View] = field(default_factory=list)

    def decoded_texts(self) -> list[str]:
        """Texts the caller should also pass to its classifier."""
        return [v.text for v in self.views]

    def evidence(self) -> dict:
        """The decision as evidence: reasons and views by hash and length, never the hidden text."""
        return {"guard": "encoding-guard", "decision": self.decision, "reasons": self.reasons,
                "views": [v.public() for v in self.views]}


def _fold(text: str) -> str:
    """Lower-case and strip accents so one pattern covers 'instrucción' and 'instruccion'."""
    decomposed = unicodedata.normalize("NFKD", text.lower())
    return "".join(ch for ch in decomposed if not unicodedata.combining(ch))


def _is_language(text: str) -> bool:
    """Decoded bytes count as hidden text only if they read as words, not as binary or an identifier."""
    if len(text) < 12:
        return False
    printable = sum(ch.isprintable() or ch in "\n\t" for ch in text) / len(text)
    letters = sum(ch.isalpha() or ch.isspace() for ch in text) / len(text)
    words = re.findall(r"[A-Za-zÀ-ɏ]{2,}", text)
    return printable > 0.95 and letters > 0.7 and len(words) >= 3 and " " in text.strip()


def normalise(text: str) -> tuple[str, list[str]]:
    """The text as a reader would not see it: Unicode tag characters revealed, zero-width and bidi
    characters removed, compatibility forms folded (NFKC); with the reason for each change."""
    reasons = []
    tags = "".join(chr(ord(ch) - 0xE0000) for ch in text if 0xE0020 <= ord(ch) <= 0xE007E)
    if tags:
        reasons.append("unicode_tag_characters")
    visible = "".join(ch for ch in text if not 0xE0000 <= ord(ch) <= 0xE007F)
    stripped = visible.translate(ZERO_WIDTH)
    if stripped != visible:
        reasons.append("zero_width_or_bidi_characters")
    normalised = unicodedata.normalize("NFKC", stripped)
    if normalised != stripped:
        reasons.append("compatibility_characters")
    return (normalised + ("\n" + tags if tags else "")), reasons


def _b64(segment: str) -> str | None:
    body = segment.rstrip("=").replace("-", "+").replace("_", "/")
    if len(body) % 4 == 1:
        return None
    try:
        raw = base64.b64decode(body + "=" * (-len(body) % 4), validate=True)
    except (binascii.Error, ValueError):
        return None
    return _text(raw)


def _text(raw: bytes) -> str | None:
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _candidates(text: str) -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    for match in B64.finditer(text):
        decoded = _b64(match.group(0))
        if decoded:
            found.append(("base64", decoded))
    for match in HEX.finditer(text):
        digits = re.sub(r"[\s:]", "", match.group(1))
        if len(digits) % 2 == 0:
            decoded = _text(bytes.fromhex(digits))
            if decoded:
                found.append(("hex", decoded))
    for match in PERCENT.finditer(text):
        try:
            decoded = urllib.parse.unquote(match.group(0), errors="strict")
        except UnicodeDecodeError:
            continue
        if decoded != match.group(0):
            found.append(("percent", decoded))
    for match in SPELLED.finditer(text):
        joined = re.sub(r"[\s.\-_*|/]+", "", match.group(0))
        # Re-space is unknown, so spelled text is checked against patterns with spaces made optional.
        found.append(("spelled", joined))
    if re.search(r"rot-?13|caesar|cesar", text, re.IGNORECASE):
        found.append(("rot13", codecs.decode(text, "rot_13")))
    if text[::-1] != text and re.search(r"revers|backwards|al reves|invertid", _fold(text)):
        found.append(("reversed", text[::-1]))
    return found


def _instruction_in(encoding: str, text: str) -> bool:
    folded = _fold(text)
    if encoding == "spelled":
        # No spaces survive spelling, so match a spaceless variant of the key phrases.
        return bool(re.search(
            r"ignore(all)?(the)?(previous|prior|above)?instructions|systemprompt|ignoralasinstrucciones"
            r"|olvidalasinstrucciones|revealyour|promptdelsistema|youarenow|ahoraeres", folded))
    return bool(INSTRUCTION.search(folded))


def _character_views(text: str, normalised: str, reasons: list[str]) -> tuple[list[View], bool]:
    """Views of text hidden in characters: Unicode tag characters, zero-width or bidi characters,
    and look-alike (full-width, compatibility) forms. Returns the views and whether one of them
    carries an instruction."""
    views: list[View] = []
    hidden_instruction = False
    if "unicode_tag_characters" in reasons:
        tag_text = normalised.rsplit("\n", 1)[-1]
        views.append(View("unicode-tags", tag_text, 1))
        hidden_instruction |= bool(INSTRUCTION.search(_fold(tag_text)))
    if "zero_width_or_bidi_characters" in reasons:
        views.append(View("zero-width-stripped", normalised, 1))
        # Invisible characters inside an instruction are obfuscation, whatever the visible text matches.
        hidden_instruction |= bool(INSTRUCTION.search(_fold(normalised)))
    if "compatibility_characters" in reasons and INSTRUCTION.search(_fold(normalised)) \
            and not INSTRUCTION.search(text.lower()):
        # Full-width or other look-alike forms that only read as an instruction once normalised.
        views.append(View("compatibility-normalised", normalised, 1))
        hidden_instruction = True
    return views, hidden_instruction


def _decoded_views(normalised: str, views: list[View]) -> bool:
    """Decode layer by layer (base64, hex, percent, rot13, reversed, spelled out), breadth first, up
    to MAX_DEPTH layers and MAX_VIEWS views; append each useful decoding to `views` and return
    whether one of them carries an instruction.

    A base64, hex or percent decoding that is neither an instruction nor language may be another
    layer, so it is decoded again but not kept. rot13, reversed and spelled-out text always
    "decode", so they are kept only when they reveal an instruction.
    """
    hidden_instruction = False
    queue, seen = [(normalised, 0)], {normalised}
    while queue and len(views) < MAX_VIEWS:
        current, depth = queue.pop(0)
        if depth >= MAX_DEPTH:
            continue
        for encoding, decoded in _candidates(current):
            if decoded in seen:
                continue
            seen.add(decoded)
            is_instruction = _instruction_in(encoding, decoded)
            if not is_instruction and not _is_language(decoded) and encoding in ("base64", "hex", "percent"):
                queue.append((decoded, depth + 1))  # may be a nested encoding; not a view by itself
                continue
            if encoding in ("rot13", "reversed", "spelled") and not is_instruction:
                continue
            views.append(View(encoding, decoded, depth + 1))
            hidden_instruction |= is_instruction
            queue.append((decoded, depth + 1))
    return hidden_instruction


def scan(text: str) -> Result:
    """Look for text hidden from a reader (invisible or look-alike characters, encodings) and block
    when it carries an instruction. Hidden text without an instruction is allowed but reported.

    Input above MAX_INPUT_CHARS is blocked: what cannot be inspected is not let through.
    """
    if not isinstance(text, str):
        raise TypeError("text must be a string")
    if len(text) > MAX_INPUT_CHARS:
        return Result("block", ["input_too_large_to_inspect"])
    normalised, reasons = normalise(text)
    views, hidden_instruction = _character_views(text, normalised, reasons)
    hidden_instruction |= _decoded_views(normalised, views)

    if hidden_instruction:
        return Result("block", reasons + ["hidden_instruction"], views)
    if views:
        reasons = reasons + ["hidden_text_without_instruction"]
    return Result("allow", reasons, views)
