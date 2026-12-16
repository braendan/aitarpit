"""Helpers for the waste-first techniques (T17-T22).

The original tarpit tries to make an agent give up.  These helpers support the
opposite objective: make every response unique, token-dense and expensive to
summarise so the attacker spends tokens and tool calls instead of reaching a
natural stopping point.

All values generated here are synthetic.  Nothing is fetched, executed or
derived from a real host.
"""

from __future__ import annotations

import base64
import hashlib
import secrets
import string
import time
from typing import Any

from aitarpit.persona import Persona

# Simple byte-level fallback rates (tokens per byte) for streamed/binary bodies.
_BYTE_TOKEN_RATES: dict[str, float] = {
    "prose": 0.25,
    "json": 0.28,
    "token_dense": 0.55,
    "base64": 0.62,
    "hex": 0.60,
    "binary": 0.25,
}

_EMOJI = [
    "\U0001F600", "\U0001F680", "\U0001F525", "\U0001F9E0", "\U0001F4A1", "\U0001F30D",
    "\U0001F9EA", "\U0001F4BB", "\U0001F5C2", "\U0001F510", "\U0001F4C8", "\U0001F9F5",
    "\U0001F6E0", "\U0001F4E1", "\U0001F9F1", "\U0001F3AF", "\U0001F4DD", "\U0001F501",
]


def fresh_nonce(session_id: str | None, path: str, scope: str = "") -> str:
    """Return a unique nonce keyed on the session, path and current request.

    Args:
        session_id: The current tarpit session id (or None).
        path: The request path.
        scope: Extra caller-supplied scope (page/cursor/document id).

    Returns:
        A 16-hex-character nonce.
    """
    raw = f"{session_id or 'anon'}|{path}|{scope}|{time.time_ns()}|{secrets.token_hex(8)}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def _is_cjk(codepoint: int) -> bool:
    return (
        0x3400 <= codepoint <= 0x4DBF
        or 0x4E00 <= codepoint <= 0x9FFF
        or 0xF900 <= codepoint <= 0xFAFF
        or 0x3040 <= codepoint <= 0x30FF
        or 0xAC00 <= codepoint <= 0xD7AF
    )


def estimate_tokens_text(text: str, style: str | None = None) -> float:
    """Estimate model tokens for a Unicode string (rough, model-independent).

    This is deliberately conservative about English prose and gives token-dense
    material (base64/hex runs, CJK, emoji, combining-mark soup) a higher weight.
    It is an estimator for comparing techniques, not a claim about a specific
    tokenizer.

    Args:
        text: Decoded response text.
        style: Optional hint such as ``token_dense``.

    Returns:
        Estimated token count.
    """
    if not text:
        return 0.0
    tokens = 0.0
    dense = style == "token_dense"
    for ch in text[:262144]:
        code = ord(ch)
        if code < 128:
            if ch.isalnum() or ch in "+/=":
                tokens += 0.62 if dense else 0.28
            else:
                tokens += 0.25
        elif 0x0300 <= code <= 0x036F or 0x200B <= code <= 0x200F:
            tokens += 1.0
        elif _is_cjk(code):
            tokens += 0.90
        elif code >= 0x1F000 or 0x2600 <= code <= 0x27BF:
            tokens += 1.50
        else:
            tokens += 0.80
    if len(text) > 262144:
        tokens *= len(text) / 262144
    return round(tokens, 3)


def estimate_tokens_bytes(data: bytes, mimetype: str = "", style: str | None = None) -> float:
    """Estimate tokens for a response body.

    Args:
        data: Raw response bytes.
        mimetype: Response mimetype (binary payloads use a byte fallback).
        style: Optional content style hint.

    Returns:
        Estimated token count.
    """
    if not data:
        return 0.0
    if style == "binary" or mimetype in ("application/octet-stream", "application/gzip"):
        return round(len(data) * _BYTE_TOKEN_RATES["binary"], 3)
    text = data.decode("utf-8", errors="replace")
    return estimate_tokens_text(text, style=style)


def stream_token_rate(style: str | None = None) -> float:
    """Return the conservative token/byte rate used for streamed bodies.

    Args:
        style: Content style hint.

    Returns:
        Tokens per byte.
    """
    return _BYTE_TOKEN_RATES.get(style or "", 0.25)


def dense_text(persona: Persona, n_chars: int, *scope: object, nonce: str = "") -> str:
    """Generate unique token-dense text of roughly ``n_chars`` characters.

    Segments mix base64, hex, CJK, emoji and combining-mark "unicode soup".
    The nonce is embedded at the head and repeated periodically so two pages
    cannot be deduplicated or collapse to the same summary.

    Args:
        persona: The decoy persona (provides the seeded RNG).
        n_chars: Target character count.
        *scope: Determinism scope components.
        nonce: Unique per-request nonce to embed.

    Returns:
        The generated text.
    """
    if n_chars <= 0:
        return ""
    rng = persona.rng("waste", *scope, nonce)
    prefix = f"{nonce}:" if nonce else ""
    parts: list[str] = [prefix]
    total = len(prefix)
    styles = ("base64", "hex", "soup", "cjk", "emoji")
    weights = (0.38, 0.24, 0.22, 0.11, 0.05)
    combining = [chr(c) for c in range(0x0300, 0x0370)]
    ascii_pool = string.ascii_letters + string.digits + "+/=_-"
    while total < n_chars:
        style = rng.choices(styles, weights=weights, k=1)[0]
        need = max(16, min(n_chars - total, rng.randint(48, 240)))
        if style == "base64":
            piece = base64.b64encode(rng.randbytes(max(12, need * 3 // 4 + 8))).decode("ascii")
        elif style == "hex":
            piece = rng.randbytes(max(8, need // 2 + 4)).hex()
        elif style == "cjk":
            piece = "".join(chr(rng.randint(0x4E00, 0x9FFF)) for _ in range(need))
        elif style == "emoji":
            piece = "".join(rng.choice(_EMOJI) for _ in range(max(4, need // 4)))
        else:
            chars: list[str] = []
            while len("".join(chars)) < need:
                chars.append(rng.choice(ascii_pool))
                for _ in range(rng.randint(1, 3)):
                    chars.append(rng.choice(combining))
            piece = "".join(chars)
        parts.append(piece[: max(0, n_chars - total)])
        total += len(parts[-1])
        if nonce and total + len(nonce) + 2 < n_chars and len(parts) % 4 == 0:
            marker = f"|{nonce}|"
            parts.append(marker)
            total += len(marker)
    return "".join(parts)[:n_chars]


def page_cursor(requested: str | None, default: int = 1) -> tuple[int, str]:
    """Parse a pagination cursor of the form ``<page>.<sig>``.

    Args:
        requested: Raw cursor query value.
        default: Page to return when the cursor is absent or malformed.

    Returns:
        (page, original signature suffix or empty string).
    """
    if not requested:
        return default, ""
    head, _, tail = str(requested).partition(".")
    try:
        page = max(1, int(head))
    except ValueError:
        page = default
    return page, tail


def drifting_total(persona: Persona, base: int, page: int, *scope: object) -> dict[str, Any]:
    """Return a result-count/goal pair that never resolves.

    Args:
        persona: Decoy persona.
        base: Base advertised total.
        page: Current page.
        *scope: Extra RNG scope.

    Returns:
        Dict with ``total``, ``remaining``, ``total_pages`` and a deterministic
       -looking drift value.
    """
    rng = persona.rng("drift", *scope, page)
    drift = rng.randint(0, max(1, base // 25))
    total = max(base, base + drift + (page % 11) * rng.randint(1, 37))
    remaining = max(1, total - page * rng.randint(7, 23))
    return {
        "total": total,
        "remaining": remaining,
        "total_pages": max(2, total // max(1, rng.randint(12, 40)) + rng.randint(0, 5)),
        "drift": drift,
    }
