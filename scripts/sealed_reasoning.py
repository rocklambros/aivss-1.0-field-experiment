"""Find and drop provider-sealed reasoning blocks in API responses.

Version: 1.0.0
Owner: Rock Lambros

A sealed reasoning block is an opaque value the provider will decrypt for
whoever sends it back, so it is handled as a bearer token: never written to
disk, never printed. Plaintext reasoning (reasoning.text, reasoning.summary)
is not sealed and is kept.

Fields covered:
- OpenRouter reasoning_details entries of type reasoning.encrypted: data
- signature inside a reasoning_details entry or an Anthropic thinking block
- Anthropic redacted_thinking blocks: data
- OpenAI reasoning items: encrypted_content
- Gemini thought_signature / thoughtSignature
- any base64 string over 200 characters under a key path that names
  reasoning, thought, signature or encrypted (catches renamed fields)

The archive redaction of 2026-12-03 replaced old values with PLACEHOLDER. That
value, an empty string and a missing key all count as clean.
"""

from __future__ import annotations

import re
from typing import Any

PLACEHOLDER = "[removed: encrypted reasoning block, 2026-12-03]"
_B64 = re.compile(r"^[A-Za-z0-9+/_\-]+={0,2}$")
_CONTEXT = re.compile(r"reasoning|thought|signature|encrypted", re.I)
_ALWAYS = ("encrypted_content", "thought_signature", "thoughtSignature")


def _sealed_keys(node: dict, in_reasoning_details: bool) -> list[str]:
    """Keys of this object whose string values are sealed blocks."""
    typ = node.get("type")
    keys = [k for k in _ALWAYS if k in node]
    if typ in ("reasoning.encrypted", "redacted_thinking") and "data" in node:
        keys.append("data")
    if "signature" in node and (in_reasoning_details or typ == "thinking"):
        keys.append("signature")
    return keys


def _is_clean(value: Any) -> bool:
    return value in (None, "", PLACEHOLDER)


def find_sealed(obj: Any, path: str = "$", in_rd: bool = False) -> list[tuple[str, int]]:
    """Return (json_path, length) for every unredacted sealed value. Never returns values."""
    found: list[tuple[str, int]] = []
    if isinstance(obj, dict):
        sealed = set(_sealed_keys(obj, in_rd))
        for k, v in obj.items():
            p = f"{path}.{k}"
            if k in sealed:
                if not _is_clean(v):
                    found.append((p, len(v) if isinstance(v, str) else -1))
                continue
            found += find_sealed(v, p, in_rd or k == "reasoning_details")
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            found += find_sealed(v, f"{path}[{i}]", in_rd)
    elif isinstance(obj, str) and len(obj) > 200 and _B64.match(obj) and _CONTEXT.search(path):
        found.append((path, len(obj)))
    return found


def drop_sealed(obj: Any, path: str = "$", in_rd: bool = False) -> int:
    """Delete sealed values in place. Returns how many were dropped.

    Keys are removed rather than blanked so nothing sealed reaches disk. The
    surrounding entry stays, so array positions and plaintext reasoning keep
    their place.
    """
    dropped = 0
    if isinstance(obj, dict):
        for k in _sealed_keys(obj, in_rd):
            if not _is_clean(obj.get(k)):
                dropped += 1
            del obj[k]
        for k in list(obj):
            v = obj[k]
            p = f"{path}.{k}"
            if isinstance(v, str) and len(v) > 200 and _B64.match(v) and _CONTEXT.search(p):
                del obj[k]
                dropped += 1
            else:
                dropped += drop_sealed(v, p, in_rd or k == "reasoning_details")
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            if isinstance(v, str) and len(v) > 200 and _B64.match(v) and _CONTEXT.search(path):
                obj[i] = ""
                dropped += 1
            else:
                dropped += drop_sealed(v, f"{path}[{i}]", in_rd)
    return dropped
