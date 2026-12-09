"""Harvest object IDs from GraphQL responses; handle Relay global IDs."""

from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass
from typing import Any

_GLOBAL_ID_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*):(.+)$")


@dataclass(frozen=True)
class ObjectRef:
    """A typed object identifier seen in a response or argument."""

    type_name: str | None
    raw_id: str
    global_id: str | None = None
    source_path: str = ""


def decode_global_id(value: str) -> tuple[str, str] | None:
    """
    Decode a Relay-style global ID.

    Accepts standard base64 and URL-safe base64. Returns ``(type, id)`` or None.
    """
    if not value or not isinstance(value, str):
        return None
    m = _GLOBAL_ID_RE.match(value)
    if m and not _looks_base64(value):
        return m.group(1), m.group(2)
    try:
        pad = "=" * (-len(value) % 4)
        raw = base64.b64decode(value + pad, validate=False)
        text = raw.decode("utf-8")
    except (binascii.Error, UnicodeDecodeError, ValueError):
        try:
            pad = "=" * (-len(value) % 4)
            raw = base64.urlsafe_b64decode(value + pad)
            text = raw.decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            return None
    m = _GLOBAL_ID_RE.match(text)
    if not m:
        return None
    return m.group(1), m.group(2)


def encode_global_id(type_name: str, raw_id: str) -> str:
    """Encode ``Type:id`` as a standard base64 global ID (no padding strip)."""
    return base64.b64encode(f"{type_name}:{raw_id}".encode("utf-8")).decode("ascii")


def _looks_base64(value: str) -> bool:
    if len(value) < 8:
        return False
    return bool(re.fullmatch(r"[A-Za-z0-9_\-+/=]+", value))


def swap_global_id(value: str, new_raw_id: str) -> str | None:
    """Decode a global ID, replace the id part, re-encode. None if not global."""
    decoded = decode_global_id(value)
    if not decoded:
        return None
    type_name, _old = decoded
    return encode_global_id(type_name, new_raw_id)


def harvest_ids(
    data: Any,
    *,
    preferred_type: str | None = None,
    path: str = "data",
) -> list[ObjectRef]:
    """
    Walk a GraphQL ``data`` payload and collect id-like values.

    Heuristics:
    - dict key ``id`` → ObjectRef (type guessed from sibling ``__typename`` or preferred_type)
    - dict key ending with ``Id`` / ``ID`` with a scalar value
    """
    found: list[ObjectRef] = []
    seen: set[tuple[str | None, str]] = set()

    def _add(type_name: str | None, raw: str, src: str) -> None:
        key = (type_name, raw)
        if key in seen or not raw:
            return
        seen.add(key)
        g = None
        decoded = decode_global_id(raw)
        if decoded:
            type_name = type_name or decoded[0]
            g = raw if _looks_base64(raw) else encode_global_id(decoded[0], decoded[1])
            raw_out = decoded[1]
            if _looks_base64(raw):
                found.append(
                    ObjectRef(type_name=decoded[0], raw_id=decoded[1], global_id=raw, source_path=src)
                )
            else:
                found.append(
                    ObjectRef(type_name=decoded[0], raw_id=decoded[1], global_id=g, source_path=src)
                )
            return
        found.append(ObjectRef(type_name=type_name, raw_id=str(raw), global_id=None, source_path=src))

    def _walk(node: Any, cur: str, type_hint: str | None) -> None:
        if isinstance(node, dict):
            typename = node.get("__typename")
            if isinstance(typename, str):
                type_hint = typename
            for k, v in node.items():
                if k == "__typename":
                    continue
                child = f"{cur}.{k}"
                if k == "id" and isinstance(v, (str, int)):
                    _add(type_hint or preferred_type, str(v), child)
                elif isinstance(k, str) and k.lower().endswith("id") and k.lower() != "id" and isinstance(v, (str, int)):
                    hint = k[:-2]
                    hint = hint[0].upper() + hint[1:] if hint else type_hint
                    _add(hint if hint else type_hint, str(v), child)
                else:
                    _walk(v, child, type_hint)
        elif isinstance(node, list):
            for i, item in enumerate(node):
                _walk(item, f"{cur}[{i}]", type_hint)

    _walk(data, path, preferred_type)
    return found


def refs_by_type(refs: list[ObjectRef]) -> dict[str, list[ObjectRef]]:
    """Group harvested refs by type name (unknown → ``_unknown``)."""
    out: dict[str, list[ObjectRef]] = {}
    for r in refs:
        key = r.type_name or "_unknown"
        out.setdefault(key, []).append(r)
    return out


def parse_seed_ids(specs: list[str] | tuple[str, ...] | None) -> list[ObjectRef]:
    """Parse ``Type=id`` / ``Type:id`` seed strings into ObjectRefs.

    Examples: ``Organization=10``, ``Invoice:101``, ``User=SW52b2ljZToxMDE=``.
    Global (base64) ids are decoded when possible.
    """
    out: list[ObjectRef] = []
    if not specs:
        return out
    for raw in specs:
        if not raw or not isinstance(raw, str):
            continue
        text = raw.strip()
        if "=" in text:
            type_name, _, rid = text.partition("=")
        elif ":" in text and not _looks_base64(text):
            type_name, _, rid = text.partition(":")
        else:
            # bare global id
            decoded = decode_global_id(text)
            if not decoded:
                continue
            out.append(
                ObjectRef(
                    type_name=decoded[0],
                    raw_id=decoded[1],
                    global_id=text if _looks_base64(text) else encode_global_id(*decoded),
                    source_path="seed",
                )
            )
            continue
        type_name = type_name.strip()
        rid = rid.strip()
        if not type_name or not rid:
            continue
        decoded = decode_global_id(rid)
        if decoded:
            out.append(
                ObjectRef(
                    type_name=decoded[0] or type_name,
                    raw_id=decoded[1],
                    global_id=rid if _looks_base64(rid) else encode_global_id(decoded[0], decoded[1]),
                    source_path="seed",
                )
            )
        else:
            out.append(
                ObjectRef(
                    type_name=type_name,
                    raw_id=rid,
                    global_id=encode_global_id(type_name, rid),
                    source_path="seed",
                )
            )
    return out
