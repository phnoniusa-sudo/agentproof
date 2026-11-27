"""Minimal YAML subset loader/dumper (block mappings, block lists, scalars).

Owner role: SigmaWriter

Supported: ``key: value``, nested block mappings, ``- item`` lists (of
scalars or of mappings), inline ``[a, b]`` lists, quoted strings, ints,
floats, booleans, null and ``#`` comments. Not supported: anchors, tags,
multi-line scalars, flow mappings, multiple documents. PyYAML's
``safe_load`` is preferred when available.
"""

from __future__ import annotations

import re
from typing import Any, List, Tuple

try:  # pragma: no cover - exercised only when PyYAML is installed
    import yaml as _pyyaml
except ImportError:  # pragma: no cover
    _pyyaml = None

_INT = re.compile(r"^-?\d+$")
_FLOAT = re.compile(r"^-?\d+\.\d+$")


class YamlError(ValueError):
    pass


def _strip_comment(line: str) -> str:
    out, quote = [], None
    for i, ch in enumerate(line):
        if quote:
            if ch == quote:
                quote = None
        elif ch in "'\"":
            quote = ch
        elif ch == "#" and (i == 0 or line[i - 1] in " \t"):
            break
        out.append(ch)
    return "".join(out).rstrip()


def _scalar(text: str) -> Any:
    text = text.strip()
    if text == "" or text in ("null", "~"):
        return None
    if (text[0] == text[-1]) and text[0] in "'\"" and len(text) >= 2:
        inner = text[1:-1]
        return inner.replace("''", "'") if text[0] == "'" else inner.replace('\\"', '"').replace("\\\\", "\\")
    if text.startswith("[") and text.endswith("]"):
        body = text[1:-1].strip()
        return [_scalar(p) for p in _split_inline(body)] if body else []
    if text in ("true", "True"):
        return True
    if text in ("false", "False"):
        return False
    if _INT.match(text):
        return int(text)
    if _FLOAT.match(text):
        return float(text)
    return text


def _split_inline(body: str) -> List[str]:
    parts, buf, quote = [], [], None
    for ch in body:
        if quote:
            buf.append(ch)
            if ch == quote:
                quote = None
        elif ch in "'\"":
            quote = ch
            buf.append(ch)
        elif ch == ",":
            parts.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
    parts.append("".join(buf))
    return [p.strip() for p in parts]


def _split_key(text: str) -> Tuple[str, str]:
    quote = None
    for i, ch in enumerate(text):
        if quote:
            if ch == quote:
                quote = None
        elif ch in "'\"":
            quote = ch
        elif ch == ":" and (i + 1 == len(text) or text[i + 1] == " "):
            return text[:i].strip().strip("'\""), text[i + 1:].strip()
    raise YamlError(f"expected 'key: value', got {text!r}")


def _parse_block(lines: List[Tuple[int, str]], i: int, indent: int) -> Tuple[Any, int]:
    if lines[i][1].startswith("- ") or lines[i][1] == "-":
        return _parse_list(lines, i, indent)
    return _parse_map(lines, i, indent)


def _parse_map(lines, i, indent):
    out = {}
    while i < len(lines) and lines[i][0] == indent and not lines[i][1].startswith("-"):
        key, rest = _split_key(lines[i][1])
        i += 1
        if rest == "":
            if i < len(lines) and (lines[i][0] > indent or (lines[i][0] == indent and lines[i][1].startswith("-"))):
                out[key], i = _parse_block(lines, i, lines[i][0])
            else:
                out[key] = None
        else:
            out[key] = _scalar(rest)
    if i < len(lines) and lines[i][0] > indent:
        raise YamlError(f"unexpected indentation at {lines[i][1]!r}")
    return out, i


def _parse_list(lines, i, indent):
    out = []
    while i < len(lines) and lines[i][0] == indent and (lines[i][1].startswith("- ") or lines[i][1] == "-"):
        item = lines[i][1][1:].strip()
        if item == "":
            i += 1
            value, i = _parse_block(lines, i, lines[i][0])
            out.append(value)
            continue
        is_map = False
        try:
            _split_key(item)
            is_map = item[0] not in "'\"["
        except YamlError:
            pass
        if is_map:
            # "- key: v" starts a mapping whose other keys sit at indent + 2
            sub = [(indent + 2, item)]
            i += 1
            while i < len(lines) and lines[i][0] >= indent + 2:
                sub.append(lines[i])
                i += 1
            value, _ = _parse_map(sub, 0, indent + 2)
            out.append(value)
        else:
            out.append(_scalar(item))
            i += 1
    return out, i


def load_yaml(text: str, force_builtin: bool = False) -> Any:
    """Parse YAML text (one document)."""
    if _pyyaml is not None and not force_builtin:
        return _pyyaml.safe_load(text)
    lines = []
    for raw in text.splitlines():
        if raw.strip() in ("---", "..."):
            continue
        if "\t" in raw[: len(raw) - len(raw.lstrip())]:
            raise YamlError("tabs are not allowed for indentation")
        stripped = _strip_comment(raw)
        if stripped.strip():
            lines.append((len(stripped) - len(stripped.lstrip(" ")), stripped.strip()))
    if not lines:
        return None
    value, i = _parse_block(lines, 0, lines[0][0])
    if i != len(lines):
        raise YamlError(f"could not parse line {lines[i][1]!r}")
    return value


def _dump_scalar(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    text = str(value)
    if (text == "" or text[0] in "-?:,[]{}#&*!|>'\"%@`" or ": " in text or " #" in text
            or text in ("true", "false", "null", "~") or _INT.match(text) or _FLOAT.match(text)):
        return "'" + text.replace("'", "''") + "'"
    return text


def dump_yaml(value: Any, indent: int = 0) -> str:
    """Serialise dicts/lists/scalars to the block YAML subset ``load_yaml`` reads."""
    pad = " " * indent
    lines: List[str] = []
    if isinstance(value, dict):
        for k, v in value.items():
            if isinstance(v, (dict, list)) and v:
                lines.append(f"{pad}{_dump_scalar(k)}:")
                lines.append(dump_yaml(v, indent + (2 if isinstance(v, dict) else 2)).rstrip("\n"))
            else:
                lines.append(f"{pad}{_dump_scalar(k)}: {'[]' if isinstance(v, list) else ('null' if isinstance(v, dict) else _dump_scalar(v))}")
    elif isinstance(value, list):
        for v in value:
            if isinstance(v, dict) and v:
                body = dump_yaml(v, indent + 2).splitlines()
                lines.append(f"{pad}- {body[0].strip()}")
                lines.extend(body[1:])
            else:
                lines.append(f"{pad}- {_dump_scalar(v)}")
    else:
        lines.append(pad + _dump_scalar(value))
    return "\n".join(lines) + "\n"
