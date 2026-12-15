"""Supabase's project configuration, read and rewritten: ``supabase/config.toml`` or, from CLI 3, ``config.jsonc``.

Only what Code Police needs: each setting's section, key, simple value, line and position in the text. Python
3.10 has no TOML reader, and a rewrite must keep the user's comments, so both formats are read here line by line
(TOML) or token by token (JSON with comments and trailing commas).
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path

NAMES = ("config.toml", "config.jsonc", "config.json")


@dataclass(frozen=True)
class Setting:
    section: tuple[str, ...]
    key: str
    value: object  # bool, int, float, str, list or dict
    line: int
    start: int  # offsets of the raw value in the text, for rewriting it
    end: int


def find(supabase_dir: Path) -> Path | None:
    """The configuration file of a ``supabase/`` folder (a regular file), if any."""
    for name in NAMES:
        path = supabase_dir / name
        if path.is_file() and not path.is_symlink():
            return path
    return None


def settings(text: str, name: str) -> list[Setting]:
    return _toml_settings(text) if name.endswith(".toml") else _json_settings(text)


def _line(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


# ---------------------------------------------------------------- TOML

_TOML_SECTION = re.compile(r"^\s*\[\s*([^\[\]]+?)\s*\]\s*(?:#.*)?$")
_TOML_KEY = re.compile(r"^\s*([A-Za-z0-9_\-]+|\"[^\"]*\")\s*=\s*")
_TOML_PART = re.compile(r'"([^"]*)"|\'([^\']*)\'|([^.\s"\']+)')


def toml_parts(header: str) -> tuple[str, ...]:
    return tuple(a or b or c for a, b, c in _TOML_PART.findall(header))


def _toml_raw(text: str, start: int) -> int:
    """End offset of the value that starts at ``start``: a string, an array (several lines) or a bare word."""
    if start >= len(text):
        return start
    first = text[start]
    if first in "\"'":
        end = text.find(first, start + 1)
        return len(text) if end < 0 else end + 1
    if first == "[":
        depth, i = 0, start
        while i < len(text):
            if text[i] in "\"'":
                close = text.find(text[i], i + 1)
                i = len(text) if close < 0 else close + 1
                continue
            if text[i] == "#":
                newline = text.find("\n", i)
                i = len(text) if newline < 0 else newline
                continue
            depth += {"[": 1, "]": -1}.get(text[i], 0)
            i += 1
            if depth == 0:
                return i
        return len(text)
    end = start
    while end < len(text) and text[end] not in "#\n\r":
        end += 1
    while end > start and text[end - 1] in " \t":
        end -= 1
    return end


def _toml_value(raw: str) -> object:
    if raw in ("true", "false"):
        return raw == "true"
    if re.fullmatch(r"[+-]?\d+", raw):
        return int(raw)
    if raw[:1] in "\"'":
        return raw[1:-1]
    if raw[:1] == "[":
        return [a or b for a, b in re.findall(r'"([^"]*)"|\'([^\']*)\'', raw)]
    return raw


def _toml_settings(text: str) -> list[Setting]:
    found, section, pos = [], (), 0
    while pos < len(text):
        newline = text.find("\n", pos)
        line_end = len(text) if newline < 0 else newline
        line = text[pos:line_end]
        header = _TOML_SECTION.match(line)
        key = None if header or line.lstrip().startswith("#") else _TOML_KEY.match(line)
        if header:
            section = toml_parts(header.group(1))
        elif key:
            start = pos + key.end()
            end = _toml_raw(text, start)
            found.append(Setting(section, key.group(1).strip('"'), _toml_value(text[start:end]), _line(text, pos),
                                 start, end))
            after = text.find("\n", end)
            line_end = max(line_end, len(text) if after < 0 else after)  # an array can span several lines
        pos = line_end + 1
    return found


# ---------------------------------------------------------------- JSON with comments

_JSON_COMMENT = re.compile(r'"(?:[^"\\]|\\.)*"|//[^\n]*|/\*.*?\*/', re.S)
_JSON_TRAILING_COMMA = re.compile(r'"(?:[^"\\]|\\.)*"|,(?=\s*[}\]])')
_JSON_SCALAR = re.compile(r'"(?:[^"\\]|\\.)*"|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?|true|false|null')


def _plain_json(text: str) -> str:
    """Comments and trailing commas blanked out, same length and lines, so offsets still point into ``text``."""
    def blank(m: re.Match) -> str:
        token = m.group()
        return token if token.startswith('"') else re.sub(r"[^\n]", " ", token)
    return _JSON_TRAILING_COMMA.sub(blank, _JSON_COMMENT.sub(blank, text))  # comments first: `, // x\n}`


def _json_settings(text: str) -> list[Setting]:
    plain = _plain_json(text)
    try:
        data = json.loads(plain)
    except ValueError:
        return []
    if not isinstance(data, dict):
        return []
    found: list[Setting] = []

    def walk(obj: dict, section: tuple[str, ...], cursor: int) -> int:
        for key, value in obj.items():
            m = re.compile(re.escape(json.dumps(key)) + r"\s*:\s*").search(plain, cursor)
            if not m:
                continue
            if isinstance(value, dict):
                cursor = walk(value, (*section, key), m.end())
                continue
            if isinstance(value, list):
                end = plain.find("]", m.end()) + 1 or len(plain)
            else:
                scalar = _JSON_SCALAR.match(plain, m.end())
                end = scalar.end() if scalar else m.end()
            found.append(Setting(section, key, value, _line(text, m.start()), m.end(), end))
            cursor = end
        return cursor

    walk(data, (), 0)
    return found


# ---------------------------------------------------------------- rewriting

def _format(value: object) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value) if isinstance(value, int) else json.dumps(value)  # a JSON string is a valid TOML string


def set_values(text: str, name: str, values: dict[tuple[tuple[str, ...], str], object]) -> str:
    """``text`` with these settings replaced, or added where missing; comments and the rest stay as they were."""
    present = {(s.section, s.key): s for s in settings(text, name)}
    edits = sorted(((present[k].start, present[k].end, _format(v)) for k, v in values.items() if k in present),
                   reverse=True)
    for start, end, new in edits:
        text = text[:start] + new + text[end:]
    for (section, key), value in values.items():
        if (section, key) not in present:
            add = _add_toml if name.endswith(".toml") else _add_json
            text = add(text, section, key, value)
    return text


def _add_toml(text: str, section: tuple[str, ...], key: str, value: object) -> str:
    entry = f"{key} = {_format(value)}"
    if not section:
        return f"{entry}\n{text}"  # top-level keys come before any [section]
    for m in re.finditer(r"^\s*\[\s*([^\[\]]+?)\s*\]\s*(?:#.*)?$", text, re.M):
        if toml_parts(m.group(1)) == section:
            return f"{text[:m.end()]}\n{entry}{text[m.end():]}"
    return text.rstrip("\n") + f"\n\n[{'.'.join(section)}]\n{entry}\n"


def _add_json(text: str, section: tuple[str, ...], key: str, value: object) -> str:
    plain = _plain_json(text)
    start = plain.find("{")
    if start < 0:
        return text
    entry = f"{json.dumps(key)}: {_format(value)}"
    for i, part in enumerate(section):
        m = re.compile(re.escape(json.dumps(part)) + r"\s*:\s*\{").search(plain, start + 1)
        if not m:  # the object is missing: create it, nested, where the path stops
            for outer in reversed(section[i:]):
                entry = f"{json.dumps(outer)}: {{{entry}}}"
            break
        start = m.end() - 1
    empty = plain[start + 1:].lstrip().startswith("}")
    return text[:start + 1] + "\n" + entry + ("" if empty else ",") + text[start + 1:]
