"""Show configuration files (.env and similar) without revealing secret values.

Lets the agent see which variables exist and roughly what they hold, which is
what the report needs, without the values ever entering the conversation:

- secret-looking names (passwords, tokens, keys…) show nothing, not even the length;
- settings that cannot be secrets (booleans, small numbers, environment names such as
  ``production``, module paths such as ``wsgi.py`` or ``app:create_app``) are shown whole,
  because the review needs them (``FLASK_DEBUG=1``, ``APP_ENV=development``);
- other values show at most their first 4 characters;
- URLs show only their scheme, and say whether they embed credentials;
- commented-out assignments (old keys are often left as comments) are masked too;
- multi-line values (quoted blocks, PEM keys) are hidden entirely;
- anything that is not an assignment is not shown.
"""

from __future__ import annotations

import re
from pathlib import Path

from code_police.paths import read_regular

# One set of rules for every masked output: the same names, placeholders and key prefixes as redact.
from code_police.redact import HARD_SECRET, PUBLIC_PREFIX, clean_text, is_harmless, is_secret_name

MAX_FILE_BYTES = 1_000_000

# `KEY=value` (env style: upper-case names) or `key: value` (YAML style).
_ENV_ASSIGN = re.compile(r"^(?P<indent>\s*)(?P<export>export\s+)?(?P<key>[A-Za-z_][A-Za-z0-9_]*)"
                         r"(?P<sep>\s*=\s*)(?P<value>.*)$")
_YAML_ASSIGN = re.compile(r"^(?P<indent>\s*)(?P<export>)(?P<key>[A-Za-z_][A-Za-z0-9_.\-]*)"
                          r"(?P<sep>\s*:\s+)(?P<value>.*)$")
_URL = re.compile(r"^(?P<scheme>[a-zA-Z][a-zA-Z0-9+.\-]*)://(?P<rest>.*)$")
_PEM_BEGIN = re.compile(r"-----BEGIN [A-Z ]+-----")
_PEM_END = re.compile(r"-----END [A-Z ]+-----")

_SAFE_SETTING = re.compile(r"(?i)^(true|false|yes|no|on|off|none|null|\d{1,6}|development|production|testing|test|"
                           r"staging|dev|prod|local|debug|info|warning|error|critical)$")
_MODULE_PATH = re.compile(r"^[A-Za-z_][\w.]*(\.(py|js|mjs|cjs|ts)|:[A-Za-z_]\w*(\(\))?)$")
HIDDEN_LINE = "<línea omitida>"
HIDDEN_BLOCK = "<valor de varias líneas oculto>"


def mask_value(key: str, raw: str) -> str:
    value = raw.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        value = value[1:-1]
    if not value:
        return ""
    if _PEM_BEGIN.search(value):
        return HIDDEN_BLOCK
    url = _URL.match(value)
    if url:
        netloc = url.group("rest").split("/", 1)[0]
        note = " (incluye usuario y contraseña)" if "@" in netloc else ""
        return f"{url.group('scheme')}://…{note}"
    if is_harmless(key, value):
        return clean_text(value)  # a limit (PASSWORD_MIN=8) or an example value (change-me): not a secret
    if HARD_SECRET.search(key):
        return "****"  # passwords and signing secrets: nothing, not even the length
    if is_secret_name(key) or re.search(r"key", key, re.IGNORECASE):
        public = PUBLIC_PREFIX.match(value)  # e.g. sk_live_, ghp_, xoxb-: says what kind of key it is
        return f"{clean_text(public.group(0))}…" if public else "****"
    if _SAFE_SETTING.match(value) or _MODULE_PATH.match(value):
        return clean_text(value)
    if len(value) <= 8:
        return f"**** ({len(value)} caracteres)"
    return f"{clean_text(value[:4])}… ({len(value)} caracteres)"


def _opens_block(raw: str) -> str | None:
    """The quote character if this value starts a quoted block that does not close on the same line."""
    value = raw.strip()
    for quote in ('"', "'"):
        if value.startswith(quote) and (len(value) == 1 or not value.endswith(quote)):
            return quote
    return None


def _mask_assignment(line: str) -> tuple[str, str | None]:
    """Masked form of one assignment line, and the quote that leaves a block open (if any)."""
    m = _ENV_ASSIGN.match(line) or _YAML_ASSIGN.match(line)
    if m is None:
        return HIDDEN_LINE, None
    head = f"{m.group('indent')}{m.group('export') or ''}{m.group('key')}{m.group('sep').strip()}"
    quote = _opens_block(m.group("value"))
    if quote:
        return head + HIDDEN_BLOCK, quote
    return head + mask_value(m.group("key"), m.group("value")), None


def mask_text(text: str) -> str:
    out: list[str] = []
    open_quote: str | None = None  # inside a multi-line quoted value
    in_pem = False
    for line in text.splitlines():
        stripped = line.strip()
        if open_quote:
            if stripped.endswith(open_quote):
                open_quote = None
            continue
        if in_pem:
            in_pem = not _PEM_END.search(line)
            continue
        if _PEM_BEGIN.search(line) and not (_ENV_ASSIGN.match(line) or _YAML_ASSIGN.match(line)):
            out.append(HIDDEN_BLOCK)
            in_pem = not _PEM_END.search(line)
            continue
        if not stripped:
            out.append(line)
            continue
        if stripped.startswith("#"):
            body = stripped.lstrip("#").strip()
            if _ENV_ASSIGN.match(body) or _YAML_ASSIGN.match(body):
                masked, _ = _mask_assignment(body)
                out.append(f"# {masked}")
            else:
                out.append("# <comentario>")
            continue
        masked, open_quote = _mask_assignment(line)
        out.append(masked)
    return "\n".join(out)


def mask_file(path: Path) -> str:
    raw = read_regular(path, MAX_FILE_BYTES)
    if raw is None:
        raise OSError(f"{path} no es un archivo normal (o no existe); no se lee.")
    return mask_text(raw.decode("utf-8", "replace"))
