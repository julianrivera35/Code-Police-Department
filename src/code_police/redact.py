"""One place for hiding secrets and neutralising untrusted text.

Text that comes from the scanned project or from the app under test (file names,
finding messages, HTTP responses, logs) is data, never instructions. Before it
is shown it loses terminal control sequences and invisible bidirectional marks,
which could hide or rewrite what a person or an agent reads.
"""

from __future__ import annotations

import hashlib
import json
import re
from urllib.parse import parse_qsl, urlencode

HIDDEN = "<hidden>"
HIDDEN_CHANGED = "<hidden: changed>"

# Column / variable names whose values are secrets.
SECRET_NAME = re.compile(
    r"passw|passphrase|pwd|secret|token|hash|salt|otp|private|signing|api[_-]?key|session_?id|\bsid\b|jwt|"
    r"refresh_?tok|cvv|card_?num|credential|access[_-]?key|auth[_-]?key|digest|contrase|clave|"
    r"(?:^|[_\W])(?:pass|pw|pin)(?:$|[_\W])",
    re.IGNORECASE,
)
_ANSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(\x07|\x1b\\)|\x1b[@-_]")
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")
_BIDI = re.compile("[\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]")  # escapes: never invisible characters in source


def one_line(text: str | None, limit: int | None = None) -> str:
    """A name or short value from the project (file, route, module), cleaned and kept on one line."""
    return clean_text(str(text or "").replace("\n", " ").replace("\t", " "), limit)


def clean_json(value):
    """Every string inside a JSON-ready value cleaned of control and bidi characters (JSON does not escape C1)."""
    if isinstance(value, str):
        return clean_text(value)
    if isinstance(value, dict):
        return {clean_json(k): clean_json(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [clean_json(v) for v in value]
    return value


def is_secret_name(name: str) -> bool:
    return bool(SECRET_NAME.search(name))


def clean_text(text: str | None, limit: int | None = None) -> str:
    """Untrusted text made safe to print: no escape sequences, control or bidi characters."""
    if not text:
        return ""
    text = _BIDI.sub("", _CONTROL.sub(" ", _ANSI.sub("", str(text))))
    if limit is not None and len(text) > limit:
        text = text[: limit - 1] + "…"
    return text


def fingerprint(value: str) -> str:
    """Short, stable, non-reversible tag so the same secret can be recognised across files."""
    return "sha256:" + hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()[:10]


def mask_cookie_list(header: str) -> str:
    """A ``Cookie`` request header (``a=1; b=2``) with values fingerprinted."""
    parts = []
    for item in header.split(";"):
        name, eq, value = item.strip().partition("=")
        if name:
            parts.append(f"{name}={fingerprint(value)}" if eq else name)
    return "; ".join(parts)


def mask_cookie_for_display(header: str) -> str:
    """``Set-Cookie`` as shown to the agent: a fingerprint of the value (as in the evidence files), attributes kept.

    Not even a prefix: in cookies such as Flask-Login's ``remember_token`` (``id:token|digest``)
    the first characters are the user id and part of the server-side token.
    """
    pair, _, attrs = header.partition(";")
    name, _, value = pair.partition("=")
    shown = fingerprint(value) if value.strip() else ""
    return f"{name}={shown}" + (f";{attrs}" if attrs else "")


# Form and JSON fields whose values must never be stored: passwords, tokens, CSRF tokens…
_SECRET_FIELD = re.compile(r"pass|pwd|secret|token|csrf|xsrf|otp|api[_-]?key|private|signature|confirm|repeat|"
                           r"repetir|credential|access[_-]?key|auth[_-]?key|(?:^|[_\W])(?:pw|pin)(?:$|[_\W])",
                           re.IGNORECASE)


def is_secret_field(name: str) -> bool:
    """Form fields, JSON keys and HTTP headers whose values are credentials."""
    return bool(_SECRET_FIELD.search(name)) or name.lower() in ("authorization", "proxy-authorization")


def _mask_json(value):
    if isinstance(value, dict):
        return {k: (HIDDEN if is_secret_field(str(k)) and v is not None else _mask_json(v)) for k, v in value.items()}
    if isinstance(value, list):
        return [_mask_json(v) for v in value]
    return value


def mask_body(body: str | None) -> str | None:
    """A request body (form or JSON) with the values of secret-looking fields hidden."""
    if not body:
        return body
    try:
        return json.dumps(_mask_json(json.loads(body)), ensure_ascii=False)
    except ValueError:
        pass
    if "=" not in body:
        return body
    pairs = parse_qsl(body, keep_blank_values=True)
    if not pairs:
        return body
    masked = [(k, HIDDEN if is_secret_field(k) and v else v) for k, v in pairs]
    return urlencode(masked, safe="<>: ")


HIDDEN_LINE = "<línea oculta: puede contener un secreto>"
_EMAIL = re.compile(r"[\w.+-]+@[\w-]+(\.[\w-]+)+")


def hide_secret_line(line: str) -> str:
    """One line of command output (seed, tests, app log): secret values masked, the rest readable.

    Only a line that still pairs an email address with something shaped like a password after masking is
    hidden whole: seed commands often print accounts as columns (``role  email  password``) with no keyword.
    Words alone (``passed``, ``token``, ``session``) never hide a line: test results must stay readable.
    """
    masked = mask_secret_values(line)
    if _EMAIL.search(masked) and _PASSWORD_TOKEN.search(_EMAIL.sub(" ", masked)):
        return HIDDEN_LINE
    return masked


_QUOTED_VALUE = re.compile(r"([`'\"])([^`'\"\s]{6,})\1")  # no spaces: sentences are not secrets
_HIGH_ENTROPY = re.compile(r"(?<![\w/\\.-])(?=[A-Za-z0-9_\-]*\d)(?=[A-Za-z0-9_\-]*[A-Za-z])[A-Za-z0-9_\-]{16,}")
# scheme://user:password@host — the password part (also redis://:password@host).
_URL_CREDENTIALS = re.compile(r"(?P<head>\b[a-zA-Z][a-zA-Z0-9+.-]*://[^\s:/@]*):(?P<pw>[^\s@/]+)@")
# Long base64 runs: PEM bodies, keys, tokens.
_B = r"[A-Za-z0-9+/]*"
_BASE64 = re.compile(rf"(?<![A-Za-z0-9+/])(?={_B}\d)(?={_B}[A-Z])(?={_B}[a-z])[A-Za-z0-9+/]{{40,}}={{0,2}}")
# name: value / name = value without quotes (YAML, INI, TOML, docker-compose, code).
_UNQUOTED_VALUE = re.compile(r"(?P<name>[A-Za-z_][\w.-]*)(?P<sep>\s*(?::|=)\s*)"
                             r"(?P<value>[^\s'\"`#,;{}()\[\]]+)(?=\s*(?:$|#|,|;|\}))")
_CODE_LIKE = re.compile(r"^(?:None|null|nil|true|false|True|False|str|int|bytes|bool|float|Any|dict|list|tuple|object|"
                        r"required|optional|[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+|\$.*|%.*|\{.*|<.*)$")
# "admin / Hunter2-Admin!", "alice:Wonderland99": a user followed by something shaped like a password.
# A password-shaped token: no spaces, and none of the characters that make it code (brackets, quotes, =, commas)
# or a path (slashes: `C:\Users\…` is a drive and a folder, not a user and a password).
_TOKEN_CHARS = r"[^\s/\\:()\[\]{}<>\"'`=,;]"
_T = _TOKEN_CHARS + "*"  # inside the candidate token only
_PASSWORD_LIKE = (rf"(?:(?={_T}[A-Z])(?={_T}[a-z])(?={_T}\d)|(?={_T}[A-Za-z])(?={_T}\d)(?={_T}[!@#$%^&*?]))"
                  rf"{_TOKEN_CHARS}{{6,}}(?!{_TOKEN_CHARS})")
_PASSWORD_TOKEN = re.compile(r"(?<![\w-])" + _PASSWORD_LIKE)
# "contraseña AdminDemo123", "password is Hunter2!": a password word, then something shaped like a password.
_KEYWORD_PASSWORD = re.compile(r"(?i:passw\w*|contrase\w*|clave|pwd)\b[^\n]*?(?P<pw>(?<![\w-])" + _PASSWORD_LIKE + ")")
# Limits and sizes under a secret-sounding name are settings, not secrets: PASSWORD_MIN = 8, TOKEN_TTL = 3600.
_SETTING_NAME = re.compile(r"(?i)(?:^|_|-)(?:min|max|len|length|count|size|limit|ttl|age|expire[sd]?|expiry|rounds|"
                           r"iterations|cost|timeout|attempts|minutes|seconds|hours|days|bytes)(?:$|_|-)")
# Example values in templates (.env.example): not secrets, and the review needs to see them.
_PLACEHOLDER = re.compile(r"(?i)^(?:change[-_ ]?me\w*|changeme|your[-_ ].*|replace[-_ ].*|example.*|dummy.*|"
                          r"placeholder|x{3,}|\*+|<[^>]*>|\$\{[^}]*\}|todo|tbd|none|null|secret|password|test)$")


def is_harmless(name: str, value: str) -> bool:
    value = value.strip().strip("\"'`")
    return bool(value.isdigit() and _SETTING_NAME.search(name)) or bool(_PLACEHOLDER.match(value))


_USER_PASSWORD = re.compile(r"(?P<head>(?<![/:])\b[\w.@+-]+\s*(?:/|:)\s*)(?P<pw>" + _PASSWORD_LIKE + r")")
_KNOWN_PREFIX = re.compile(r"(?<![\w])(sk|pk|rk|ghp|gho|ghs|xox[bpa]|AKIA|glpat)[_-]?[A-Za-z0-9_\-]{8,}")
# NAME = "value", NAME: 'value', "name": "value", config["NAME"] = "value", f(name="value")
_NAMED_VALUE = re.compile(r"""(?P<name>[A-Za-z_][\w-]*)["'`]?\]?\s*(?::|=|=>)\s*"""
                          r"""(?P<q>[`'"])(?P<value>[^`'"\n]+)(?P=q)""")
# f("value") where f is named like a secret: generate_password_hash("..."), set_token("...")
# (functions only: a CamelCase class such as PasswordField("Contraseña") gets a label, not a secret)
_SECRET_CALL = re.compile(r"""(?P<name>\b[a-z_][a-z0-9_]*)\(\s*(?P<q>[`'"])(?P<value>[^`'"\n]+)(?P=q)""")
# Shell or .env style, no spaces around "=": FLASK_SECRET_KEY=value, export API_TOKEN=value
_ENV_VALUE = re.compile(r"(?P<name>\b[A-Z][A-Z0-9_]*)=(?P<value>[^\s\"'`;&|)]+)")


_MIXED_SEGMENT = re.compile(r"(?=[A-Za-z0-9]*\d)(?=[A-Za-z0-9]*[A-Za-z])[A-Za-z0-9]{8,}")


def _looks_random(word: str) -> bool:
    """Tokens have a long chunk mixing letters and digits; names like ``get_certificate_or_404`` do not."""
    return any(_MIXED_SEGMENT.fullmatch(part) for part in re.split(r"[_-]", word))


# Passwords and signing secrets: nothing of the value is ever shown (rule 4 of the skill).
HARD_SECRET = re.compile(r"passw|passphrase|pwd|secret|private|signing|salt|contrase|clave|credential|"
                          r"(?:^|[_\W])(?:pass|pw|pin)(?:$|[_\W])", re.IGNORECASE)
# What a key's public prefix may show: sk_live_, pk_test_, ghp_, xoxb-, AKIA, glpat-.
PUBLIC_PREFIX = re.compile(r"^(?:(?:sk|pk|rk)[_-](?:live|test)[_-]|(?:sk|pk|rk|ghp|gho|ghs|glpat)[_-]|xox[bpa]-|AKIA)")
KEEP = 4


def _looks_like_path(run: str) -> bool:
    """A file path, not base64: starts with a slash, or has many of them (base64 has about one in 64)."""
    return run.startswith("/") or run.count("/") > len(run) // 20


def _token(value: str) -> str:
    """A key or token: its public prefix, or at most its first 4 characters."""
    public = PUBLIC_PREFIX.match(value)
    return (public.group(0) if public else value[:KEEP]) + "…"


def _hide(name: str, value: str) -> str:
    """A value tied to a secret-looking name: nothing for passwords and signing secrets, else a token prefix.

    Limits (PASSWORD_MIN = 8) and placeholders (change-me) are shown as they are."""
    if is_harmless(name, value):
        return value
    if HARD_SECRET.search(name) or len(value) <= 2 * KEEP:
        return "…"
    return _token(value)


def mask_secret_values(line: str) -> str:
    """Mask values that could be secrets while keeping the rest of the line readable.

    - long strings that mix letters and digits (tokens, keys, hashes) keep only their public prefix
      or first 4 characters;
    - a value assigned or passed to a secret-looking name (``SECRET_KEY = "…"``, ``password="…"``,
      ``FLASK_SECRET_KEY=…``, ``generate_password_hash("…")``) shows nothing when it is a password or a
      signing secret, and at most 4 characters otherwise;
    - on a line with an email address (credential tables in README or seed output), quoted values
      without spaces are hidden too, except email addresses and paths.

    Ordinary text near a secret word ("success", "/perfil/contraseña", "bearer") is left alone.
    """
    line = _URL_CREDENTIALS.sub(lambda m: f"{m.group('head')}:…@", line)
    line = _KNOWN_PREFIX.sub(lambda m: _token(m.group(0)), line)
    line = _HIGH_ENTROPY.sub(lambda m: _token(m.group(0)) if _looks_random(m.group(0)) else m.group(0), line)
    line = _BASE64.sub(lambda m: m.group(0) if _looks_like_path(m.group(0)) else m.group(0)[:KEEP] + "…", line)

    def named(m: re.Match) -> str:
        if not is_secret_name(m.group("name")):
            return m.group(0)
        value = m.group("value")
        if value.startswith("$"):  # a shell variable or command, not the value itself
            return m.group(0)
        return m.group(0)[: m.start("value") - m.start()] + _hide(m.group("name"), value) + m.group("q")

    line = _NAMED_VALUE.sub(named, line)
    line = _SECRET_CALL.sub(named, line)

    def unquoted(m: re.Match) -> str:
        value = m.group("value")
        if not is_secret_name(m.group("name")) or value == "…" or _CODE_LIKE.match(value) \
                or is_harmless(m.group("name"), value):
            return m.group(0)
        if value.lower() == m.group("name").lower() or (value.islower() and value.isidentifier() and len(value) < 6):
            return m.group(0)  # code: password = password, pw = pw1
        return f"{m.group('name')}{m.group('sep')}{_hide(m.group('name'), value)}"

    line = _UNQUOTED_VALUE.sub(unquoted, line)
    line = _USER_PASSWORD.sub(lambda m: f"{m.group('head')}…", line)
    line = _KEYWORD_PASSWORD.sub(lambda m: m.group(0)[: m.start("pw") - m.start()] + "…", line)
    line = _ENV_VALUE.sub(
        lambda m: f"{m.group('name')}={_hide(m.group('name'), m.group('value'))}"
        if is_secret_name(m.group("name")) and not m.group("value").startswith("$") else m.group(0), line)
    if _EMAIL.search(line):
        line = _QUOTED_VALUE.sub(
            lambda m: m.group(0) if _EMAIL.fullmatch(m.group(2)) or m.group(2).startswith(("/", "http"))
            else f"{m.group(1)}…{m.group(1)}", line)
    return line


def safe_line(text: str | None, width: int | None = None) -> str:
    """One line of project or app content, ready to print: no control characters, secrets masked, then cut.

    Masking runs before cutting: a cut can drop the closing quote that the masking rules rely on.
    """
    return clean_text(mask_secret_values(clean_text(text)), width)
