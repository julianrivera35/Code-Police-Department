"""Supabase projects: the usual mistakes, read from the files (fast mode, static).

React + Supabase is the most common stack of apps built with AI agents, and its
security lives in the database: Row Level Security (RLS), the grants of the
``anon`` and ``authenticated`` roles, functions reachable through RPC, storage
buckets, edge functions and which key the frontend holds. This module reads the
SQL (``supabase/migrations/*.sql`` first, then any other ``.sql`` file), the
CLI's ``supabase/config.toml`` (``config.jsonc`` from CLI 3), the edge functions and the frontend source, and lists
each place worth reading with its file and line, by checklist id (SB1-SB11).

A line means "look here", never "this is a problem": the agent confirms it by
reading the code. Nothing runs against Supabase, and keys are never printed (a
JWT is decoded only to tell a ``service_role`` key from an ``anon`` one).
Testing the policies against a local Supabase (``supabase_local``) builds on
the same model of tables, policies and functions (:class:`SqlModel`).

The SQL reading is pragmatic, not a parser: statements are split on ``;``
outside quotes, dollar-quoted bodies and comments, and recognised with regular
expressions that follow the styles of the Supabase CLI, ``pg_dump`` and agents.
"""

from __future__ import annotations

import base64
import json
import re
from bisect import bisect_right
from dataclasses import dataclass, field
from pathlib import Path

from code_police import supabase_config
from code_police.paths import SKIP_DIRS, iter_files, read_regular
from code_police.redact import one_line, safe_line

MAX_FILES = 20000
MAX_SQL_FILES = 400
MAX_SQL_BYTES = 2_000_000
MAX_FILE_BYTES = 500_000
MAX_ISSUES = 300
NAME_WIDTH = 80
# Tests (pgTAP in supabase/tests too), fixtures and examples are not the app's own schema or code.
EXCLUDED_DIRS = SKIP_DIRS | {"tests", "test", "__tests__", "e2e", "cypress", "fixtures", "docs", "examples"}
API_ROLES = frozenset({"anon", "authenticated"})
IDS = tuple(f"SB{n}" for n in range(1, 12))
TITLES = {
    "SB1": "Tablas sin RLS",
    "SB2": "Políticas que dejan pasar todo",
    "SB3": "SECURITY DEFINER sin search_path fijo",
    "SB4": "SECURITY DEFINER que anon puede llamar por RPC",
    "SB5": "Vistas que se saltan RLS",
    "SB6": "Buckets públicos",
    "SB7": "Funciones edge sin verificar el JWT",
    "SB8": "Funciones edge con CORS abierto (*)",
    "SB9": "Llave service_role fuera del servidor",
    "SB10": "Políticas que deciden con user_metadata (el usuario lo edita)",
    "SB11": "Columnas de privilegio que el usuario cambia en su propia fila",
}
NOTE = ("Avisos leídos de los archivos (nada se ejecuta contra Supabase): cada uno es un lugar para leer, no un "
        "hallazgo. Confírmalo con `code-police show ARCHIVO:LÍNEA`; la gravedad sale de severity.md (SB1-SB11).")


@dataclass(frozen=True)
class Issue:
    id: str  # checklist id, SB1..SB11
    file: str
    line: int
    text: str  # Spanish, one line, project names already made safe
    rank: int = 3  # 0 first; only the order: the severity comes from severity.md
    target: str = ""  # the table, view, function or bucket, schema-qualified: links the local tests to it

    def to_dict(self) -> dict:
        data = {"id": self.id, "file": self.file, "line": self.line, "text": self.text}
        return {**data, "target": self.target} if self.target else data


@dataclass(frozen=True)
class Statement:
    file: str
    line: int
    text: str  # comments dropped, dollar-quoted bodies replaced by $$
    body: str = ""  # those dollar-quoted bodies (a function's code), for checks that need what it reads


# ---------------------------------------------------------------- SQL splitting

_SPECIAL = re.compile(r"--|/\*|(?<![\w$])[Ee]'|'|\"|(?<![\w$])\$(?:[A-Za-z_][A-Za-z0-9_]*)?\$|;")
_ESCAPE_STRING = re.compile(r"(?:[^'\\]|\\.|'')*'", re.S)
_COMMENT_TOKEN = re.compile(r"/\*|\*/")


def _quote_end(text: str, pos: int, quote: str) -> int:
    """Offset just after the quote that closes a string or quoted name opened before ``pos`` (doubled = escaped)."""
    while True:
        end = text.find(quote, pos)
        if end < 0:
            return len(text)
        if text.startswith(quote, end + 1):
            pos = end + 2
            continue
        return end + 1


def _comment_end(text: str, pos: int) -> int:
    depth = 1  # block comments nest in Postgres
    for m in _COMMENT_TOKEN.finditer(text, pos):
        depth += 1 if m.group() == "/*" else -1
        if depth == 0:
            return m.end()
    return len(text)


def split_sql(sql: str) -> list[tuple[int, str, list[tuple[int, str]]]]:
    """The statements of a SQL script: ``(offset, text, bodies)``.

    ``text`` has comments replaced by a space and dollar-quoted bodies by ``$$``; ``bodies`` keeps those
    bodies with their offsets, so ``DO`` blocks can be read too. Strings and quoted names are kept whole.
    """
    statements: list[tuple[int, str, list[tuple[int, str]]]] = []
    parts: list[str] = []
    bodies: list[tuple[int, str]] = []
    start = -1
    pos, n = 0, len(sql)
    while pos < n:
        m = _SPECIAL.search(sql, pos)
        plain_end = m.start() if m else n
        chunk = sql[pos:plain_end]
        if start < 0 and chunk.strip():
            start = pos + len(chunk) - len(chunk.lstrip())
        parts.append(chunk)
        if not m:
            break
        token = m.group()
        if token == "--":
            newline = sql.find("\n", m.end())
            pos = n if newline < 0 else newline
            parts.append(" ")
            continue
        if token == "/*":
            pos = _comment_end(sql, m.end())
            parts.append(" ")
            continue
        if token == ";":
            if start >= 0:
                statements.append((start, "".join(parts).strip(), bodies))
            parts, bodies, start = [], [], -1
            pos = m.end()
            continue
        if start < 0:
            start = m.start()
        if token in ("'", '"'):
            end = _quote_end(sql, m.end(), token)
        elif token[0] in "Ee":
            escaped = _ESCAPE_STRING.match(sql, m.end())
            end = escaped.end() if escaped else n
        else:  # $tag$ … $tag$
            close = sql.find(token, m.end())
            bodies.append((m.end(), sql[m.end(): n if close < 0 else close]))
            parts.append(" $$ ")
            pos = n if close < 0 else close + len(token)
            continue
        parts.append(sql[m.start():end])
        pos = end
    if start >= 0:
        statements.append((start, "".join(parts).strip(), bodies))
    return statements


_DO_BLOCK = re.compile(r"do\s+(?:language\s+\w+\s+)?\$\$", re.I)
# Inside a DO block, statements start after PL/pgSQL words: begin, then, if … then.
_PLPGSQL_LEAD = re.compile(r"(?:(?:begin|then|else|loop|declare)\b\s*|(?:if|elsif)\b.*?\bthen\b\s*|"
                           r"end\s+(?:if|loop)\b\s*)+", re.I | re.S)
_DYNAMIC_RLS = re.compile(r"(?:\bexecute\b|\bformat\s*\().*enable\s+row\s+level\s+security", re.I | re.S)


def statements(rel: str, sql: str, dynamic: list[str] | None = None) -> list[Statement]:
    """The statements of one file with their line numbers, including those inside ``DO`` blocks.

    Dynamic SQL that enables RLS (``EXECUTE format('alter table %I enable row level security' …)``) cannot be
    followed: where it is, ``file:line`` goes to ``dynamic``.
    """
    newlines = [m.start() for m in re.finditer("\n", sql)]
    found: list[Statement] = []

    def add(base: int, text: str, nested: bool) -> None:
        for offset, stmt, bodies in split_sql(text):
            line = bisect_right(newlines, base + offset) + 1
            if nested:
                stmt = _PLPGSQL_LEAD.sub("", stmt, count=1)
            found.append(Statement(rel, line, stmt, "\n".join(body for _, body in bodies)))
            for body_offset, body in bodies:
                if dynamic is not None and _DYNAMIC_RLS.search(body):
                    dynamic.append(f"{rel}:{bisect_right(newlines, base + body_offset) + 1}")
            if _DO_BLOCK.match(stmt):
                for body_offset, body in bodies:
                    add(base + body_offset, body, True)

    add(0, sql, False)
    return found


# ---------------------------------------------------------------- names

_ID = r'(?:"(?:[^"]|"")+"|[A-Za-z_][\w$]*)'
_QN = rf"{_ID}(?:\s*\.\s*{_ID})?"
_ID_PART = re.compile(r'"((?:[^"]|"")+)"|([A-Za-z_][\w$]*)')
_F = re.I | re.S


def ident(text: str) -> str:
    """One SQL name as Postgres stores it: quoted names keep their case, the others are folded to lower case."""
    m = _ID_PART.search(text.strip())
    if not m:
        return text.strip().lower()
    return m.group(1).replace('""', '"') if m.group(1) is not None else m.group(2).lower()


def qname(text: str) -> tuple[str, str]:
    """``(schema, name)`` of a possibly qualified name; without a schema, ``public`` (the default search_path)."""
    parts = [q.replace('""', '"') if q else w.lower() for q, w in _ID_PART.findall(text)]
    if not parts:
        return ("public", "")
    return ("public", parts[0]) if len(parts) == 1 else (parts[-2], parts[-1])


def _strip_parens(text: str) -> str:
    out, depth = [], 0
    for ch in text:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth = max(0, depth - 1)
        elif depth == 0:
            out.append(ch)
    return "".join(out)


def _names(text: str) -> list[tuple[str, str]]:
    """``a, public.b, "C"(int)`` -> qualified names; argument lists are ignored."""
    return [qname(part) for part in _strip_parens(text).split(",") if part.strip()]


def _roles(text: str) -> frozenset[str]:
    roles = set()
    for part in text.split(","):
        part = re.sub(r"^\s*group\s+", "", part, flags=re.I)
        if part.strip():
            roles.add(ident(part))
    return frozenset(roles)


def balanced(text: str, start: int) -> tuple[str, int]:
    """The inside of the parenthesis that opens at ``start`` and the offset after it (strings respected)."""
    depth, i, n = 0, start, len(text)
    while i < n:
        ch = text[i]
        if ch in "'\"":
            i = _quote_end(text, i + 1, ch)
            continue
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return text[start + 1:i], i + 1
        i += 1
    return text[start + 1:], n


def _split_top(text: str) -> list[str]:
    """Split on commas outside parentheses and strings."""
    items, depth, last, i = [], 0, 0, 0
    while i < len(text):
        ch = text[i]
        if ch in "'\"":
            i = _quote_end(text, i + 1, ch)
            continue
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        elif ch == "," and depth == 0:
            items.append(text[last:i].strip())
            last = i + 1
        i += 1
    items.append(text[last:].strip())
    return items


def _tuples(text: str) -> list[list[str]]:
    """The value lists of ``VALUES (…), (…)``."""
    rows, i = [], 0
    while True:
        while i < len(text) and text[i] in " \t\r\n,":
            i += 1
        if i >= len(text) or text[i] != "(":
            return rows
        inner, i = balanced(text, i)
        rows.append(_split_top(inner))


def _literal(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] == "'":
        return value[1:-1].replace("''", "'")
    return value


def _is_true(value: str) -> bool:
    return _literal(value.split("::")[0]).lower() in ("true", "t", "on", "yes", "1")


# ---------------------------------------------------------------- the model

@dataclass
class Relation:
    """A table or view as the migrations leave it."""
    file: str
    line: int
    kind: str  # table, view or matview
    rls: bool = False
    disabled_at: str = ""  # file:line of a later DISABLE ROW LEVEL SECURITY
    invoker: bool = False  # views: security_invoker
    revoked: set[str] = field(default_factory=set)  # API roles whose privileges were revoked
    columns: list[str] = field(default_factory=list)
    update_columns: set[str] | None = None  # what `authenticated` may UPDATE; None: every column


@dataclass
class Function:
    file: str
    line: int
    kind: str  # function or procedure
    definer: bool = False
    search_path: bool = False
    trigger: bool = False
    revoked: set[str] = field(default_factory=set)
    metadata: bool = False  # its body reads user_metadata, which the user can edit


@dataclass
class Policy:
    file: str
    line: int
    table: tuple[str, str]
    name: str
    command: str = "all"
    roles: frozenset[str] = frozenset()  # empty: no TO clause, so PUBLIC (every role, anon included)
    using: str | None = None
    check: str | None = None
    restrictive: bool = False


@dataclass
class Bucket:
    file: str
    line: int
    public: bool


_CREATE_TABLE = re.compile(rf"create\s+(?:(?:global|local)\s+)?(?:(?P<temp>temp|temporary)\s+|unlogged\s+)?"
                           rf"table\s+(?:if\s+not\s+exists\s+)?(?P<name>{_QN})", _F)
_ALTER_TABLE = re.compile(rf"alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?(?P<name>{_QN})\s*\*?(?P<rest>.*)", _F)
_ENABLE_RLS = re.compile(r"\benable\s+row\s+level\s+security\b", re.I)
_DISABLE_RLS = re.compile(r"\bdisable\s+row\s+level\s+security\b", re.I)
_RENAME = re.compile(rf"\s*rename\s+to\s+(?P<new>{_ID})", _F)
_DROP = re.compile(r"drop\s+(?P<kind>table|view|materialized\s+view|function|procedure|routine|policy)\s+"
                   r"(?:if\s+exists\s+)?(?P<rest>.*)", _F)
_POLICY_TARGET = re.compile(rf"(?P<policy>{_ID})\s+on\s+(?P<table>{_QN})", _F)
_POLICY = re.compile(rf"(?P<verb>create|alter)\s+policy\s+(?P<policy>{_ID})\s+on\s+(?P<table>{_QN})(?P<rest>.*)", _F)
_USING = re.compile(r"\busing\s*\(", re.I)
_WITH_CHECK = re.compile(r"\bwith\s+check\s*\(", re.I)
_FOR = re.compile(r"\bfor\s+(all|select|insert|update|delete)\b", re.I)
_TO = re.compile(r"\bto\s+(.+)$", re.I | re.S)
_RESTRICTIVE = re.compile(r"\bas\s+restrictive\b", re.I)
_CREATE_FUNCTION = re.compile(rf"create\s+(?:or\s+replace\s+)?(?P<kind>function|procedure)\s+(?P<name>{_QN})\s*\(",
                              _F)
_ALTER_FUNCTION = re.compile(rf"alter\s+(?:function|procedure|routine)\s+(?P<name>{_QN})\s*", _F)
_RETURNS_TRIGGER = re.compile(r'\s*returns\s+"?(?:event_)?trigger"?(?!\w)', re.I)
_DEFINER = re.compile(r"\bsecurity\s+definer\b", re.I)
_INVOKER_FN = re.compile(r"\bsecurity\s+invoker\b", re.I)
_SEARCH_PATH = re.compile(r'\bset\s+"?search_path"?\s*(?:=|\bto\b|\bfrom\s+current\b)', re.I)
_RESET_SEARCH_PATH = re.compile(r'\breset\s+(?:"?search_path"?|all)\b', re.I)
_CREATE_VIEW = re.compile(rf"create\s+(?:or\s+replace\s+)?(?:(?P<temp>temp|temporary)\s+)?(?:recursive\s+)?"
                          rf"(?P<mat>materialized\s+)?view\s+(?:if\s+not\s+exists\s+)?(?P<name>{_QN})(?P<rest>.*)", _F)
_ALTER_VIEW = re.compile(rf"alter\s+(?:materialized\s+)?view\s+(?:if\s+exists\s+)?(?P<name>{_QN})(?P<rest>.*)", _F)
_VIEW_HEAD = re.compile(r"\bas\b", re.I)
_SECURITY_INVOKER = re.compile(r"\"?security_invoker\"?\s*(?:=\s*['\"]?(?P<value>\w+)['\"]?)?", re.I)
_SET_OPTIONS = re.compile(r"\bset\s*\((?P<opts>[^)]*)\)", re.I)
_RESET_INVOKER = re.compile(r"\breset\s*\([^)]*security_invoker", re.I)
_PRIVILEGE = re.compile(r"(?P<verb>grant|revoke)\s+(?:grant\s+option\s+for\s+)?(?P<privs>.+?)\s+on\s+(?P<target>.+?)"
                        r"\s+(?:to|from)\s+(?P<roles>.+?)\s*(?:\bwith\s+grant\s+option|\bgranted\s+by\s+.*|\bcascade|"
                        r"\brestrict)?\s*$", _F)
_DEFAULT_PRIVILEGE = re.compile(r"alter\s+default\s+privileges\s+(?:for\s+(?:role|user)\s+.+?\s+)?"
                                r"(?:in\s+schema\s+(?P<schemas>.+?)\s+)?(?P<verb>grant|revoke)\s+"
                                r"(?:grant\s+option\s+for\s+)?(?P<privs>.+?)\s+on\s+(?P<objs>tables|functions|routines)"
                                r"\s+(?:to|from)\s+(?P<roles>.+?)\s*(?:\bwith\s+grant\s+option|\bcascade|\brestrict)?"
                                r"\s*$", _F)
_ALL_IN_SCHEMA = re.compile(r"all\s+(?P<kind>tables|functions|procedures|routines|sequences)\s+in\s+schema\s+"
                            r"(?P<schemas>.*)", _F)
_TARGET = re.compile(r"(?:(?P<kind>table|function|procedure|routine|sequence|schema|database|type|domain|language|"
                     r"tablespace|foreign\s+data\s+wrapper|foreign\s+server|large\s+object|parameter)\s+)?"
                     r"(?P<names>.*)", _F)
_INSERT_BUCKET = re.compile(r"insert\s+into\s+\"?storage\"?\s*\.\s*\"?buckets\"?\s*\((?P<cols>[^)]*)\)\s*values\s*"
                            r"(?P<rest>.*)", _F)
_UPDATE_BUCKET = re.compile(r"update\s+\"?storage\"?\s*\.\s*\"?buckets\"?\s+set\s+(?P<sets>.*?)"
                            r"(?:\s+where\s+(?P<where>.*))?$", _F)
_PUBLIC_SET = re.compile(r"\bpublic\s*=\s*('?\w+'?)", re.I)


@dataclass
class SqlModel:
    """Tables, views, functions, policies and buckets as the SQL files leave them, applied in order."""
    relations: dict[tuple[str, str], Relation] = field(default_factory=dict)
    functions: dict[tuple[str, str], Function] = field(default_factory=dict)
    policies: dict[tuple[str, str, str], Policy] = field(default_factory=dict)
    buckets: dict[str, Bucket] = field(default_factory=dict)
    default_revoked: dict[tuple[str, str], set[str]] = field(default_factory=dict)
    pending_rls: dict[tuple[str, str], tuple[bool, str]] = field(default_factory=dict)  # ALTER before CREATE
    dynamic_rls: list[str] = field(default_factory=list)

    def apply(self, st: Statement) -> None:
        for pattern, handle in _HANDLERS:
            m = pattern.match(st.text)
            if m:
                handle(self, st, m)
                return

    def read(self, rel: str, sql: str) -> None:
        for st in statements(rel, sql, self.dynamic_rls):
            self.apply(st)

    def _defaults(self, kind: str, schema: str) -> set[str]:
        return set(self.default_revoked.get((kind, schema), set())) | self.default_revoked.get((kind, "*"), set())

    def _create_table(self, st: Statement, m: re.Match) -> None:
        if m["temp"]:
            return
        key = qname(m["name"])
        if key in self.relations and self.relations[key].kind == "table":
            return  # CREATE TABLE IF NOT EXISTS again (a schema file after the migrations): keep its state
        rel = Relation(st.file, st.line, "table", revoked=self._defaults("tables", key[0]),
                       columns=_columns(st.text[m.end():]))
        if key in self.pending_rls:
            rel.rls, rel.disabled_at = self.pending_rls.pop(key)
        self.relations[key] = rel

    def _alter_table(self, st: Statement, m: re.Match) -> None:
        key, rest = qname(m["name"]), m["rest"]
        rel = self.relations.get(key)
        if _ENABLE_RLS.search(rest) or _DISABLE_RLS.search(rest):
            enabled = bool(_ENABLE_RLS.search(rest))
            state = (enabled, "" if enabled else f"{st.file}:{st.line}")
            if rel is None:
                self.pending_rls[key] = state
            else:
                rel.rls, rel.disabled_at = state
        if rel is not None:
            rel.columns += [ident(c) for c in _ADD_COLUMN.findall(rest) if ident(c) not in rel.columns]
        renamed = _RENAME.match(rest)
        if renamed and rel is not None:
            self._rename_relation(key, (key[0], ident(renamed["new"])))

    def _rename_relation(self, old: tuple[str, str], new: tuple[str, str]) -> None:
        self.relations[new] = self.relations.pop(old)
        for key in [k for k in self.policies if k[:2] == old]:
            policy = self.policies.pop(key)
            policy.table = new
            self.policies[(*new, key[2])] = policy

    def _drop(self, st: Statement, m: re.Match) -> None:
        kind, rest = m["kind"].lower().split()[0], m["rest"]
        if kind == "policy":
            target = _POLICY_TARGET.match(rest)
            if target:
                self.policies.pop((*qname(target["table"]), ident(target["policy"])), None)
            return
        rest = re.sub(r"\s+(?:cascade|restrict)\s*$", "", rest, flags=re.I)
        for key in _names(rest):
            if kind in ("function", "procedure", "routine"):
                self.functions.pop(key, None)
            else:
                self.relations.pop(key, None)
                for policy_key in [k for k in self.policies if k[:2] == key]:
                    del self.policies[policy_key]

    def _policy(self, st: Statement, m: re.Match) -> None:
        key = (*qname(m["table"]), ident(m["policy"]))
        rest = m["rest"]
        using_m, check_m = _USING.search(rest), _WITH_CHECK.search(rest)
        starts = [x.start() for x in (using_m, check_m) if x]
        head = rest[:min(starts)] if starts else rest
        using = check = None
        if using_m and (not check_m or using_m.start() < check_m.start()):
            using, after = balanced(rest, using_m.end() - 1)
            check_m = _WITH_CHECK.search(rest, after)
        if check_m:
            check, _ = balanced(rest, check_m.end() - 1)
        command, roles = _FOR.search(head), _TO.search(head)
        if m["verb"].lower() == "create":
            self.policies[key] = Policy(st.file, st.line, key[:2], key[2],
                                        command.group(1).lower() if command else "all",
                                        _roles(roles.group(1)) if roles else frozenset(), using, check,
                                        bool(_RESTRICTIVE.search(head)))
            return
        policy = self.policies.get(key)
        if policy is None:
            return
        renamed = _RENAME.match(rest)
        if renamed:
            policy.name = ident(renamed["new"])
            self.policies[(*key[:2], policy.name)] = self.policies.pop(key)
            return
        if roles:
            policy.roles = _roles(roles.group(1))
        if using is not None or check is not None:
            policy.using = using if using is not None else policy.using
            policy.check = check if check is not None else policy.check
            policy.file, policy.line = st.file, st.line

    def _create_function(self, st: Statement, m: re.Match) -> None:
        key = qname(m["name"])
        _, args_end = balanced(st.text, m.end() - 1)
        after = st.text[args_end:]
        old = self.functions.get(key)
        self.functions[key] = Function(st.file, st.line, m["kind"].lower(), definer=bool(_DEFINER.search(after)),
                                       search_path=bool(_SEARCH_PATH.search(after)),
                                       trigger=bool(_RETURNS_TRIGGER.match(after)),
                                       revoked=old.revoked if old else self._defaults("functions", key[0]),
                                       metadata=bool(_USER_METADATA.search(after) or _USER_METADATA.search(st.body)))

    def _alter_function(self, st: Statement, m: re.Match) -> None:
        key = qname(m["name"])
        function = self.functions.get(key)
        if function is None:
            return
        rest = st.text[m.end():]
        if rest.startswith("("):
            rest = rest[balanced(rest, 0)[1]:]
        if _SEARCH_PATH.search(rest):
            function.search_path = True
        if _RESET_SEARCH_PATH.search(rest):
            function.search_path = False
        if _DEFINER.search(rest):
            function.definer = True
        if _INVOKER_FN.search(rest):
            function.definer = False
        renamed = _RENAME.match(rest)
        if renamed:
            self.functions[(key[0], ident(renamed["new"]))] = self.functions.pop(key)

    def _create_view(self, st: Statement, m: re.Match) -> None:
        if m["temp"]:
            return
        key = qname(m["name"])
        head = _VIEW_HEAD.split(m["rest"], maxsplit=1)[0]
        old = self.relations.get(key)
        self.relations[key] = Relation(st.file, st.line, "matview" if m["mat"] else "view",
                                       invoker=_invoker_on(head),
                                       revoked=old.revoked if old else self._defaults("tables", key[0]))

    def _alter_view(self, st: Statement, m: re.Match) -> None:
        key, rest = qname(m["name"]), m["rest"]
        view = self.relations.get(key)
        if view is None:
            return
        options = _SET_OPTIONS.search(rest)
        if options and "security_invoker" in options["opts"].lower():
            view.invoker = _invoker_on(options["opts"])
        if _RESET_INVOKER.search(rest):
            view.invoker = False
        renamed = _RENAME.match(rest)
        if renamed:
            self._rename_relation(key, (key[0], ident(renamed["new"])))

    def _privilege(self, st: Statement, m: re.Match) -> None:
        grant = m["verb"].lower() == "grant"
        privs, roles, target = m["privs"].lower(), _roles(m["roles"]), m["target"]
        every = _ALL_IN_SCHEMA.match(target)
        if every:
            kind = every["kind"].lower()
            if kind == "sequences":
                return
            store = self.relations if kind == "tables" else self.functions
            schemas = {ident(s) for s in every["schemas"].split(",")}
            keys = [k for k in store if k[0] in schemas]
        else:
            parsed = _TARGET.match(target)
            kind = (parsed["kind"] or "table").lower()
            if kind not in ("table", "function", "procedure", "routine"):
                return
            store = self.relations if kind == "table" else self.functions
            keys = _names(parsed["names"])
        if grant and "public" in roles:
            roles = roles | API_ROLES  # every role is a member of PUBLIC
        for key in keys:
            obj = store.get(key)
            if obj is None:
                continue
            if grant:
                obj.revoked -= roles
            elif _revokes_access(privs, obj):
                obj.revoked |= roles
            if isinstance(obj, Relation) and roles & {"authenticated", "public"}:
                _update_privilege(obj, privs, grant)

    def _default_privilege(self, st: Statement, m: re.Match) -> None:
        kind = "tables" if m["objs"].lower() == "tables" else "functions"
        roles = _roles(m["roles"])
        schemas = {ident(s) for s in m["schemas"].split(",")} if m["schemas"] else {"*"}
        for schema in schemas:
            current = self.default_revoked.setdefault((kind, schema), set())
            if m["verb"].lower() == "grant":
                current -= roles
            else:
                current |= roles

    def _insert_bucket(self, st: Statement, m: re.Match) -> None:
        cols = [ident(c) for c in m["cols"].split(",")]
        if "public" not in cols:
            return
        public_at = cols.index("public")
        name_at = cols.index("id") if "id" in cols else cols.index("name") if "name" in cols else None
        for values in _tuples(m["rest"]):
            if len(values) <= public_at:
                continue
            name = _literal(values[name_at]) if name_at is not None and name_at < len(values) else "?"
            self.buckets[name] = Bucket(st.file, st.line, _is_true(values[public_at]))

    def _update_bucket(self, st: Statement, m: re.Match) -> None:
        public = _PUBLIC_SET.search(m["sets"])
        if not public:
            return
        names = re.findall(r"'((?:[^']|'')*)'", m["where"] or "") or list(self.buckets)
        for name in names:
            self.buckets[name.replace("''", "'")] = Bucket(st.file, st.line, _is_true(public.group(1)))


_CONSTRAINT_START = re.compile(r"(?:constraint|primary|foreign|unique|check|exclude|like)\b", re.I)
_ADD_COLUMN = re.compile(rf"\badd\s+(?:column\s+)?(?:if\s+not\s+exists\s+)?(?!constraint\b|primary\b|foreign\b|"
                         rf"unique\b|check\b|exclude\b)({_ID})", re.I)
_UPDATE_PRIV = re.compile(r"\b(all(?:\s+privileges)?|update)\b\s*(\(([^)]*)\))?", re.I)
_USER_METADATA = re.compile(r"user_metadata|raw_user_meta_data", re.I)


def _columns(after_name: str) -> list[str]:
    """Column names of a CREATE TABLE, from the text after the table name."""
    start = after_name.find("(")
    if start == -1:
        return []
    body, _ = balanced(after_name, start)
    names = []
    for item in _split_top(body):
        item = item.strip()
        if item and not _CONSTRAINT_START.match(item):
            found = _ID_PART.match(item)
            if found:
                names.append(found.group(1) or found.group(2))
    return names


def _update_privilege(rel: Relation, privs: str, grant: bool) -> None:
    """Follow which columns `authenticated` may UPDATE (column grants are how a profile's role gets protected)."""
    for m in _UPDATE_PRIV.finditer(privs):
        cols = {ident(c) for c in m.group(3).split(",")} if m.group(3) else None
        if grant:
            if cols is None:
                rel.update_columns = None
            elif rel.update_columns is not None:
                rel.update_columns |= cols
        elif cols is None:
            rel.update_columns = set()
        else:
            rel.update_columns = (set(rel.columns) if rel.update_columns is None else rel.update_columns) - cols


def _invoker_on(options: str) -> bool:
    m = _SECURITY_INVOKER.search(options)
    return bool(m) and (m["value"] is None or m["value"].lower() in ("true", "on", "yes", "1", "t"))


def _revokes_access(privs: str, obj: Relation | Function) -> bool:
    """A REVOKE that takes away what the API needs: everything on a table; SELECT is enough on a view."""
    if isinstance(obj, Function):
        return bool(re.search(r"\b(?:all|execute)\b", privs))
    return bool(re.search(r"\ball\b", privs)) or (obj.kind != "table" and "select" in privs)


_HANDLERS = (
    (_CREATE_TABLE, SqlModel._create_table),
    (_ALTER_TABLE, SqlModel._alter_table),
    (_DROP, SqlModel._drop),
    (_POLICY, SqlModel._policy),
    (_CREATE_FUNCTION, SqlModel._create_function),
    (_ALTER_FUNCTION, SqlModel._alter_function),
    (_CREATE_VIEW, SqlModel._create_view),
    (_ALTER_VIEW, SqlModel._alter_view),
    (_DEFAULT_PRIVILEGE, SqlModel._default_privilege),
    (_PRIVILEGE, SqlModel._privilege),
    (_INSERT_BUCKET, SqlModel._insert_bucket),
    (_UPDATE_BUCKET, SqlModel._update_bucket),
)


# ---------------------------------------------------------------- SQL findings

_ANY_SESSION = re.compile(r"\(?(?:select)?auth\.uid\(\)\)?isnotnull|"
                          r"\(?(?:select)?auth\.(?:role\(\)|jwt\(\)->>'role')\)?='authenticated'(?:::text)?")
_BUCKET_ONLY = re.compile(r"\(?bucket_id\)?='[^']*'(?:::text)?")
_TRUE_EXPR = ("true", "1=1", "'t'", "'true'", "true::boolean")


def open_expression(expr: str | None) -> str | None:
    """How a policy expression lets every row through, or None: ``true``, any session, only the bucket."""
    if expr is None:
        return None
    flat = re.sub(r"\s+", "", expr).lower().replace('"', "")
    while flat.startswith("(") and balanced(flat, 0)[1] == len(flat):
        flat = flat[1:-1]
    if flat in _TRUE_EXPR:
        return "true"
    if _ANY_SESSION.fullmatch(flat):
        return "cualquier sesión"
    if _BUCKET_ONLY.fullmatch(flat):
        return "solo el bucket"
    return None


def _show(name: str) -> str:
    return safe_line(name, NAME_WIDTH)


def _qualified(key: tuple[str, str]) -> str:
    return _show(f"{key[0]}.{key[1]}")


def _target(key: tuple[str, str]) -> str:
    return f"{key[0]}.{key[1]}"


_WHAT = {"select": "lee", "insert": "crea filas", "update": "cambia", "delete": "borra", "all": "lee, cambia y borra"}
# The config file sets only the local copy: a hosted project's sign-up is set in its dashboard.
_SIGNUP_SOURCE = {
    True: " (registro abierto según la configuración local; confírmalo en el panel de Supabase)",
    False: " (registro cerrado según la configuración local; confírmalo en el panel de Supabase)",
    None: " (si el registro está abierto en el panel de Supabase, equivale a cualquiera)",
}


def _policy_issue(policy: Policy, signup_open: bool | None = None) -> Issue | None:
    if policy.restrictive:  # AND-ed with the others: a `true` here adds nothing
        return None
    roles = policy.roles or frozenset({"public"})
    if not roles & {"anon", "authenticated", "public"}:
        return None  # service_role bypasses RLS anyway; other roles are not the API's
    using = open_expression(policy.using) if policy.command != "insert" else None
    check = open_expression(policy.check) if policy.command in ("insert", "update", "all") else None
    if not (using or check):
        return None
    labels = [label for label in (using, check) if label]
    anyone = bool(roles & {"anon", "public"}) and any(label != "cualquier sesión" for label in labels)
    write = policy.command != "select"
    # Any session plus open sign-up is anyone: whoever wants a session creates an account.
    open_signup = not anyone and signup_open is True
    rank = (1 if anyone or open_signup else 2) if write else (3 if anyone or open_signup else 4)
    who = ("cualquiera (sin cuenta)" if anyone else
           ("cualquiera: basta con crear una cuenta" if open_signup else "cualquier usuario con sesión")
           + _SIGNUP_SOURCE[signup_open])
    shown_roles = ", ".join(sorted(policy.roles)) if policy.roles else "todos (sin TO)"
    exprs = ", ".join(f"{name} {label}" for name, label in (("USING", using), ("WITH CHECK", check)) if label)
    text = (f"{_qualified(policy.table)} · política \"{_show(policy.name)}\" · {policy.command.upper()} para "
            f"{shown_roles} · {exprs} → {who} {_WHAT[policy.command]}"
            + (" a nombre de otros" if policy.command == "insert" else " todas las filas"))
    return Issue("SB2", policy.file, policy.line, text, rank, _target(policy.table))


_PRIVILEGED_COLUMN = re.compile(
    r"^(?:role|roles|user_role|app_role|org_role|team_role|is_admin|admin|is_staff|staff|is_superuser|superuser|"
    r"is_moderator|moderator|permissions?|access_level|plan|tier|subscription(?:_\w+)?|is_premium|premium|"
    r"credits?|balance|points|quota|is_verified|verified|email_verified|is_approved|approved|is_banned|banned)$",
    re.I)
_OWNER_CHECK = re.compile(r"auth\s*\.\s*uid\s*\(", re.I)
_CALLS = re.compile(rf"({_QN})\s*\(")


def _metadata_issue(policy: Policy, model: SqlModel) -> Issue | None:
    """A policy that trusts user_metadata, directly or through a function: the user edits it (auth.updateUser)."""
    if policy.restrictive:
        return None
    exprs = " ".join(e for e in (policy.using, policy.check) if e)
    if _USER_METADATA.search(exprs):
        how = "lee user_metadata"
    else:
        called = [qname(c) for c in _CALLS.findall(exprs)]
        names = [k for k in model.functions if model.functions[k].metadata
                 and any(k == c or (c[0] == "public" and k[1] == c[1]) for c in called)]
        if not names:
            return None
        how = f"llama a {_qualified(names[0])}(), que lee user_metadata"
    write = policy.command != "select"
    text = (f"{_qualified(policy.table)} · política \"{_show(policy.name)}\" · {policy.command.upper()} · {how}: "
            "cada usuario puede cambiar su user_metadata (supabase.auth.updateUser) y darse ese permiso; usa "
            "app_metadata")
    return Issue("SB10", policy.file, policy.line, text, 1 if write else 2, _target(policy.table))


def _self_update_issue(policy: Policy, rel: Relation | None) -> Issue | None:
    """An UPDATE policy on the user's own row of a table with privilege columns the user may change."""
    if rel is None or policy.restrictive or policy.command not in ("update", "all"):
        return None
    roles = policy.roles or frozenset({"public"})
    if not roles & {"authenticated", "public"} or not policy.using or not _OWNER_CHECK.search(policy.using):
        return None
    updatable = rel.columns if rel.update_columns is None else [c for c in rel.columns if c in rel.update_columns]
    privileged = [c for c in updatable if _PRIVILEGED_COLUMN.match(c)]
    if not privileged:
        return None
    text = (f"{_qualified(policy.table)} · política \"{_show(policy.name)}\" · {policy.command.upper()} de la propia "
            f"fila · el usuario puede cambiar {', '.join(_show(c) for c in privileged[:6])} · confirma si un trigger "
            "lo impide; si no, limita las columnas con GRANT UPDATE (columnas) o un trigger")
    return Issue("SB11", policy.file, policy.line, text, 1, _target(policy.table))


def sql_issues(model: SqlModel, exposed: set[str], signup_open: bool | None = None) -> list[Issue]:
    issues: list[Issue] = []
    for key, rel in model.relations.items():
        if key[0] not in exposed or API_ROLES <= rel.revoked:
            continue
        only_users = "; anon sin permisos (solo authenticated)" if "anon" in rel.revoked else ""
        if rel.kind == "table" and not rel.rls:
            state = f"RLS se desactiva en {rel.disabled_at}" if rel.disabled_at else "RLS nunca se activa"
            issues.append(Issue("SB1", rel.file, rel.line, f"{_qualified(key)}: {state}{only_users}",
                                2 if only_users else 1, _target(key)))
        elif rel.kind == "view" and not rel.invoker:
            issues.append(Issue("SB5", rel.file, rel.line, f"{_qualified(key)}: vista sin security_invoker (usa los "
                                                            f"permisos de su dueño, sin RLS){only_users}", 2,
                                _target(key)))
        elif rel.kind == "matview":
            issues.append(Issue("SB5", rel.file, rel.line,
                                f"{_qualified(key)}: vista materializada (nunca aplica RLS){only_users}", 2,
                                _target(key)))
    for policy in model.policies.values():
        if policy.table[0] in exposed or policy.table[0] == "storage":
            for issue in (_policy_issue(policy, signup_open), _metadata_issue(policy, model),
                          _self_update_issue(policy, model.relations.get(policy.table))):
                if issue:
                    issues.append(issue)
    for key, fn in model.functions.items():
        if fn.definer and not fn.search_path:
            issues.append(Issue("SB3", fn.file, fn.line, f"{_qualified(key)}(): SECURITY DEFINER sin SET search_path",
                                target=_target(key)))
        if fn.kind == "function" and fn.definer and not fn.trigger and key[0] in exposed and "anon" not in fn.revoked:
            extra = (" (el REVOKE … FROM public no basta: Supabase le da EXECUTE a anon aparte)"
                     if "public" in fn.revoked else "")
            issues.append(Issue("SB4", fn.file, fn.line,
                                f"{_qualified(key)}(): SECURITY DEFINER; anon puede llamarla por RPC{extra}", 2,
                                _target(key)))
    for name, bucket in model.buckets.items():
        if bucket.public:
            issues.append(Issue("SB6", bucket.file, bucket.line, f"bucket '{_show(name)}' público",
                                target=f"storage.buckets.{name}"))
    return issues


def rpc_invoker_functions(model: SqlModel, exposed: set[str]) -> int:
    """SECURITY INVOKER functions anon can call: not listed (they run with the caller's rights), only counted."""
    return sum(1 for key, fn in model.functions.items()
               if fn.kind == "function" and not fn.definer and not fn.trigger and key[0] in exposed
               and "anon" not in fn.revoked)


# ---------------------------------------------------------------- config.toml / config.jsonc

_SERVICE_ROLE_USE = re.compile(r"SERVICE_ROLE|sb_secret_|SUPABASE_SECRET", re.I)
_VERIFIES = re.compile(r"auth\.getUser|getClaims|jwtVerify|verifyWebhook|constructEvent|signature|hmac|"
                       r"timingSafeEqual|crypto\.subtle\.verify|svix|webhook[_-]?secret", re.I)


def _edge_hint(function_dir: str, edge_texts: dict[str, str]) -> tuple[str, int]:
    """What the function's own code does: does it use the service_role key, does it check a signature or user?"""
    texts = [text for rel, text in edge_texts.items() if rel.startswith(function_dir)]
    if not texts:
        return "no se encontró su código", 2
    code = "\n".join(texts)
    uses = bool(_SERVICE_ROLE_USE.search(code))
    verifies = bool(_VERIFIES.search(code))
    hint = ("usa la llave service_role" if uses else "no usa la llave service_role") + "; " + (
        "verifica algo (firma o usuario): léelo" if verifies else "no se ve verificación de firma ni de usuario")
    return hint, (1 if uses and not verifies else 2 if not verifies else 4)


@dataclass
class ConfigFacts:
    issues: list[Issue] = field(default_factory=list)
    exposed: set[str] | None = None  # schemas the API exposes; None: the default, public
    auto_expose: bool = True  # api.auto_expose_new_tables (CLI 3): False means no API grants without a GRANT
    signup_open: bool = True  # anyone can create an account (the CLI's default)


def config_review(rel: str, text: str, edge_texts: dict[str, str]) -> ConfigFacts:
    """Issues in one supabase/config.toml (or config.jsonc) and what it says about the API."""
    facts = ConfigFacts()
    base = rel.rsplit("/", 1)[0] + "/" if "/" in rel else ""
    name = rel.rsplit("/", 1)[-1]
    signup = {"auth": True, "email": True, "sms": False, "external": False}
    for st in supabase_config.settings(text, name):
        section, key, value = st.section, st.key, st.value
        if key == "enable_signup" and section in (("auth",), ("auth", "email"), ("auth", "sms")):
            signup[section[-1]] = value is not False
        elif len(section) == 3 and section[:2] == ("auth", "external") and key == "enabled" and value is True:
            signup["external"] = True
        if section == ("api",) and key == "schemas" and isinstance(value, list):
            facts.exposed = {str(v) for v in value} - {"graphql_public"}  # it only holds Supabase's graphql()
        elif section == ("api",) and key == "auto_expose_new_tables" and value is False:
            facts.auto_expose = False
        elif len(section) == 2 and section[0] == "functions" and key == "verify_jwt" and value is False:
            hint, rank = _edge_hint(f"{base}functions/{section[1]}/", edge_texts)
            facts.issues.append(Issue("SB7", rel, st.line, f"función edge '{_show(section[1])}': verify_jwt = false · "
                                                            f"{hint}", rank, section[1]))
        elif len(section) == 3 and section[:2] == ("storage", "buckets") and key == "public" and value is True:
            facts.issues.append(Issue("SB6", rel, st.line, f"bucket '{_show(section[2])}' público ({name})",
                                      target=f"storage.buckets.{section[2]}"))
    facts.signup_open = signup["auth"] and (signup["email"] or signup["sms"] or signup["external"])
    return facts


# ---------------------------------------------------------------- code: keys, CORS, buckets

_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*")
_SB_SECRET = re.compile(r"\bsb_secret_[A-Za-z0-9_-]{8,}")
_ENV_NAME = re.compile(r"\b[A-Z0-9_]*(?:SERVICE_ROLE|SUPABASE_SECRET)[A-Z0-9_]*\b")
_PUBLIC_PREFIX = re.compile(r"^(?:VITE_|NEXT_PUBLIC_|EXPO_PUBLIC_|REACT_APP_|NUXT_PUBLIC_|PUBLIC_|GATSBY_|VUE_APP_)")
_ENV_LINE = re.compile(r"^\s*(?:export\s+)?(?P<name>[A-Za-z_][A-Za-z0-9_.-]*)\s*=\s*(?P<value>.*)$")
_CORS_ANY = re.compile(r"""Access-Control-Allow-Origin['"`]?\s*[:,]\s*['"`]\*['"`]""", re.I)
_JS_BUCKET = re.compile(r"""\.(?:createBucket|updateBucket)\(\s*['"`](?P<name>[^'"`]{1,100})['"`]\s*,\s*"""
                        r"""\{[^}]{0,300}?\bpublic\s*:\s*true""", re.S)
_PY_BUCKET = re.compile(r"""\b(?:create_bucket|update_bucket)\(\s*['"](?P<name>[^'"]{1,100})['"]\s*,[^)]{0,300}?"""
                        r"""['"]public['"]\s*:\s*True""", re.S)
_CODE = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte", ".astro", ".html"}
_BUNDLER_CONFIG = re.compile(r"^(?:vite|next|nuxt|webpack|astro|svelte|rollup|craco|remix|quasar|app)\.config\."
                             r"[cm]?[jt]s$|^app\.json$")
_TEST_NAME = re.compile(r"\.(?:test|spec)\.[cm]?[jt]sx?$")
_EDGE_PATH = re.compile(r"(?:^|/)supabase/functions/")
_MIGRATION = re.compile(r"(?:^|/)supabase/migrations/")
_CONFIG = re.compile(r"(?:^|/)supabase/config\.(?:toml|jsonc|json)$")
_SERVER_DIRS = frozenset({"api", "server", "servers", "backend", "functions", "netlify", "scripts", "script",
                          "workers", "worker", "cron", "jobs", "lambda", "lambdas", "serverless"})
_SERVER_NAME = re.compile(r"(?:^|[.+])server\.[cm]?[jt]sx?$|\.server\.|^(?:middleware|route|instrumentation)\."
                          r"[cm]?[jt]s$")
_SERVER_CONTENT = re.compile(r"""^\s*['"]use server['"]|['"]server-only['"]""", re.M)


def jwt_claims(token: str) -> dict:
    """The payload of a JWT, decoded only to classify the key; empty if it is not one."""
    try:
        payload = token.split(".")[1]
        data = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    except (ValueError, IndexError):
        return {}
    return data if isinstance(data, dict) else {}


def key_kind(token: str) -> str | None:
    """``service_role``, ``demo`` (the local `supabase start` key, public by design) or None (anon, not a key)."""
    if token.startswith("sb_secret_"):
        return "service_role"
    claims = jwt_claims(token)
    if claims.get("role") != "service_role":
        return None
    return "demo" if claims.get("iss") == "supabase-demo" else "service_role"


def runs_on_server(rel: str, text: str) -> bool:
    """Code that never ships to the browser: edge functions, API and server folders, ``*.server.*``, ``route.ts``,
    ``'use server'``. A guess from names: a frontend-looking file is reported for the agent to confirm."""
    parts = rel.split("/")
    return bool(_EDGE_PATH.search(rel) or _SERVER_DIRS.intersection(p.lower() for p in parts[:-1])
                or _SERVER_NAME.search(parts[-1]) or _SERVER_CONTENT.search(text[:5000]))


def _line_of(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _code_part(line: str) -> str:
    """A line without its comment: a warning in a comment is not a use."""
    if line.lstrip().startswith(("//", "/*", "*", "<!--", "#")):
        return ""
    return re.sub(r"\s//.*$", "", line)


def _key_issues(rel: str, text: str, server: bool) -> list[Issue]:
    issues = []
    for regex in (_JWT, _SB_SECRET):
        for m in regex.finditer(text):
            kind = key_kind(m.group())
            if kind is None or (server and kind == "demo"):
                continue
            label = "llave secreta sb_secret_…" if m.group().startswith("sb_") else "llave service_role (JWT)"
            line = _line_of(text, m.start())
            if kind == "demo":
                issues.append(Issue("SB9", rel, line, "llave service_role de demostración (supabase start) en el "
                                                      "frontend: no es secreta, pero el frontend no debe usarla", 5))
            elif server:
                issues.append(Issue("SB9", rel, line, f"{label} escrita en código del servidor: secreto versionado "
                                                      "(SE1); debe venir del entorno", 2))
            else:
                issues.append(Issue("SB9", rel, line, f"{label} escrita en código del frontend", 0))
    return issues


def code_review(rel: str, text: str) -> list[Issue]:
    """SB9 and SB6 in one JS/TS file (frontend or server, guessed from its path and content)."""
    server = runs_on_server(rel, text)
    config = bool(_BUNDLER_CONFIG.match(rel.rsplit("/", 1)[-1]))
    issues = _key_issues(rel, text, server and not config)
    seen = set()
    for number, line in enumerate(text.splitlines(), 1):
        for name in _ENV_NAME.findall(_code_part(line[:2000])):
            if name in seen:
                continue
            seen.add(name)
            if _PUBLIC_PREFIX.match(name):
                issues.append(Issue("SB9", rel, number, f"{_show(name)}: prefijo público, el empaquetador la mete en "
                                                        "el JS del navegador", 0))
            elif config:
                issues.append(Issue("SB9", rel, number, f"la configuración del empaquetador menciona {_show(name)}: "
                                                        "puede exponerla al navegador", 1))
            elif not server:
                issues.append(Issue("SB9", rel, number, f"{_show(name)} en código que parece del frontend: confirma "
                                                        "que solo corre en el servidor", 3))
    issues += bucket_code_issues(rel, text, _JS_BUCKET)
    return issues


def bucket_code_issues(rel: str, text: str, regex: re.Pattern = _JS_BUCKET) -> list[Issue]:
    return [Issue("SB6", rel, _line_of(text, m.start()),
                  f"bucket '{_show(m['name'])}' creado público desde el código") for m in regex.finditer(text)]


def env_review(rel: str, text: str) -> list[Issue]:
    """``.env*`` files: a service_role key, or its name, under a prefix that bundlers ship to the browser."""
    issues = []
    for number, line in enumerate(text.splitlines(), 1):
        m = _ENV_LINE.match(line)
        if not m or not _PUBLIC_PREFIX.match(m["name"]):
            continue
        value = m["value"].strip().strip("'\"")
        kind = key_kind(value) if (_JWT.fullmatch(value) or _SB_SECRET.fullmatch(value)) else None
        name = _show(m["name"])
        if _ENV_NAME.search(m["name"]) or kind == "service_role":
            what = "nombre de la llave service_role" if _ENV_NAME.search(m["name"]) else "llave service_role"
            issues.append(Issue("SB9", rel, number, f"{name}: {what} con prefijo público (llega al JS del navegador)",
                                0))
        elif kind == "demo":
            issues.append(Issue("SB9", rel, number, f"{name}: llave service_role de demostración con prefijo público",
                                4))
    return issues


def edge_review(rel: str, text: str) -> list[Issue]:
    issues = [Issue("SB8", rel, _line_of(text, m.start()), "responde Access-Control-Allow-Origin: *", 5)
              for m in _CORS_ANY.finditer(text)]
    return issues + _key_issues(rel, text, True) + bucket_code_issues(rel, text)


# ---------------------------------------------------------------- the review

@dataclass
class _Files:
    sql: list[str] = field(default_factory=list)
    configs: list[str] = field(default_factory=list)
    edge: list[str] = field(default_factory=list)
    code: list[str] = field(default_factory=list)
    env: list[str] = field(default_factory=list)
    python: list[str] = field(default_factory=list)
    truncated: bool = False


def _collect(root: Path) -> _Files:
    files, count = _Files(), 0
    for path in iter_files(root, EXCLUDED_DIRS, max_files=MAX_FILES):
        count += 1
        rel, name, suffix = path.relative_to(root).as_posix(), path.name, path.suffix.lower()
        if suffix == ".sql":
            files.sql.append(rel)
        elif _CONFIG.search(rel):
            files.configs.append(rel)
        elif _EDGE_PATH.search(rel) and suffix in _CODE:
            files.edge.append(rel)
        elif name.startswith(".env"):
            files.env.append(rel)
        elif (suffix in _CODE or _BUNDLER_CONFIG.match(name)) and not _TEST_NAME.search(name):
            files.code.append(rel)
        elif suffix == ".py":
            files.python.append(rel)
    files.truncated = count >= MAX_FILES
    files.sql.sort(key=lambda rel: (not _MIGRATION.search(rel), rel))  # migrations first, in timestamp order
    return files


def edge_function_names(edge: list[str]) -> set[str]:
    names = set()
    for rel in edge:
        rest = _EDGE_PATH.split(rel, maxsplit=1)[-1].split("/")
        if len(rest) > 1 and not rest[0].startswith(("_", ".")):
            names.add(rest[0])
    return names


def model_from(root: Path, sql_files: list[str], auto_expose: bool = True) -> SqlModel:
    """The tables, policies and functions the project's SQL leaves (also the base of the local tests)."""
    model = SqlModel()
    if not auto_expose:  # api.auto_expose_new_tables = false: the API roles get nothing without a GRANT
        for kind in ("tables", "functions"):
            model.default_revoked[(kind, "public")] = set(API_ROLES)
    for rel in sql_files[:MAX_SQL_FILES]:
        raw = read_regular(root / rel, MAX_SQL_BYTES)
        if raw is not None:
            model.read(rel, raw.decode("utf-8", "replace"))
    return model


def review(root: Path) -> dict:
    root = root.resolve()
    files = _collect(root)

    def read(rel: str) -> str | None:
        raw = read_regular(root / rel, MAX_FILE_BYTES)
        return None if raw is None else raw.decode("utf-8", "replace")

    edge_texts = {rel: text for rel in files.edge if (text := read(rel)) is not None}
    issues: list[Issue] = []
    exposed: set[str] = set()
    auto_expose = True
    signup_open: bool | None = None  # unknown without a config.toml
    for rel in files.configs:
        text = read(rel)
        if text is not None:
            facts = config_review(rel, text, edge_texts)
            issues += facts.issues
            exposed |= facts.exposed if facts.exposed is not None else {"public"}
            auto_expose = auto_expose and facts.auto_expose
            signup_open = bool(signup_open) or facts.signup_open
    exposed = exposed or {"public"}
    model = model_from(root, files.sql, auto_expose)
    issues += sql_issues(model, exposed, signup_open)
    for rel, text in edge_texts.items():
        issues += edge_review(rel, text)
    for group, check in ((files.code, code_review), (files.env, env_review)):
        for rel in group:
            text = read(rel)
            if text is not None:
                issues += check(rel, text)
    for rel in files.python:
        text = read(rel)
        if text is not None:
            issues += bucket_code_issues(rel, text, _PY_BUCKET)
    issues = [Issue(i.id, one_line(i.file), i.line, one_line(i.text), i.rank, one_line(i.target)) for i in issues]
    issues.sort(key=lambda i: (i.rank, int(i.id[2:]), i.file, i.line))
    counts = {sb: n for sb in IDS if (n := sum(1 for i in issues if i.id == sb))}
    return {
        "note": NOTE,
        "reviewed": {"sql_files": len(files.sql), "migrations": sum(1 for r in files.sql if _MIGRATION.search(r)),
                     "configs": [one_line(r) for r in files.configs],
                     "edge_functions": len(edge_function_names(files.edge)), "code_files": len(files.code)},
        "exposed_schemas": sorted(exposed),
        "counts": counts,
        "issues_total": len(issues),
        "issues": [i.to_dict() for i in issues[:MAX_ISSUES]],
        "notes": _notes(files, model, exposed),
    }


def _notes(files: _Files, model: SqlModel, exposed: set[str]) -> list[str]:
    notes = []
    if not files.sql:
        notes.append("No hay archivos SQL en el repositorio: RLS, políticas, funciones y vistas viven solo en el "
                     "panel de Supabase y no se pueden revisar aquí (SB1-SB5 sin verificar).")
    if len(files.sql) > MAX_SQL_FILES:
        notes.append(f"Solo se leyeron los primeros {MAX_SQL_FILES} archivos SQL de {len(files.sql)}.")
    for where in model.dynamic_rls[:3]:
        notes.append(f"SQL dinámico que activa RLS en {one_line(where)}: confirma a mano qué tablas cubre.")
    invokers = rpc_invoker_functions(model, exposed)
    if invokers:
        notes.append(f"{invokers} funciones SECURITY INVOKER en esquemas expuestos también se pueden llamar por RPC "
                     "(respetan RLS; no se listan).")
    if files.truncated:
        notes.append(f"Proyecto muy grande: se revisaron los primeros {MAX_FILES} archivos.")
    return notes


def summary_lines(data: dict) -> list[str]:
    """What was read and how many issues per id: the start of the CLI output and of the brief's section."""
    seen = data["reviewed"]
    configs = ", ".join(seen["configs"]) or "no hay"
    counts = " · ".join(f"{k} {v}" for k, v in data["counts"].items()) or "ninguno"
    return [f"Revisado: archivos SQL {seen['sql_files']} (migraciones {seen['migrations']}) · configuración: "
            f"{configs} · funciones edge {seen['edge_functions']} · archivos JS/TS {seen['code_files']} · esquemas "
            f"expuestos por la API: {', '.join(data['exposed_schemas'])}",
            f"Avisos ({data['issues_total']}): {counts}"]


def text_lines(data: dict, per_id: int = 30) -> list[str]:
    """``code-police supabase`` as text: grouped by checklist id."""
    lines = ["Supabase · revisión estática (lee archivos; nada se ejecuta contra Supabase)", *summary_lines(data)]
    for sb in IDS:
        found = [i for i in data["issues"] if i["id"] == sb]
        if not found:
            continue
        lines += ["", f"{sb} · {TITLES[sb]} ({data['counts'][sb]})"]
        lines += [f"  {i['file']}:{i['line']} {i['text']}" for i in found[:per_id]]
        if data["counts"][sb] > per_id:
            lines.append(f"  … y {data['counts'][sb] - per_id} más (--json)")
    lines += [""] + [f"· {note}" for note in data["notes"]] + [data["note"]]
    return lines
