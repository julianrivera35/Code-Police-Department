"""Split a large project into modules and recommend an order and a cost for reviewing them.

A full review of a big application does not fit in one session of a normal
subscription. This planner, which reads code statically and spends no tokens:

1. groups the code, in any language, into modules: each file that defines HTTP
   routes is a feature module, together with the local files it imports
   (Python, JavaScript, TypeScript); the shared security core (configuration,
   models, authentication, permissions, the Supabase client) is a module of its
   own that goes with the first batch; SQL migrations are one module, the
   schema as they leave it (sized by the last definition of each table,
   policy and function, not by the history); the rest (a frontend, edge
   functions…) is grouped by folder, splitting a folder while it is too big for
   one review;
2. scores each module by risk (unguarded writes, uploads, raw SQL or HTML,
   outgoing requests, shell, service keys, policies, ids in paths…) and puts
   authentication first;
3. estimates the cost of each module per review mode, from measured token
   rates, and groups modules into batches that fit a session budget.

Tests, documentation, Python ORM migrations and generated files (type
definitions, minified bundles, Supabase's generated types) are not counted.
"""

from __future__ import annotations

import ast
import os
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path

from code_police import supabase
from code_police.paths import read_regular
from code_police.stack import LANGUAGES, TEST_FILE
from code_police.surface import MAX_FILE_BYTES, Route, map_surface, source_files

# Tokens an agent spends per line of code reviewed, calibrated on measured runs over a deliberately
# vulnerable test app (6,500 lines in modules): fast ~165 K tokens, full ~450-490 K. Updated as new
# measurements come in.
# Fast mode reads within a fixed budget, so most of its cost is fixed (skill, brief, report).
TOKENS_PER_LINE = {"rapido": 10, "estandar": 20, "completo": 33}
SESSION_OVERHEAD = {"rapido": 100_000, "estandar": 150_000, "completo": 250_000}
SESSION_BUDGET = {"rapido": 250_000, "estandar": 350_000, "completo": 600_000}
MODULAR_THRESHOLD_LINES = 10_000
MODULE_MAX_LINES = 3_000  # a folder bigger than this is split into its subfolders (or into parts)
# Folders that only hold the real parts of the application: always split into them (src/pages, supabase/migrations).
_CONTAINERS = frozenset({"src", "supabase", "apps", "packages"})

CODE_SUFFIXES = frozenset(suffix for suffix, language in LANGUAGES.items() if language != "html")
_JS_SUFFIXES = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".vue", ".svelte")

_CORE_NAMES = re.compile(r"(^|/)(config|settings|auth\w*|permissions?|security|models?|middleware|extensions|"
                         r"session\w*|jwt|tokens?)(\.\w+$|/)|(^|/)supabase[\w-]*\.\w+$|(^|/)supabase/client\.\w+$",
                         re.IGNORECASE)
_AUTH_PATH = re.compile(r"login|logout|signin|signup|register|registro|ingresar|salir|password|contrase|"
                        r"reset|token|session|oauth", re.IGNORECASE)
# A file or folder about signing in: Login.tsx, AuthProvider.tsx, auth/, sign-up/ (not AuthorCard.tsx).
_AUTH_FILE = re.compile(r"(?i:(?:^|/|[-_.])(?:auth(?:entication|orization)?|log-?in|log-?out|sign-?in|sign-?up|"
                        r"register|registro|passwords?|sessions?|oauth))(?![a-z])")
_GENERIC_STEMS = {"routes", "views", "urls", "__init__", "controllers", "handlers", "index", "route", "+server",
                  "main", "mod", "server"}
_GENERIC_DIRS = {"src", "app", "api", "lib", "routes", "server", "pages", "functions", "handlers", "controllers"}
_ROUTE_WEIGHTS = {"uploads": 3, "raw_sql": 3, "outbound_http": 3, "shell": 4, "deserialization": 4,
                  "template_from_string": 3, "dynamic_code": 4, "file_download": 2, "redirect_from_input": 2,
                  "archives": 3, "bulk_import": 2}
# Read in every file: what makes a module worth reviewing first, whatever its language.
_CODE_RISKS = {
    "raw_html": (re.compile(rb"dangerouslySetInnerHTML|\.innerHTML\s*=|\bv-html\b|\{@html|\|\s*safe\b|mark_safe"), 3),
    "dynamic_code": (re.compile(rb"\beval\s*\(|\bnew Function\s*\("), 4),
    "service_key": (re.compile(rb"(?i)service_role|SERVICE_ROLE_KEY"), 4),
    "shell": (re.compile(rb"child_process|subprocess|os\.system|Deno\.Command"), 4),
    "security_definer": (re.compile(rb"(?i)security\s+definer"), 3),
    "policies": (re.compile(rb"(?i)\bcreate\s+policy\b|\bgrant\s+(?:all|select|insert|update|delete|execute)\b"), 2),
    "storage": (re.compile(rb"\.storage\b|\.upload\s*\("), 2),
    "direct_writes": (re.compile(rb"\.from\(\s*['\"`][\w.]+['\"`]\s*\)\s*\.\s*(?:insert|update|upsert|delete)\b|"
                                 rb"\.rpc\s*\("), 2),
    "outbound_http": (re.compile(rb"\bfetch\s*\(|\baxios\b|\brequests\.(?:get|post)|\bhttpx\."), 1),
}
_MAX_HITS = 5  # per file and kind: a big file of one pattern should not outrank every other module
# Folders and files that are not the application's code.
_NOT_CODE = re.compile(r"(^|/)(tests?|__tests__|e2e|cypress|playwright|docs?|scripts|examples?|fixtures?|"
                       r"stories|storybook|\.storybook)/")
_ORM_MIGRATION = re.compile(r"(^|/)(migrations|alembic)/.+\.py$")  # generated by the ORM; SQL migrations are code
_GENERATED_NAME = re.compile(r"\.d\.ts$|\.min\.js$|\.stories\.\w+$|(^|[._-])generated[._-]")
_GENERATED_HEAD = re.compile(rb"(?i)@generated|auto-?generated|do not edit")
_SUPABASE_TYPES = re.compile(rb"export type Database = \{")  # `supabase gen types`
# SQL migrations are the schema's history. What matters for security is the schema they leave: old versions of a
# function or policy, dropped objects and data statements are not reviewed again.
_SQL_HISTORY = re.compile(r"^(?P<root>(?:.*/)?(?:migrations?|migrate|drizzle))/.+\.sql$", re.IGNORECASE)
_OBJECT = r"(table|view|function|procedure|trigger|type|policy|index|sequence|schema|extension|domain|rule)"
_DEFINES = re.compile(r"\s*create\s+(?:or\s+replace\s+)?(?:(?:temp|temporary|unique|materialized|constraint|"
                      rf"recursive)\s+)*{_OBJECT}\s+(?:if\s+not\s+exists\s+)?([\w.\"]+)", re.IGNORECASE)
_DROPS = re.compile(rf"\s*drop\s+(?:materialized\s+)?{_OBJECT}\s+(?:if\s+exists\s+)?([\w.\"]+)", re.IGNORECASE)
_ON_TABLE = re.compile(r"\bon\s+(?:table\s+)?([\w.\"]+)", re.IGNORECASE)
_ALTER_TABLE = re.compile(r"\s*alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?([\w.\"]+)", re.IGNORECASE)
_DATA = re.compile(r"\s*(?:insert|update|delete|copy|select|truncate)\b", re.IGNORECASE)
_ON_A_TABLE = {"policy", "trigger", "rule"}
_JS_IMPORT = re.compile(r"""(?:\bfrom\s*|\bimport\s*\(?\s*|\brequire\s*\(\s*)['"]((?:\.{1,2}|@)/[^'"]+)['"]""")


@dataclass
class Module:
    name: str
    files: list[str]
    lines: int
    routes: int = 0
    unguarded_writes: int = 0
    ids_in_paths: int = 0
    flags: list[str] = field(default_factory=list)
    auth: bool = False
    core: bool = False
    schema: bool = False  # SQL migrations, sized by the schema they leave
    risk: int = 0
    est_tokens: dict[str, int] = field(default_factory=dict)


@dataclass
class _CodeFile:
    lines: int
    risks: dict[str, int]


def _lines(path: Path) -> int:
    raw = read_regular(path, MAX_FILE_BYTES)
    return _count_lines(raw) if raw else 0


def _count_lines(raw: bytes) -> int:
    return raw.count(b"\n") + (0 if raw.endswith(b"\n") else 1)


def _is_code(rel: str) -> bool:
    name = rel.rsplit("/", 1)[-1]
    return (Path(rel).suffix.lower() in CODE_SUFFIXES and not _NOT_CODE.search(rel) and not TEST_FILE.match(name)
            and not _ORM_MIGRATION.search(rel) and not _GENERATED_NAME.search(name))


def _read_code(path: Path) -> _CodeFile | None:
    """Lines and risk signals of a file of the application's own code; None for a generated one."""
    raw = read_regular(path, MAX_FILE_BYTES)
    if not raw:
        return None
    if _GENERATED_HEAD.search(raw[:1024]) or _SUPABASE_TYPES.search(raw):
        return None
    risks = {kind: min(len(pattern.findall(raw)), _MAX_HITS) for kind, (pattern, _) in _CODE_RISKS.items()}
    return _CodeFile(_count_lines(raw), {kind: n for kind, n in risks.items() if n})


def _python_imports(root: Path, rel: str, text: str) -> list[str]:
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError):
        return []
    package = Path(rel).parent
    names: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and (node.module is not None or node.level):
            base_dir = package
            for _ in range(max(node.level - 1, 0)):
                base_dir = base_dir.parent
            if node.module is None:  # from . import helpers
                base = base_dir.as_posix()
                names += [f"{base}/{a.name}" if base != "." else a.name for a in node.names]
            else:
                base = node.module.replace(".", "/")
                if node.level:  # relative import
                    base = (base_dir / base).as_posix()
                names += [base] + [f"{base}/{a.name}" for a in node.names]
        elif isinstance(node, ast.Import):
            names += [a.name.replace(".", "/") for a in node.names]
    return [c for name in names for c in (f"{name}.py", f"{name}/__init__.py") if (root / c).is_file()]


def _js_imports(root: Path, rel: str, text: str) -> list[str]:
    """Relative imports (`./x`, `../x`) and the usual `@/` alias for `src/`."""
    found = []
    for spec in _JS_IMPORT.findall(text):
        if spec.startswith("@/"):
            if not (root / "src").is_dir():
                continue
            target = "src/" + spec[2:]
        else:
            target = os.path.normpath(Path(rel).parent.joinpath(spec).as_posix()).replace("\\", "/")
        if target.startswith(".."):
            continue  # outside the project
        candidates = [target] + [target + s for s in _JS_SUFFIXES] + [f"{target}/index{s}" for s in _JS_SUFFIXES]
        match = next((c for c in candidates if (root / c).is_file()), None)
        if match:
            found.append(match)
    return found


def _local_imports(root: Path, rel: str) -> list[str]:
    """Project files a Python, JavaScript or TypeScript file imports (one level), as relative paths."""
    raw = read_regular(root / rel, MAX_FILE_BYTES)
    if not raw:
        return []
    text = raw.decode("utf-8", "replace")
    suffix = Path(rel).suffix.lower()
    found = (_python_imports(root, rel, text) if suffix == ".py" else
             _js_imports(root, rel, text) if suffix in _JS_SUFFIXES else [])
    return [f for i, f in enumerate(found) if f != rel and f not in found[:i]]


def _module_name(rel: str) -> str:
    """A route file's feature: its own name, or for a generic one (routes.py, route.ts, index.ts) the nearest
    folder that says something (orders for app/api/orders/[id]/route.ts, pagos for services/pagos/src/server.js)."""
    path = Path(rel)
    if path.stem not in _GENERIC_STEMS:
        return path.stem
    return next((p for p in reversed(path.parent.parts) if p.lower() not in _GENERIC_DIRS
                 and not re.fullmatch(r"\[.*\]|\(.*\)", p)), path.stem)


def _folders(code: dict[str, _CodeFile], files: list[str], prefix: str = "") -> list[tuple[str, list[str]]]:
    """Group files by folder, from the top: a folder with more than MODULE_MAX_LINES lines, or a container such as
    src/, is split into its subfolders (its own files make one more group), and a flat one into consecutive parts."""
    depth = prefix.count("/") + 1 if prefix else 0
    sub: dict[str, list[str]] = {}
    loose: list[str] = []
    for f in files:
        parts = f.split("/")
        if len(parts) > depth + 1:
            sub.setdefault("/".join(parts[:depth + 1]), []).append(f)
        else:
            loose.append(f)
    groups: list[tuple[str, list[str]]] = []
    for name, group in sorted(sub.items()):
        container = name.rsplit("/", 1)[-1] in _CONTAINERS and any(f.count("/") > depth + 1 for f in group)
        if sum(code[f].lines for f in group) <= MODULE_MAX_LINES and not container:
            groups.append((name, group))
        else:
            groups += _folders(code, group, name)
    if loose:
        label = f"{prefix} (archivos sueltos)" if prefix and sub else prefix or "raíz del proyecto"
        groups += _parts(code, label, loose)
    return groups


def _parts(code: dict[str, _CodeFile], label: str, files: list[str]) -> list[tuple[str, list[str]]]:
    chunks: list[list[str]] = [[]]
    size = 0
    for f in sorted(files):
        if chunks[-1] and size + code[f].lines > MODULE_MAX_LINES:
            chunks.append([])
            size = 0
        chunks[-1].append(f)
        size += code[f].lines
    if len(chunks) == 1:
        return [(label, chunks[0])]
    return [(f"{label} ({i}/{len(chunks)})", chunk) for i, chunk in enumerate(chunks, 1)]


def _score(module: Module, routes: list[Route], code: dict[str, _CodeFile]) -> None:
    touches = [t for r in routes for t in r.touches]
    hits: dict[str, int] = {}
    for f in module.files:
        for kind, n in (code[f].risks if f in code else {}).items():
            hits[kind] = hits.get(kind, 0) + n
    module.flags = sorted((set(touches) & set(_ROUTE_WEIGHTS)) | set(hits))
    module.unguarded_writes = sum(1 for r in routes if r.unguarded_write)
    module.ids_in_paths = sum(1 for r in routes if r.path_ids)
    module.auth = (any(_AUTH_PATH.search(r.path) for r in routes)
                   or (not routes and any(_AUTH_FILE.search(f) for f in module.files)))
    module.risk = (sum(_ROUTE_WEIGHTS.get(t, 0) for t in touches) + 3 * module.unguarded_writes
                   + module.ids_in_paths + len(routes) // 2 + (10 if module.auth else 0)
                   + sum(_CODE_RISKS[kind][1] * n for kind, n in hits.items()))


def _object_name(raw: str) -> str:
    name = raw.replace('"', "").lower()
    return name if "." in name else "public." + name


def _current_schema(root: Path, files: list[str]) -> str:
    """The statements that still define the schema after every migration, in order: what is left to review."""
    current: dict[tuple[str, str, str], list[str]] = {}
    for rel in files:
        raw = read_regular(root / rel, MAX_FILE_BYTES) or b""
        for statement in supabase.statements(rel, raw.decode("utf-8", "replace")):
            text, full = statement.text, statement.text + ("\n" + statement.body if statement.body else "")
            if _DATA.match(text):
                continue
            if found := _DROPS.match(text):
                kind, name = found.group(1).lower(), _object_name(found.group(2))
                table = _ON_TABLE.search(text, found.end()) if kind in _ON_A_TABLE else None
                gone = {(kind, name, _object_name(table.group(1)) if table else "")} if kind in _ON_A_TABLE else {
                    key for key in current if key[1] == name or (kind == "table" and key[2] == name)}
                for key in gone:
                    current.pop(key, None)
            elif found := _DEFINES.match(text):
                kind, name = found.group(1).lower(), _object_name(found.group(2))
                table = _ON_TABLE.search(text, found.end()) if kind in _ON_A_TABLE else None
                current[(kind, name, _object_name(table.group(1)) if table else "")] = [full]  # replaces the old one
            elif found := _ALTER_TABLE.match(text):
                current.setdefault(("table", _object_name(found.group(1)), ""), []).append(full)
            else:  # grants, comments, settings
                current[("other", str(len(current)), "")] = [full]
    return "\n".join(text for texts in current.values() for text in texts)


def _schema_module(root: Path, folder: str, files: list[str]) -> Module:
    schema = _current_schema(root, files)
    module = Module(f"esquema de la base: {folder} (estado vigente)", files, schema.count("\n") + 1 if schema else 0,
                    schema=True)
    hits = {kind: len(pattern.findall(schema.encode())) for kind, (pattern, _) in _CODE_RISKS.items()}
    module.flags = sorted(kind for kind, n in hits.items() if n)
    module.risk = sum(weight * min(hits[kind], 10 * _MAX_HITS) for kind, (_, weight) in _CODE_RISKS.items())
    module.est_tokens = _estimate(module.lines)
    return module


def _estimate(lines: int) -> dict[str, int]:
    return {mode: lines * rate for mode, rate in TOKENS_PER_LINE.items()}


def _module(name: str, files: list[str], code: dict[str, _CodeFile], routes: list[Route] | None = None,
            core: bool = False) -> Module:
    module = Module(name, files, sum(code[f].lines for f in files if f in code), routes=len(routes or []),
                    core=core)
    if not core:
        _score(module, routes or [], code)
    module.est_tokens = _estimate(module.lines)
    return module


def plan(root: Path, mode: str = "rapido", budget: int | None = None, surface=None) -> dict:
    root = root.resolve()
    budget = budget or SESSION_BUDGET[mode]
    surface = surface or map_surface(root)
    code: dict[str, _CodeFile] = {}
    for path in source_files(root):
        rel = path.relative_to(root).as_posix()
        if _is_code(rel) and (found := _read_code(path)) is not None:
            code[rel] = found
    by_file: dict[str, list[Route]] = {}
    for route in surface.routes:
        if route.file in code:  # routes in tests or examples are not the application's
            by_file.setdefault(route.file, []).append(route)

    history: dict[str, list[str]] = {}
    for rel in sorted(code):
        if found := _SQL_HISTORY.match(rel):
            history.setdefault(found.group("root"), []).append(rel)
    core_files = sorted(f for f in code if _CORE_NAMES.search(f) and f not in by_file and not _SQL_HISTORY.match(f))
    assigned = set(core_files) | {f for files in history.values() for f in files}
    modules: list[Module] = [_schema_module(root, folder, files) for folder, files in history.items()]
    for rel, routes in by_file.items():
        files = [rel] + [f for f in _local_imports(root, rel) if f not in assigned and f not in by_file]
        assigned.update(files)
        modules.append(_module(_module_name(rel), files, code, routes))
    rest = sorted(f for f in code if f not in assigned)
    modules += [_module(name, files, code) for name, files in _folders(code, rest)]
    assigned.update(rest)

    # Two route files with the same generic name (admin/routes.py, admin/views.py): name them by path.
    names = [m.name for m in modules]
    for module in modules:
        if names.count(module.name) > 1 and module.routes:
            module.name = Path(module.files[0]).with_suffix("").as_posix()
    modules.sort(key=lambda m: (not m.auth, -m.risk, m.name))
    core = _module("núcleo de seguridad (configuración, modelos, autenticación, permisos)", core_files, code,
                   core=True)

    total_lines = core.lines + sum(m.lines for m in modules)
    rate, overhead = TOKENS_PER_LINE[mode], SESSION_OVERHEAD[mode]
    batches: list[dict] = []
    current: list[str] = [core.name]
    cost = overhead + core.lines * rate
    for module in modules:
        extra = module.lines * rate
        if cost + extra > budget and any(name != core.name for name in current):
            batches.append({"modules": current, "est_tokens": cost})
            current, cost = [], overhead
        current.append(module.name)
        cost += extra
    if current:
        batches.append({"modules": current, "est_tokens": cost})

    whole = overhead + total_lines * rate
    return {
        "estimated_tokens_by_sessions": sum(b["est_tokens"] for b in batches),
        "mode": mode,
        "session_budget": budget,
        "files_scanned": surface.files_scanned,
        "code_files": len(code),
        "lines_in_modules": total_lines,
        "estimated_tokens_whole_project": whole,
        "recommendation": "por módulos" if whole > budget or total_lines > MODULAR_THRESHOLD_LINES
        else "todo de una vez",
        "core": asdict(core),
        "modules": [asdict(m) for m in modules],
        "batches": batches,
        "note": "Estimación a partir de tasas medidas; el costo real depende del modelo y de cuánto haya que atacar.",
    }
