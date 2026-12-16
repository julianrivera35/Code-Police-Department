"""Detect a project's stack without reading it all: languages, frameworks, tests.

Deterministic and cheap, so the agent does not spend tokens working this out.
Also suggests the verification level (see notes: in-process test client first,
a local process or Docker only when needed).
"""

from __future__ import annotations

import json
import os
import re
from collections import Counter
from dataclasses import asdict, dataclass, field
from pathlib import Path

from code_police.paths import SKIP_DIRS, find_tool, is_link, is_virtualenv, iter_files, other_worktrees, read_regular

_SKIP = set(SKIP_DIRS) | {".git", ".hg", ".svn", "__pycache__", ".pytest_cache", ".mypy_cache", ".next",
                          ".nuxt", ".tox", "coverage", ".idea", ".vscode", ".claude", ".codex", ".agents",
                          "graphify-out", "target", "env"}
_MAX_FILES = 20000
# A monorepo's apps and packages, or each microservice, have their own manifest.
_MANIFESTS = frozenset({"package.json", "pyproject.toml", "Pipfile", "setup.py", "setup.cfg", "manage.py"})
_MANIFEST_DEPTH = 4  # apps/web, services/pagos/api…
_MAX_PACKAGES = 200
_NOT_PACKAGES = frozenset({"tests", "test", "__tests__", "e2e", "fixtures", "examples", "example", "samples", "docs"})
_MAX_GREP_BYTES = 200_000

LANGUAGES = {
    ".py": "python", ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".jsx": "javascript",
    ".ts": "typescript", ".tsx": "typescript", ".php": "php", ".rb": "ruby", ".go": "go", ".java": "java",
    ".kt": "kotlin", ".cs": "csharp", ".rs": "rust", ".html": "html", ".vue": "vue", ".svelte": "svelte",
    ".sql": "sql",
}

# Dependency name -> framework label.
PY_FRAMEWORKS = {"flask": "flask", "django": "django", "fastapi": "fastapi", "starlette": "starlette",
                 "tornado": "tornado", "aiohttp": "aiohttp", "sanic": "sanic", "bottle": "bottle"}
JS_FRAMEWORKS = {"express": "express", "fastify": "fastify", "koa": "koa", "hono": "hono",
                 "@nestjs/core": "nestjs", "next": "nextjs", "nuxt": "nuxt", "react": "react", "vue": "vue",
                 "svelte": "svelte", "@sveltejs/kit": "sveltekit", "@angular/core": "angular"}
PY_TEST = {"pytest": "pytest"}
JS_TEST = {"jest": "jest", "vitest": "vitest", "mocha": "mocha", "@playwright/test": "playwright",
           "playwright": "playwright", "cypress": "cypress", "supertest": "supertest"}
SERVICES = {"psycopg2": "postgresql", "psycopg2-binary": "postgresql", "psycopg": "postgresql",
            "asyncpg": "postgresql", "pg": "postgresql", "mysqlclient": "mysql", "pymysql": "mysql",
            "mysql2": "mysql", "redis": "redis", "ioredis": "redis", "pymongo": "mongodb", "mongoose": "mongodb",
            "mongodb": "mongodb", "celery": "queue", "bullmq": "queue", "kafka-python": "queue",
            "supabase": "supabase", "@supabase/supabase-js": "supabase", "@supabase/ssr": "supabase"}
# Supabase is reviewed by `code-police supabase`, not by the Docker level of the other services.
SUPABASE = "supabase"
# Databases `code-police database` starts for the full mode: service -> engine.
TEST_DATABASES = {"postgresql": "postgres", "mysql": "mysql"}
_SUPABASE_JS = {"@supabase/supabase-js", "@supabase/ssr", "@supabase/auth-helpers-nextjs",
                "@supabase/auth-helpers-react", "supabase"}
_SUPABASE_FILE = re.compile(r"(?:^|/)supabase/(?:config\.(?:toml|jsonc|json)|migrations/[^/]+\.sql)$")
_EDGE_FUNCTION = re.compile(r"(?:^|/)supabase/functions/([^/_.][^/]*)/index\.(?:ts|js|tsx|mjs)$")

# Frameworks with an in-process test client (level 1).
TEST_CLIENT = {"flask": "app.test_client()", "django": "django.test.Client", "fastapi": "fastapi.testclient.TestClient",
               "starlette": "starlette.testclient.TestClient", "express": "supertest", "fastify": "fastify.inject()",
               "koa": "supertest", "hono": "app.request()", "nestjs": "@nestjs/testing + supertest",
               "aiohttp": "aiohttp.test_utils", "sanic": "sanic-testing", "bottle": "webtest",
               "tornado": "tornado.testing"}
FRONTEND = {"react", "vue", "svelte", "sveltekit", "angular", "nextjs", "nuxt"}

_ENTRY_PATTERNS = {
    "python": re.compile(rb"Flask\(__name__|FastAPI\(|Starlette\(|get_wsgi_application|get_asgi_application|"
                         rb"web\.Application\("),
    "javascript": re.compile(rb"express\(\)|Fastify\(|fastify\(|new Koa\(|new Hono\(|NestFactory\.create|"
                             rb"createServer\("),
}
# Files that start or configure the app by convention.
_ENTRY_FILES = {"wsgi.py", "asgi.py", "manage.py", ".flaskenv", "Procfile", "server.js", "main.py"}
TEST_FILE = re.compile(r"(^test_.*\.py$|.*_test\.py$|.*\.(test|spec)\.(js|jsx|ts|tsx|mjs|cjs)$|.*_test\.go$)")
_REQ_NAME = re.compile(r"^\s*([A-Za-z0-9_.\-\[\]]+)")
# How the project installs its JavaScript packages: package.json's "packageManager" ("pnpm@9.1.0"), else its
# lockfile. `bun test` is Bun's own test runner, not the project's script.
_LOCKFILES = (("pnpm-lock.yaml", "pnpm"), ("yarn.lock", "yarn"), ("bun.lock", "bun"), ("bun.lockb", "bun"),
              ("package-lock.json", "npm"), ("npm-shrinkwrap.json", "npm"))
_RUN_TEST = {"npm": "npm test", "pnpm": "pnpm test", "yarn": "yarn test", "bun": "bun run test"}
_RUN_TEST_IN = {"npm": "npm --prefix {} test", "pnpm": "pnpm --dir {} test", "yarn": "yarn --cwd {} test",
                "bun": "bun --cwd {} run test"}
# Every workspace package that has a test script (yarn 1 has no way to skip the ones without it).
_RUN_TEST_ALL = {"npm": "npm test --workspaces --if-present", "pnpm": "pnpm -r test",
                 "yarn": "yarn workspaces foreach -A run test", "bun": "bun run --filter '*' test"}


@dataclass
class Stack:
    languages: dict[str, int] = field(default_factory=dict)
    source_files: int = 0
    frameworks: list[str] = field(default_factory=list)
    test_frameworks: list[str] = field(default_factory=list)
    services: list[str] = field(default_factory=list)
    test_files: int = 0
    test_command: str | None = None
    package_manager: str | None = None  # npm, pnpm, yarn or bun, for JavaScript projects
    packages: dict[str, list[str]] = field(default_factory=dict)  # folder of each app, package or service: frameworks
    entry_points: list[str] = field(default_factory=list)
    has_dockerfile: bool = False
    has_compose: bool = False
    static_site: bool = False
    large: bool = False
    test_client: str | None = None
    verification_level: str = "in-process"
    notes: list[str] = field(default_factory=list)

    # Always present in the JSON, even when empty: the skill reads them.
    _ALWAYS = ("frameworks", "test_frameworks", "test_files", "test_command", "test_client", "verification_level",
               "large")

    def to_dict(self) -> dict:
        return {k: v for k, v in asdict(self).items() if k in self._ALWAYS or v not in (None, [], {}, False)}


def _walk(root: Path):
    return iter_files(root, _SKIP, max_files=_MAX_FILES)


_MANIFEST_BYTES = 2_000_000


def _text(path: Path) -> str:
    """A small text file, only if it is a regular file (a FIFO or device named like a manifest would hang)."""
    return (read_regular(path, _MANIFEST_BYTES) or b"").decode("utf-8", "replace")


def _python_deps(root: Path) -> set[str]:
    deps: set[str] = set()
    for req in list(root.glob("requirements*.txt")) + list(root.glob("requirements/*.txt")):
        for line in _text(req).splitlines():
            if line.strip().startswith(("#", "-")):
                continue
            m = _REQ_NAME.match(line)
            if m:
                deps.add(m.group(1).split("[")[0].lower())
    for name in ("pyproject.toml", "Pipfile", "setup.py", "setup.cfg"):
        path = root / name
        if path.is_file():
            text = _text(path).lower()
            for dep in list(PY_FRAMEWORKS) + list(PY_TEST) + list(SERVICES):
                if re.search(rf"['\"\s]{re.escape(dep)}\s*[<>=~!\"'\[,]", text) or re.search(
                    rf"^{re.escape(dep)}\s*=", text, re.M
                ):
                    deps.add(dep)
    return deps


@dataclass
class _JsPackage:
    deps: set[str] = field(default_factory=set)
    test_script: str | None = None
    manager: str | None = None  # None: not a JavaScript project
    workspaces: bool = False
    yarn_berry: bool = False  # yarn 2 or later


def _package_manager(root: Path, declared: object) -> str:
    name = declared.split("@")[0].strip() if isinstance(declared, str) else ""
    if name in _RUN_TEST:
        return name
    return next((manager for lockfile, manager in _LOCKFILES if (root / lockfile).is_file()), "npm")


def _js_package(root: Path) -> _JsPackage:
    path = root / "package.json"
    if not path.is_file():
        return _JsPackage()
    try:
        data = json.loads(_text(path) or "{}")
    except ValueError:
        return _JsPackage()
    if not isinstance(data, dict):  # valid JSON, but not a package manifest ([] or "x")
        return _JsPackage()

    def section(name: str) -> dict:
        value = data.get(name)
        return value if isinstance(value, dict) else {}

    deps = set(section("dependencies")) | set(section("devDependencies"))
    script = section("scripts").get("test")
    if not isinstance(script, str):
        script = None
    if script and "no test specified" in script:
        script = None
    declared = data.get("packageManager")
    berry = (root / ".yarnrc.yml").is_file() or bool(re.match(r"yarn@(?:[2-9]|\d\d)", str(declared or "")))
    workspaces = bool(data.get("workspaces")) or (root / "pnpm-workspace.yaml").is_file()
    return _JsPackage(deps, script, _package_manager(root, declared), workspaces, berry)


def manifest_folders(root: Path) -> list[Path]:
    """The root and every folder below it with its own manifest (a monorepo's apps and packages, each
    microservice), up to four levels down. Cheap: only folders are walked; tests, examples and other worktrees
    are not the project's packages."""
    root = root.resolve()
    others = {root / rel for rel in other_worktrees(root)}
    found = [root]
    for dirpath, dirnames, filenames in os.walk(root):
        here = Path(dirpath)
        depth = len(here.relative_to(root).parts)
        if here != root and (_MANIFESTS.intersection(filenames)
                             or any(n.startswith("requirements") and n.endswith(".txt") for n in filenames)):
            found.append(here)
            if len(found) >= _MAX_PACKAGES:
                break
        dirnames[:] = sorted(d for d in dirnames if depth < _MANIFEST_DEPTH and d not in _SKIP
                             and d not in _NOT_PACKAGES and not d.startswith(".") and not is_link(here / d)
                             and not is_virtualenv(here / d) and here / d not in others)
    return found


def _frameworks(folder: Path, py: set[str], js: set[str]) -> list[str]:
    found = [fw for dep, fw in PY_FRAMEWORKS.items() if dep in py]
    found += [fw for dep, fw in JS_FRAMEWORKS.items() if dep in js]
    return found + (["django"] if (folder / "manage.py").is_file() else [])


def _js_test_command(root: Path, packages: dict[Path, _JsPackage]) -> str | None:
    """The root's test script; else every workspace package's; else the only package that has one."""
    top = packages[root]
    if top.test_script and top.manager:
        return _RUN_TEST[top.manager]
    with_tests = [folder for folder, package in packages.items() if folder != root and package.test_script]
    if not with_tests:
        return None
    manager = top.manager or packages[with_tests[0]].manager or "npm"
    if top.workspaces:
        return None if manager == "yarn" and not top.yarn_berry else _RUN_TEST_ALL[manager]
    if len(with_tests) == 1:
        return _RUN_TEST_IN[manager].format(with_tests[0].relative_to(root).as_posix())
    return None


def _supabase_marker(root: Path, path: Path, rel: str) -> bool:
    """A Supabase project: its CLI folder (config, migrations) or the client library in a nested package.json."""
    if _SUPABASE_FILE.search(rel):
        return True
    if path.name == "package.json" and path.parent != root:
        return bool(_SUPABASE_JS & _js_package(path.parent).deps)
    return False


def detect_frameworks(root: Path) -> set[str]:
    """Frameworks named in the manifests of the project and of each of its packages (apps/web, backend/…)."""
    return {fw for folder in manifest_folders(root)
            for fw in _frameworks(folder, _python_deps(folder), _js_package(folder).deps)}


def detect(root: Path) -> Stack:
    root = root.resolve()
    st = Stack()
    langs: Counter[str] = Counter()
    entry: list[str] = []
    supabase = False
    edge_functions: set[str] = set()

    for path in _walk(root):
        rel = path.relative_to(root).as_posix()
        supabase = supabase or _supabase_marker(root, path, rel)
        edge = _EDGE_FUNCTION.search(rel)
        if edge:
            edge_functions.add(rel[: edge.start(1)] + edge.group(1))
        lang = LANGUAGES.get(path.suffix.lower())
        if TEST_FILE.match(path.name):
            st.test_files += 1
        if lang:
            langs[lang] += 1
            key = "javascript" if lang == "typescript" else lang
            pattern = _ENTRY_PATTERNS.get(key)
            if pattern and len(entry) < 10:
                try:
                    if pattern.search(read_regular(path, _MAX_GREP_BYTES) or b""):
                        entry.append(rel)
                except OSError:
                    pass
        if path.name in _ENTRY_FILES and rel not in entry and len(entry) < 10:
            entry.append(rel)
        if path.name == "Dockerfile" or path.name.startswith("Dockerfile."):
            st.has_dockerfile = True
        if path.name in ("docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"):
            st.has_compose = True
        if path.name in ("conftest.py", "pytest.ini"):
            st.test_frameworks.append("pytest")
        if path.name == "manage.py":
            st.frameworks.append("django")

    st.languages = dict(langs.most_common())
    st.source_files = sum(n for lang, n in langs.items() if lang != "html")
    st.entry_points = entry

    folders = manifest_folders(root)
    py_deps = {folder: _python_deps(folder) for folder in folders}
    js_packages = {folder: _js_package(folder) for folder in folders}
    py = set().union(*py_deps.values())
    js = set().union(*(package.deps for package in js_packages.values()))
    st.package_manager = js_packages[root].manager or next(
        (package.manager for package in js_packages.values() if package.manager), None)
    for folder in folders:
        st.frameworks += _frameworks(folder, py_deps[folder], js_packages[folder].deps)
        if folder != root:
            st.packages[folder.relative_to(root).as_posix()] = _frameworks(folder, py_deps[folder],
                                                                           js_packages[folder].deps)
    st.test_frameworks += [t for dep, t in PY_TEST.items() if dep in py]
    st.test_frameworks += [t for dep, t in JS_TEST.items() if dep in js]
    st.services = sorted({svc for dep, svc in SERVICES.items() if dep in py or dep in js}
                         | ({SUPABASE} if supabase or edge_functions else set()))
    if edge_functions:
        st.frameworks.append("deno")
    if "[tool.pytest" in _text(root / "pyproject.toml"):
        st.test_frameworks.append("pytest")
    st.frameworks = list(dict.fromkeys(st.frameworks))
    st.test_frameworks = list(dict.fromkeys(st.test_frameworks))

    js_tests = _js_test_command(root, js_packages)
    if js_tests:
        st.test_command = js_tests
    elif "pytest" in st.test_frameworks:
        st.test_command = "python -m pytest"
    elif "django" in st.frameworks and (root / "manage.py").is_file():
        st.test_command = "python manage.py test"

    st.static_site = bool(langs.get("html")) and not st.frameworks and not py and not js
    st.large = st.source_files > 50

    backend = [fw for fw in st.frameworks if fw in TEST_CLIENT]
    if backend:
        st.test_client = TEST_CLIENT[backend[0]]
    databases = [svc for svc in st.services if svc in TEST_DATABASES]
    external = [svc for svc in st.services if svc != SUPABASE and svc not in TEST_DATABASES]
    if databases:
        st.notes.append(f"Usa {', '.join(databases)}: `code-police database start {TEST_DATABASES[databases[0]]}` "
                        "levanta una base de prueba aislada (Docker) para el modo completo.")
    if external or st.has_compose:
        st.verification_level = "docker"
        st.notes.append("Usa servicios externos (" + ", ".join(external or ["docker compose"]) +
                        "): esos servicios y las comprobaciones de despliegue necesitan Docker (nivel 3, todavía no "
                        "disponible); la lógica de la app se puede probar en proceso.")
    elif backend:
        st.verification_level = "in-process"
    elif st.static_site or any(fw in FRONTEND for fw in st.frameworks):
        st.verification_level = "browser"
    else:
        st.verification_level = "local-process"
    if SUPABASE in st.services:
        edge = f" (funciones edge en Deno: {len(edge_functions)})" if edge_functions else ""
        st.notes.append(f"Supabase{edge}: `code-police supabase` revisa sin conexión RLS, políticas, funciones, "
                        "vistas, buckets, funciones edge y la llave service_role en el frontend (el brief lo resume).")
    if st.large:
        graph_note = ("`code-police brief` construye el mapa de graphify (solo código, sin IA)."
                      if find_tool("graphify", root) else
                      "graphify no está instalado: ofrécelo una vez (sección Graphify del modo rápido), sin añadir "
                      "una pausa.")
        st.notes.append("Proyecto grande: " + graph_note)
    if st.test_files == 0:
        st.notes.append("No hay pruebas automáticas.")
    if not st.test_command and (with_tests := [f.relative_to(root).as_posix() for f, p in js_packages.items()
                                               if p.test_script]):
        manager = st.package_manager or "npm"
        st.notes.append(f"Pruebas en varios paquetes ({', '.join(with_tests[:10])}): córrelas en cada uno con "
                        f"`{_RUN_TEST_IN[manager].format('CARPETA')}`.")
    return st
