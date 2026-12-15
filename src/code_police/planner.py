"""Split a large project into modules and recommend an order and a cost for reviewing them.

A full review of a big application does not fit in one session of a normal
subscription. This planner, which reads code statically and spends no tokens:

1. groups the code into modules: each file that defines HTTP routes is a
   feature module, together with the local modules it imports; the shared
   security core (configuration, models, authentication, permissions) is a
   module of its own that goes with the first batch;
2. scores each module by risk (unguarded writes, uploads, raw SQL, outgoing
   requests, shell, ids in paths…) and puts authentication first;
3. estimates the cost of each module per review mode, from measured token
   rates, and groups modules into batches that fit a session budget.
"""

from __future__ import annotations

import ast
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path

from code_police.paths import read_regular
from code_police.surface import MAX_FILE_BYTES, Route, map_surface, source_files

# Tokens an agent spends per line of code reviewed, calibrated on measured runs over a deliberately
# vulnerable test app (6,500 lines in modules): fast ~165 K tokens, full ~450-490 K. Updated as new
# measurements come in.
# Fast mode reads within a fixed budget, so most of its cost is fixed (skill, brief, report).
TOKENS_PER_LINE = {"rapido": 10, "estandar": 20, "completo": 33}
SESSION_OVERHEAD = {"rapido": 100_000, "estandar": 150_000, "completo": 250_000}
SESSION_BUDGET = {"rapido": 250_000, "estandar": 350_000, "completo": 600_000}
MODULAR_THRESHOLD_LINES = 10_000

_CORE_NAMES = re.compile(r"(^|/)(config|settings|auth\w*|permissions?|security|models?|middleware|extensions|"
                         r"session\w*|jwt|tokens?)(\.py|/)", re.IGNORECASE)
_AUTH_PATH = re.compile(r"login|logout|signin|signup|register|registro|ingresar|salir|password|contrase|"
                        r"reset|token|session|oauth", re.IGNORECASE)
_GENERIC_STEMS = {"routes", "views", "urls", "__init__", "controllers", "handlers"}
_RISK_WEIGHTS = {"uploads": 3, "raw_sql": 3, "outbound_http": 3, "shell": 4, "deserialization": 4,
                 "template_from_string": 3, "dynamic_code": 4, "file_download": 2, "redirect_from_input": 2,
                 "archives": 3, "bulk_import": 2}
_NOT_CODE = re.compile(r"(^|/)(tests?|migrations|alembic|docs?|scripts)/")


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
    risk: int = 0
    est_tokens: dict[str, int] = field(default_factory=dict)


def _lines(path: Path) -> int:
    raw = read_regular(path, MAX_FILE_BYTES)
    return raw.count(b"\n") + (0 if raw.endswith(b"\n") else 1) if raw else 0


def _local_imports(root: Path, rel: str) -> list[str]:
    """Project files imported by a Python file (one level), as relative paths."""
    raw = read_regular(root / rel, MAX_FILE_BYTES)
    if not raw:
        return []
    try:
        tree = ast.parse(raw.decode("utf-8", "replace"))
    except (SyntaxError, ValueError):
        return []
    package = Path(rel).parent
    found = []
    for node in ast.walk(tree):
        names: list[str] = []
        if isinstance(node, ast.ImportFrom) and (node.module is not None or node.level):
            base_dir = package
            for _ in range(max(node.level - 1, 0)):
                base_dir = base_dir.parent
            if node.module is None:  # from . import helpers
                base = base_dir.as_posix()
                names = [f"{base}/{a.name}" if base != "." else a.name for a in node.names]
            else:
                base = node.module.replace(".", "/")
                if node.level:  # relative import
                    base = (base_dir / base).as_posix()
                names = [base] + [f"{base}/{a.name}" for a in node.names]
        elif isinstance(node, ast.Import):
            names = [a.name.replace(".", "/") for a in node.names]
        for name in names:
            for candidate in (f"{name}.py", f"{name}/__init__.py"):
                if (root / candidate).is_file() and candidate != rel and candidate not in found:
                    found.append(candidate)
    return found


def _python_files(root: Path):
    return [p for p in source_files(root) if p.suffix == ".py"]


def _module_name(rel: str) -> str:
    path = Path(rel)
    return path.parent.name if path.stem in _GENERIC_STEMS and path.parent.name else path.stem


def _score(module: Module, routes: list[Route]) -> None:
    touches = [t for r in routes for t in r.touches]
    module.flags = sorted(set(touches) & set(_RISK_WEIGHTS))
    module.unguarded_writes = sum(1 for r in routes if r.unguarded_write)
    module.ids_in_paths = sum(1 for r in routes if r.path_ids)
    module.auth = any(_AUTH_PATH.search(r.path) for r in routes)
    module.risk = (sum(_RISK_WEIGHTS.get(t, 0) for t in touches) + 3 * module.unguarded_writes
                   + module.ids_in_paths + len(routes) // 2 + (10 if module.auth else 0))


def _estimate(lines: int) -> dict[str, int]:
    return {mode: lines * rate for mode, rate in TOKENS_PER_LINE.items()}


def plan(root: Path, mode: str = "rapido", budget: int | None = None, surface=None) -> dict:
    root = root.resolve()
    budget = budget or SESSION_BUDGET[mode]
    surface = surface or map_surface(root)
    by_file: dict[str, list[Route]] = {}
    for route in surface.routes:
        by_file.setdefault(route.file, []).append(route)

    python_files = [p.relative_to(root).as_posix() for p in _python_files(root)]
    core_files = sorted(f for f in python_files if _CORE_NAMES.search(f) and not _NOT_CODE.search(f)
                        and f not in by_file)
    assigned = set(core_files)
    modules: list[Module] = []
    for rel, routes in by_file.items():
        files = [rel] + [f for f in _local_imports(root, rel) if f not in assigned and f not in by_file]
        assigned.update(files)
        module = Module(_module_name(rel), files, sum(_lines(root / f) for f in files), routes=len(routes))
        _score(module, routes)
        module.est_tokens = _estimate(module.lines)
        modules.append(module)

    # Two route files with the same generic name (admin/routes.py, admin/views.py): name them by path.
    names = [m.name for m in modules]
    for module in modules:
        if names.count(module.name) > 1:
            module.name = module.files[0].removesuffix(".py")
    modules.sort(key=lambda m: (not m.auth, -m.risk, m.name))
    core = Module("núcleo de seguridad (configuración, modelos, autenticación, permisos)", core_files,
                  sum(_lines(root / f) for f in core_files), core=True)
    core.est_tokens = _estimate(core.lines)

    total_lines = sum(_lines(root / f) for f in assigned)
    project_lines = sum(_lines(root / f) for f in python_files if not _NOT_CODE.search(f))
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
        "lines_in_modules": total_lines,
        "python_lines_total": project_lines,
        "estimated_tokens_whole_project": whole,
        "recommendation": "por módulos" if whole > budget or total_lines > MODULAR_THRESHOLD_LINES
        else "todo de una vez",
        "core": asdict(core),
        "modules": [asdict(m) for m in modules],
        "batches": batches,
        "note": "Estimación a partir de tasas medidas; el costo real depende del modelo y de cuánto haya que atacar.",
    }
