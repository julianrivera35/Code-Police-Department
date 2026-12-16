"""Check which external tools are available on this machine.

Code Police orchestrates free, open-source scanners. None is strictly required:
when one is missing, the matching phase falls back to the agent's own review,
with less depth. `code-police doctor --json` gives the skill a compact summary.
"""

from __future__ import annotations

import re
import subprocess
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

from code_police.paths import find_tool


@dataclass(frozen=True)
class Tool:
    name: str
    command: str
    purpose: str
    modes: tuple[str, ...]
    install_macos: str
    install_other: str
    version_args: tuple[str, ...] = ("--version",)
    credit: str = ""  # author, license and project page: credit to the people who make the tool


TOOLS: tuple[Tool, ...] = (
    Tool(
        name="ripgrep",
        credit="Andrew Gallant · MIT o Unlicense · https://github.com/BurntSushi/ripgrep",
        command="rg",
        purpose="Opcional: hace más fiable `code-police graph callers` (graphify lo usa para comprobar llamadas)",
        modes=("rapido", "completo"),
        install_macos="brew install ripgrep",
        install_other="instálalo con el gestor de paquetes (paquete ripgrep)",
    ),
    Tool(
        name="graphify",
        credit="Graphify Labs · Apache-2.0 · https://github.com/Graphify-Labs/graphify",
        command="graphify",
        purpose="Mapa del código para proyectos grandes (entradas, datos, impacto de cambios)",
        modes=("rapido", "completo", "tests"),
        install_macos="uv tool install graphifyy  (o: pipx install graphifyy)",
        install_other="uv tool install graphifyy  (o: pipx install graphifyy)",
    ),
    Tool(
        name="Semgrep",
        credit="Semgrep, Inc. · LGPL-2.1 (sus reglas: Semgrep Rules License) · https://github.com/semgrep/semgrep",
        command="semgrep",
        purpose="Patrones peligrosos en el código (inyecciones, XSS, criptografía débil...)",
        modes=("rapido", "completo"),
        install_macos="brew install semgrep",
        install_other="pipx install semgrep",
    ),
    Tool(
        name="Gitleaks",
        credit="Zachary Rice · MIT · https://github.com/gitleaks/gitleaks",
        command="gitleaks",
        purpose="Contraseñas y claves en el código y en el historial de git",
        modes=("rapido", "completo"),
        install_macos="brew install gitleaks",
        install_other="https://github.com/gitleaks/gitleaks#installing",
        version_args=("version",),
    ),
    Tool(
        name="OSV-Scanner",
        credit="Google · Apache-2.0 · https://github.com/google/osv-scanner",
        command="osv-scanner",
        purpose="Librerías con vulnerabilidades conocidas",
        modes=("rapido", "completo"),
        install_macos="brew install osv-scanner",
        install_other="https://google.github.io/osv-scanner/installation/",
    ),
    Tool(
        name="Trivy",
        credit="Aqua Security · Apache-2.0 · https://github.com/aquasecurity/trivy",
        command="trivy",
        purpose="Docker, infraestructura y configuración insegura",
        modes=("rapido", "completo"),
        install_macos="brew install trivy",
        install_other="https://trivy.dev/latest/getting-started/installation/",
    ),
    Tool(
        name="Docker",
        credit="Docker, Inc. · https://www.docker.com",
        command="docker",
        purpose="Opcional: corre el Supabase local y las bases de prueba PostgreSQL o MySQL del modo completo "
                "(`code-police supabase start`, `code-police database start`)",
        modes=("completo",),
        install_macos="Docker Desktop: https://www.docker.com/products/docker-desktop/",
        install_other="https://docs.docker.com/engine/install/",
    ),
    Tool(
        name="Supabase CLI",
        credit="Supabase, Inc. y colaboradores · MIT · https://github.com/supabase/cli",
        command="supabase",
        purpose="Opcional, solo en proyectos Supabase: base local para probar las políticas RLS en el modo completo",
        modes=("completo",),
        install_macos="brew install supabase/tap/supabase",
        install_other="https://supabase.com/docs/guides/local-development/cli/getting-started",
    ),
    Tool(
        name="Nuclei",
        credit="ProjectDiscovery · MIT · https://github.com/projectdiscovery/nuclei",
        command="nuclei",
        purpose="Pruebas ya escritas contra la app corriendo (todavía no se usa: no hace falta instalarlo)",
        modes=("completo",),
        install_macos="brew install nuclei",
        install_other="https://docs.projectdiscovery.io/tools/nuclei/install",
        version_args=("-version",),
    ),
)

_VERSION_RE = re.compile(r"\d+\.\d+(?:\.\d+)?")
# Windows errors when the computer's protection (antivirus, application control) does not let a program open:
# access denied, flagged by the antivirus, blocked by a policy.
_BLOCKED_ERRORS = frozenset({5, 225, 226, 1260, 4551})
BLOCKED_ADVICE = ("Windows no deja abrirlo: lo bloquea la protección del equipo (por ejemplo, el antivirus de la "
                  "empresa), que a veces lo libera sola después de unos días. Si no, pídele a quien la administra que "
                  "lo permita; mientras tanto, esa parte la hace el agente leyendo el código, con menos profundidad")


@dataclass
class ToolStatus:
    name: str
    command: str
    found: bool
    version: str | None
    path: str | None
    purpose: str
    modes: tuple[str, ...]
    install: str
    credit: str = ""
    blocked: bool = False  # installed, but the computer's protection does not let it open


def blocked_by_system(exc: OSError) -> bool:
    return getattr(exc, "winerror", None) in _BLOCKED_ERRORS


def probe_tool(path: str, args: tuple[str, ...]) -> tuple[str | None, bool]:
    """The tool's version, and whether the computer's protection blocks it."""
    try:
        proc = subprocess.run(
            [path, *args], capture_output=True, text=True, timeout=10, check=False
        )
    except OSError as exc:
        return None, blocked_by_system(exc)
    except subprocess.TimeoutExpired:
        return None, False
    match = _VERSION_RE.search(proc.stdout + proc.stderr)
    return (match.group(0) if match else None), False


def tool_version(path: str, args: tuple[str, ...]) -> str | None:
    return probe_tool(path, args)[0]


def launcher_blocked() -> bool:
    """The `code-police` command pipx created is blocked by the computer's protection: Code Police still runs as
    `python -I -m code_police`, with the Python of its own environment."""
    launcher = find_tool("code-police", Path.cwd())
    return launcher is not None and probe_tool(launcher, ("--version",))[1]


def check_tools(tools: tuple[Tool, ...] = TOOLS) -> list[ToolStatus]:
    statuses = []
    for tool in tools:
        path = find_tool(tool.command, Path.cwd())
        install = tool.install_macos if sys.platform == "darwin" else tool.install_other
        version, blocked = probe_tool(path, tool.version_args) if path else (None, False)
        statuses.append(
            ToolStatus(
                name=tool.name,
                command=tool.command,
                found=path is not None,
                version=version,
                path=path,
                purpose=tool.purpose,
                modes=tool.modes,
                install=install,
                credit=tool.credit,
                blocked=blocked,
            )
        )
    return statuses


def as_json_dict(statuses: list[ToolStatus]) -> dict:
    return {"tools": [asdict(s) for s in statuses]}
