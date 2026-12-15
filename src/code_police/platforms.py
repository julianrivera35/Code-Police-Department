"""Agent platforms Code Police can install its skill into.

Each platform knows where its agent looks for skills, both per user (global)
and per project. New platforms are added here; the installer stays the same.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

SKILL_NAME = "code-police"


@dataclass(frozen=True)
class Platform:
    key: str
    display_name: str
    # Root of the agent's per-user config folder (e.g. ~/.claude).
    _config_root: Callable[[Path], Path]
    # Skills folder relative to a project root (e.g. .claude/skills).
    project_skills: Path
    # How the user invokes the skill in this agent.
    invocation: str

    def config_root(self, home: Path) -> Path:
        return self._config_root(home)

    def global_skill_dir(self, home: Path) -> Path:
        return self.config_root(home) / "skills" / SKILL_NAME

    def project_skill_dir(self, project: Path) -> Path:
        return project / self.project_skills / SKILL_NAME

    def detected(self, home: Path) -> bool:
        """True when the agent seems to be installed for this user."""
        return self.config_root(home).is_dir()


def _env_or(var: str, default: Path) -> Path:
    value = os.environ.get(var)
    return Path(value).expanduser() if value else default


PLATFORMS: dict[str, Platform] = {
    p.key: p
    for p in (
        Platform(
            key="claude",
            display_name="Claude Code",
            _config_root=lambda home: _env_or("CLAUDE_CONFIG_DIR", home / ".claude"),
            project_skills=Path(".claude") / "skills",
            invocation="/code-police",
        ),
        Platform(
            key="codex",
            display_name="Codex",
            _config_root=lambda home: _env_or("CODEX_HOME", home / ".codex"),
            project_skills=Path(".codex") / "skills",
            invocation="$code-police",
        ),
        Platform(
            key="agents",
            display_name="Agent Skills (formato genérico .agents/skills)",
            _config_root=lambda home: home / ".agents",
            project_skills=Path(".agents") / "skills",
            invocation="/code-police",
        ),
    )
}

DEFAULT_PLATFORM = "claude"


def get_platform(key: str) -> Platform:
    try:
        return PLATFORMS[key]
    except KeyError:
        valid = ", ".join(sorted(PLATFORMS))
        raise ValueError(f"Plataforma desconocida: {key!r}. Opciones: {valid}") from None
