"""Fast mode: run the available scanners on the user's project and merge their results.

Writes, inside the project (``code-police-out/``, a real, git-ignored folder):

- ``findings.json``: all findings in one compact format (written atomically);
- ``raw/<tool>.json``: the untouched report of each tool (swapped in as a whole).

Safety and efficiency:

- Scanner binaries found in a ``PATH`` folder inside the scanned project are
  ignored: a repository cannot plant its own ``semgrep``.
- Gitleaks runs with a pinned configuration (its default rules), so a project's
  ``.gitleaks.toml`` cannot silently replace them; configuration and suppression
  files the project ships are reported instead, for the agent to review.
- The scanners run in parallel; framework detection reads manifests only.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from code_police import __version__, netblock, offline
from code_police.doctor import BLOCKED_ADVICE, TOOLS, blocked_by_system, tool_version
from code_police.findings import Finding, count_by_severity, deduplicate, sort_findings
from code_police.paths import (
    OUT_DIR,
    SKIP_DIRS,
    VENV_DIRS,
    atomic_write,
    find_tool,
    git_env,
    is_virtualenv,
    other_worktrees,
    out_dir,
    read_regular,
)
from code_police.redact import safe_line
from code_police.scanners import SCANNERS, Scanner, normalize_package, version_key
from code_police.stack import detect_frameworks

RAW_DIR = "raw"
FINDINGS_FILE = "findings.json"
PREVIOUS_FILE = "findings-anterior.json"  # the scan before the latest one, kept for `--compare-last`
MAX_REPORT_BYTES = 200_000_000

# Files with which a project can configure or silence the scanners.
SUPPRESSION_FILES = (".gitleaks.toml", ".gitleaksignore", ".semgrepignore", ".semgrep.yml", ".semgrep.yaml",
                     ".trivyignore", ".trivyignore.yaml", "trivy.yaml", "trivy-secret.yaml", "osv-scanner.toml")

# Gitleaks configuration used for every scan: the tool's default rules, never the project's.
# Paths are relative (Gitleaks runs with --source . from the project): Code Police's own output, dependencies
# and build folders are not the project's code.
_GITLEAKS_SKIP = "|".join(re.escape(d) for d in sorted(SKIP_DIRS | {OUT_DIR}))
GITLEAKS_CONFIG = f"""[extend]
useDefault = true

[allowlist]
description = "Code Police output, dependencies and build folders"
paths = ['''(^|/)({_GITLEAKS_SKIP})/''']
"""


@dataclass
class ToolRun:
    status: str  # "ok", "missing", "failed", "skipped", "no_data" (offline data not downloaded yet)
    version: str | None = None
    findings: int = 0
    error: str | None = None
    discarded_not_applicable: int | None = None
    discarded_elsewhere: int | None = None  # dependencies, builds, other worktrees

    def to_dict(self) -> dict:
        return {k: v for k, v in asdict(self).items() if v is not None}


@dataclass
class ScanResult:
    project: Path
    out_dir: Path
    tools: dict[str, ToolRun] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)
    suppressions: list[str] = field(default_factory=list)

    @property
    def summary(self) -> dict[str, int]:
        return count_by_severity(self.findings)

    @property
    def tool_alerts(self) -> int:
        """Alerts produced by the tools before repeated ones were merged."""
        return sum(run.findings for run in self.tools.values())

    def summary_with_totals(self) -> dict[str, int]:
        return {**self.summary, "tool_alerts": self.tool_alerts,
                "merged_by_code_police": self.tool_alerts - len(self.findings)}


def _tail(text: str, limit: int = 400) -> str:
    """The end of a scanner's error output, on one line and with secrets masked (errors can quote the code)."""
    text = " ".join((text or "").split())
    return safe_line(text if len(text) <= limit else "…" + text[-limit:])


def _version_args(command: str) -> tuple[str, ...]:
    return next((t.version_args for t in TOOLS if t.command == command), ("--version",))


def _run_one(scanner: Scanner, project: Path, raw_dir: Path, timeout: int) -> tuple[ToolRun, list[Finding]]:
    exe = find_tool(scanner.command, project)
    if exe is None:
        return ToolRun("missing"), []
    version = tool_version(exe, _version_args(scanner.command))

    env = dict(os.environ, SEMGREP_SEND_METRICS="off", **git_env())  # the repo's .git/config cannot run programs
    env["OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY"] = str(offline.osv_db_dir())
    with tempfile.TemporaryDirectory(prefix="code-police-") as tmp:
        out_file = Path(tmp) / "report.json"
        try:
            args = [exe, *scanner.build_args(project, out_file, version)]
        except offline.OfflineDataMissing as exc:
            return ToolRun("no_data", version, error=f"{exc}: ejecuta `code-police update` (descarga, con permiso "
                                                     "del usuario)"), []
        args = netblock.prefix(offline.data_dir()) + args  # macOS: the scanners cannot reach the network
        runs = [args]
        if scanner.command == "gitleaks":
            config = Path(tmp) / "gitleaks.toml"
            config.write_text(GITLEAKS_CONFIG, encoding="utf-8")
            args += ["--config", str(config)]
            if "--no-git" not in args:
                # In a git repo, Gitleaks reads the history only: a second pass reads the files as they are now,
                # including the ones not committed yet.
                tree_out = Path(tmp) / "report-tree.json"
                tree = [a if a != str(out_file) else str(tree_out) for a in args]
                cut = tree.index("--log-opts")
                runs.append(tree[:cut] + tree[cut + 2:] + ["--no-git"])
        findings: list[Finding] = []
        for i, run_args in enumerate(runs):
            report = out_file if i == 0 else Path(tmp) / "report-tree.json"
            try:
                proc = subprocess.run(run_args, cwd=project, capture_output=True, text=True, timeout=timeout,
                                      env=env, check=False)
            except subprocess.TimeoutExpired:
                return ToolRun("failed", version, error=f"Tardó más de {timeout} s"), []
            except OSError as exc:
                return ToolRun("failed", version, error=BLOCKED_ADVICE if blocked_by_system(exc) else str(exc)), []
            if proc.returncode not in scanner.ok_exit_codes:
                return ToolRun("failed", version, error=f"código {proc.returncode}: {_tail(proc.stderr)}"), []
            raw = read_regular(report, MAX_REPORT_BYTES)
            if not raw:
                continue
            shutil.copyfile(report, raw_dir / f"{scanner.command}{'' if i == 0 else '-archivos'}.json")
            try:
                findings += scanner.parse(json.loads(raw), project)
            except (ValueError, TypeError, AttributeError, KeyError) as exc:
                return ToolRun("failed", version, error=f"No se pudo leer el reporte: {exc}"), []
    return ToolRun("ok", version, findings=len(findings)), findings


_DIST_INFO = re.compile(r"^(?P<name>.+?)-(?P<version>\d[^-]*)\.(dist-info|egg-info)$")


def installed_python_packages(project: Path) -> dict[str, str]:
    """Package versions installed in the project's own virtualenv (read from ``*.dist-info`` folder names)."""
    found: dict[str, str] = {}
    venvs = {project / name for name in VENV_DIRS}
    venvs |= {d for d in project.iterdir() if d.is_dir() and is_virtualenv(d)}
    for venv in sorted(venvs):
        # lib/python3.X/site-packages on macOS and Linux, Lib/site-packages on Windows
        for site in [*venv.glob("lib/python*/site-packages"), venv / "Lib" / "site-packages"]:
            if not site.is_dir():
                continue
            for entry in site.iterdir():
                match = _DIST_INFO.match(entry.name)
                if match:
                    found.setdefault(normalize_package(match.group("name")), match.group("version"))
    return found


def _triage_dependencies(findings: list[Finding], installed: dict[str, str]) -> None:
    """Lower a transitive dependency finding to `info` when the version actually installed already has the fix."""
    for f in findings:
        if f.kind != "dependency" or not f.package:
            continue
        current = installed.get(normalize_package(f.package))
        if current is None:
            continue
        f.installed_version = current
        # Only transitive (unpinned) packages: a pinned vulnerable version would be installed again in production.
        if f.transitive and f.fixed_version and version_key(current) >= version_key(f.fixed_version):
            f.severity = "info"
            f.detail = f"La versión instalada en el entorno del proyecto ({current}) ya está corregida. " + f.detail


def _suppressions(project: Path) -> list[str]:
    return [name for name in SUPPRESSION_FILES if (project / name).exists()]


def run_scan(
    project: Path,
    *,
    only: set[str] | None = None,
    timeout: int = 600,
    scanners: tuple[Scanner, ...] = SCANNERS,
) -> ScanResult:
    project = project.resolve()
    if not project.is_dir():
        raise FileNotFoundError(f"No existe la carpeta {project}")
    folder = out_dir(project)
    result = ScanResult(project=project, out_dir=folder, suppressions=_suppressions(project))

    new_raw = Path(tempfile.mkdtemp(prefix=".raw-", dir=folder))
    try:
        selected = [s for s in scanners if only is None or s.command in only]
        with ThreadPoolExecutor(max_workers=max(1, len(selected))) as pool:
            runs = dict(zip([s.name for s in selected],
                            pool.map(lambda s: _run_one(s, project, new_raw, timeout), selected)))
        frameworks = detect_frameworks(project)
        others = other_worktrees(project)
        all_findings: list[Finding] = []
        for scanner in scanners:
            if scanner.name not in runs:
                result.tools[scanner.name] = ToolRun("skipped")
                continue
            run, findings = runs[scanner.name]
            kept = [f for f in findings if not _not_applicable(f, frameworks)]
            ours = [f for f in kept if not _elsewhere(f, others)]
            run.discarded_not_applicable = (len(findings) - len(kept)) or None
            run.discarded_elsewhere = (len(kept) - len(ours)) or None
            run.findings = len(ours)
            result.tools[scanner.name] = run
            all_findings.extend(ours)
        _triage_dependencies(all_findings, installed_python_packages(project))
        result.findings = sort_findings(deduplicate(all_findings))

        raw_dir = folder / RAW_DIR
        old_raw = folder / ".raw-old"
        shutil.rmtree(old_raw, ignore_errors=True)
        if raw_dir.exists():
            raw_dir.rename(old_raw)
        new_raw.rename(raw_dir)
        shutil.rmtree(old_raw, ignore_errors=True)
    finally:
        shutil.rmtree(new_raw, ignore_errors=True)
    write_findings(result)
    return result


# Semgrep rule prefixes tied to one framework. Their template rules (e.g. Django's
# "form without csrf_token") misfire on other frameworks' templates.
_FRAMEWORK_RULES = {"python.django.": "django", "python.flask.": "flask", "python.fastapi.": "fastapi",
                    "ruby.rails.": "rails", "php.laravel.": "laravel", "javascript.express.": "express",
                    "javascript.angular.": "angular", "typescript.angular.": "angular", "javascript.vue.": "vue"}
_TEMPLATE_SUFFIXES = (".html", ".htm", ".jinja", ".jinja2", ".j2", ".njk", ".hbs", ".erb", ".twig", ".blade.php")


def _elsewhere(finding: Finding, others: frozenset[str]) -> bool:
    """A finding in a folder that is not the project's code: dependencies, tools and builds (OSV-Scanner has no
    option to skip them, and Gitleaks' second pass reads every file) or another worktree of the repository."""
    path = finding.file or ""
    return any(part in SKIP_DIRS for part in path.split("/")[:-1]) or any(path.startswith(o + "/") for o in others)


def _not_applicable(finding: Finding, frameworks: set[str]) -> bool:
    if finding.tool != "semgrep" or not (finding.file or "").lower().endswith(_TEMPLATE_SUFFIXES):
        return False
    for prefix, framework in _FRAMEWORK_RULES.items():
        if finding.fingerprint.startswith(prefix):
            return framework not in frameworks
    return False


def _compare_key(f: dict) -> tuple:
    # Lines move when code is edited, so findings are matched by tool, rule and file.
    return (f.get("tool"), f.get("rule"), f.get("file"))


def compare(previous: dict, result: ScanResult) -> dict:
    if not isinstance(previous, dict) or not isinstance(previous.get("findings", []), list):
        raise ValueError("El archivo a comparar no es un findings.json de Code Police.")
    # A tool that did not run (or failed) in either scan says nothing about what was closed or opened.
    by_name = {s.name: s.command for s in SCANNERS}
    ran_before = {by_name.get(name, name) for name, run in (previous.get("tools") or {}).items()
                  if isinstance(run, dict) and run.get("status") == "ok"}
    ran_now = {by_name.get(name, name) for name, run in result.tools.items() if run.status == "ok"}
    comparable = ran_before & ran_now
    old = Counter(_compare_key(f) for f in previous.get("findings", [])
                  if isinstance(f, dict) and f.get("tool") in comparable)
    new = Counter(_compare_key(f.to_dict()) for f in result.findings if f.tool in comparable)

    def listing(counter: Counter) -> list[str]:
        return [f"{tool}:{rule} {file or '-'}" + (f" ×{n}" if n > 1 else "") for (tool, rule, file), n in
                sorted(counter.items(), key=lambda kv: str(kv[0]))]

    skipped = sorted((ran_before | ran_now) - comparable)
    data = {"new": listing(new - old), "closed": listing(old - new), "persistent": sum((old & new).values())}
    if skipped:
        data["not_compared"] = skipped  # ran in only one of the two scans
    return data


def _report(result: ScanResult) -> dict:
    data = {
        "code_police_version": __version__,
        "mode": "fast",
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "tools": {name: run.to_dict() for name, run in result.tools.items()},
        "summary": result.summary_with_totals(),
    }
    if result.suppressions:
        data["suppressions"] = result.suppressions
    return data


def write_findings(result: ScanResult) -> Path:
    data = {**_report(result), "findings": [f.to_dict() for f in result.findings]}
    target = result.out_dir / FINDINGS_FILE
    previous = read_regular(target, 50_000_000)
    if previous:
        atomic_write(result.out_dir / PREVIOUS_FILE, previous)
    return atomic_write(target, json.dumps(data, ensure_ascii=False, indent=2) + "\n")


def compact_dict(result: ScanResult, limit: int) -> dict:
    """Small summary for the agent: counts plus the most severe findings."""
    shown = result.findings[:max(0, limit)]
    data = _report(result)
    data.pop("generated_at")
    return {"findings_file": str(result.out_dir / FINDINGS_FILE), **data,
            "findings": [f.to_dict() for f in shown], "not_shown": len(result.findings) - len(shown)}
