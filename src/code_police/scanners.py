"""External scanners used by fast mode: how to call them and how to read them.

All of them analyse files on disk; none sends traffic to a running app. Raw
output goes to a temporary file outside the project and is then parsed into
`Finding`s (see findings.py).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from code_police import offline
from code_police.findings import SEVERITIES, Finding, normalize_severity, severity_from_cvss

# Folders scanners should not walk (our own output, dependencies, builds): the same list as every other command.
from code_police.paths import SKIP_DIRS, other_worktrees, read_regular

MAX_MANIFEST_BYTES = 5_000_000


@dataclass(frozen=True)
class Scanner:
    name: str  # same name as in doctor.TOOLS
    command: str
    build_args: Callable[[Path, Path, str | None], list[str]]  # (project, out_file, version)
    ok_exit_codes: tuple[int, ...]
    parse: Callable[[Any, Path], list[Finding]]


def _rel(path: str | None, project: Path) -> str | None:
    if not path:
        return None
    p = Path(path)
    if p.is_absolute():
        try:
            return p.resolve().relative_to(project.resolve()).as_posix()
        except ValueError:
            return p.as_posix()
    text = p.as_posix()
    return text[2:] if text.startswith("./") else text


def _first_sentence(text: str, limit: int = 140) -> str:
    text = " ".join((text or "").split())
    match = re.match(r"(.+?[.!?])(\s|$)", text)
    sentence = match.group(1) if match else text
    return sentence if len(sentence) <= limit else sentence[: limit - 1] + "…"


def _cwe_ids(values: Any) -> list[str]:
    if isinstance(values, str):
        values = [values]
    ids = []
    for value in values or []:
        match = re.search(r"CWE-\d+", str(value))
        if match and match.group(0) not in ids:
            ids.append(match.group(0))
    return ids


def _owasp_2025(values: Any) -> list[str]:
    """Keep only OWASP Top 10 2025 tags (tools mix 2017, 2021 and 2025)."""
    if isinstance(values, str):
        values = [values]
    return [str(v) for v in values or [] if ":2025" in str(v)]


def _major(version: str | None) -> int | None:
    try:
        return int((version or "").split(".")[0])
    except ValueError:
        return None


# --- Gitleaks: secrets in files and git history ------------------------------


def _gitleaks_args(project: Path, out: Path, version: str | None) -> list[str]:
    args = [
        "detect",
        "--source", ".",  # run from the project: relative paths, so the allowlist in the config matches
        "--report-format", "json",
        "--report-path", str(out),
        "--redact",
        "--exit-code", "0",
        "--no-banner",
    ]
    if not (project / ".git").exists():
        args.append("--no-git")
    else:
        # The repo's .git/config could define textconv or external diff programs that `git log -p` would run.
        args += ["--log-opts", "--full-history --all --no-textconv --no-ext-diff"]
    return args


def _parse_gitleaks(data: Any, project: Path) -> list[Finding]:
    findings = []
    for item in data or []:
        commit = item.get("Commit")
        if commit:
            detail = f"Encontrado en git (commit {commit[:8]}); puede seguir también en la versión actual del archivo"
        else:
            detail = "Encontrado en el archivo"
        findings.append(
            Finding(
                tool="gitleaks",
                rule=item.get("RuleID", "secret"),
                kind="secret",
                severity="high",
                title=item.get("Description") or "Secreto en el código",
                file=_rel(item.get("File"), project),
                line=item.get("StartLine"),
                detail=detail,
                cwe=["CWE-798"],
            )
        )
    return findings


# --- Semgrep: dangerous code patterns ----------------------------------------


def _semgrep_args(project: Path, out: Path, version: str | None) -> list[str]:
    rules = offline.require_semgrep_rules()  # local copy of p/default: no registry download, no metrics
    args = ["scan", "--config", str(rules), "--metrics", "off", "--disable-version-check", "--json",
            "--output", str(out), "--quiet"]
    for d in sorted(SKIP_DIRS | other_worktrees(project)):
        args += ["--exclude", d]
    return args + ["."]


def _registry_id(check_id: str) -> str:
    """Semgrep prefixes rules from a local file with that file's folder (``Users.me..cache.…``): drop it, so ids
    look like the registry's (``python.django.security.…``) and the framework filters keep working."""
    prefix = ".".join(offline.semgrep_rules().parent.parts[1:]) + "."
    return check_id[len(prefix):] if check_id.startswith(prefix) else check_id


# Semgrep rule categories that are not about security (performance, style...).
NON_SECURITY_CATEGORIES = {"performance", "best-practice", "maintainability", "correctness", "portability"}


def _parse_semgrep(data: Any, project: Path) -> list[Finding]:
    findings = []
    for item in (data or {}).get("results", []):
        extra = item.get("extra", {})
        meta = extra.get("metadata", {})
        rule = _registry_id(item.get("check_id", "semgrep"))
        if str(meta.get("category", "")).lower() in NON_SECURITY_CATEGORIES:
            continue
        findings.append(
            Finding(
                tool="semgrep",
                rule=rule.split(".")[-1],
                kind="secret" if "secret" in rule.lower() else "code",
                severity=normalize_severity(extra.get("severity")),
                title=_first_sentence(extra.get("message", rule)),
                file=_rel(item.get("path"), project),
                line=(item.get("start") or {}).get("line"),
                cwe=_cwe_ids(meta.get("cwe")),
                owasp=_owasp_2025(meta.get("owasp")),
                fingerprint=rule,
            )
        )
    return findings


# --- Trivy: misconfiguration (Docker, IaC, k8s) and secrets ------------------

# Checks that are good practice but not security issues: kept, as "info".
NOT_SECURITY = {"DS-0026", "DS026", "AVD-DS-0026"}  # Dockerfile without HEALTHCHECK


def _trivy_args(project: Path, out: Path, version: str | None) -> list[str]:
    args = ["fs", "--scanners", "misconfig,secret", "--format", "json", "--output", str(out), "--quiet",
            # offline: built-in checks, no database or check downloads; never the reviewed repo's trivy.yaml
            "--cache-dir", str(offline.trivy_cache()), "--skip-db-update", "--skip-java-db-update",
            "--skip-check-update", "--offline-scan", "--config", ""]
    for d in sorted(SKIP_DIRS):
        args += ["--skip-dirs", f"**/{d}"]  # a bare name skips only the top-level folder, not app/node_modules
    for d in sorted(other_worktrees(project)):
        args += ["--skip-dirs", d]
    return args + ["."]


def _parse_trivy(data: Any, project: Path) -> list[Finding]:
    findings = []
    for result in (data or {}).get("Results") or []:
        target = _rel(result.get("Target"), project)
        for m in result.get("Misconfigurations") or []:
            if m.get("Status", "FAIL") != "FAIL":
                continue
            findings.append(
                Finding(
                    tool="trivy",
                    rule=m.get("AVDID") or m.get("ID", "misconfig"),
                    kind="config",
                    severity="info" if {m.get("AVDID"), m.get("ID")} & NOT_SECURITY
                    else normalize_severity(m.get("Severity")),
                    title=m.get("Title") or _first_sentence(m.get("Message", "")),
                    file=target,
                    line=(m.get("CauseMetadata") or {}).get("StartLine") or None,
                    detail=_first_sentence(m.get("Message", ""), 200),
                )
            )
        for s in result.get("Secrets") or []:
            findings.append(
                Finding(
                    tool="trivy",
                    rule=s.get("RuleID", "secret"),
                    kind="secret",
                    severity=normalize_severity(s.get("Severity"), default="high"),
                    title=s.get("Title") or "Secreto en el código",
                    file=target,
                    line=s.get("StartLine"),
                    detail="Encontrado en el archivo",
                    cwe=["CWE-798"],
                )
            )
    return findings


# --- OSV-Scanner: dependencies with known vulnerabilities --------------------


def _osv_args(project: Path, out: Path, version: str | None) -> list[str]:
    offline.require_osv_db()  # the environment points OSV-Scanner at the local copy
    common = ["--format", "json", "--output", str(out), "-r", "."]
    major = _major(version)
    if major is not None and major < 2:
        return ["--experimental-offline", *common]
    return ["scan", "source", "--offline", *common]


def _fixed_versions(vuln: dict, package_name: str) -> list[str]:
    fixed = []
    for affected in vuln.get("affected") or []:
        if (affected.get("package") or {}).get("name") != package_name:
            continue
        for rng in affected.get("ranges") or []:
            if rng.get("type") not in ("ECOSYSTEM", "SEMVER"):
                continue  # GIT ranges give commit hashes, not versions a user can install
            for event in rng.get("events") or []:
                if "fixed" in event and event["fixed"] not in fixed:
                    fixed.append(event["fixed"])
    return fixed


def _preferred_id(ids: list[str]) -> str:
    for prefix in ("CVE-", "GHSA-"):
        for i in ids:
            if i.startswith(prefix):
                return i
    return ids[0] if ids else "osv"


_PRE_RANK = {"dev": 0, "a": 1, "alpha": 1, "b": 2, "beta": 2, "c": 3, "rc": 3, "pre": 3, "preview": 3}
_FINAL, _POST = 4, 5
_VERSION = re.compile(r"^[vV]?(?P<release>\d+(?:\.\d+)*)(?P<rest>.*)$")


def version_key(version: str) -> tuple:
    """Sort key for versions (PEP 440 and semver): 2.0.0rc1 < 2.0.0 < 2.0.0.post1; 1.10 > 1.9.

    Pre-releases (dev, a/alpha, b/beta, rc) sort before the release; a post or local build after it.
    """
    match = _VERSION.match(version.strip())
    if not match:
        return ((), (_FINAL, 0), version)
    release = tuple(int(p) for p in match.group("release").split("."))
    while len(release) > 1 and release[-1] == 0:
        release = release[:-1]  # 2.0.0 == 2.0
    rest = match.group("rest").lower().lstrip(".-_+")
    tag = re.match(r"([a-z]+)\.?(\d*)", rest)
    if not rest:
        stage = (_FINAL, 0)
    elif tag and tag.group(1) in _PRE_RANK:
        stage = (_PRE_RANK[tag.group(1)], int(tag.group(2) or 0))
    elif tag and tag.group(1) in ("post", "r", "rev"):
        stage = (_POST, int(tag.group(2) or 0))
    else:
        stage = (_FINAL, 0)
    return (release, stage, "")


def normalize_package(name: str) -> str:
    """PyPI-style name normalization (PEP 503): Flask_Login, flask.login, flask-login are the same."""
    return re.sub(r"[-_.]+", "-", name.lower())


def _manifest_names(project: Path, source: str | None) -> str | None:
    """Normalized text of the manifest, to tell direct from transitive packages."""
    if not source:
        return None
    path = project / source if not Path(source).is_absolute() else Path(source)
    raw = read_regular(path, MAX_MANIFEST_BYTES)  # never through a symlink, never a FIFO
    return normalize_package(raw.decode("utf-8", "replace")) if raw is not None else None


def _parse_osv(data: Any, project: Path) -> list[Finding]:
    """One finding per vulnerable package (not per vulnerability), to keep reports short."""
    findings = []
    for result in (data or {}).get("results") or []:
        source = _rel((result.get("source") or {}).get("path"), project)
        manifest = _manifest_names(project, source)
        for pkg in result.get("packages") or []:
            info = pkg.get("package") or {}
            name, version = info.get("name", "?"), info.get("version", "?")
            vulns = {v.get("id"): v for v in pkg.get("vulnerabilities") or []}
            groups = pkg.get("groups") or [{"ids": [i]} for i in vulns]
            if not groups:
                continue

            entries = []  # (severity, preferred id, vuln)
            fixed: set[str] = set()
            cwe: list[str] = []
            for group in groups:
                ids = list(group.get("ids") or []) + list(group.get("aliases") or [])
                vuln = next((vulns[i] for i in group.get("ids") or [] if i in vulns), {})
                entries.append((severity_from_cvss(group.get("max_severity")), _preferred_id(ids), vuln))
                fixed.update(_fixed_versions(vuln, name))
                for c in _cwe_ids((vuln.get("database_specific") or {}).get("cwe_ids")):
                    if c not in cwe:
                        cwe.append(c)
            entries.sort(key=lambda e: SEVERITIES.index(e[0]))

            worst_severity, worst_id, worst_vuln = entries[0]
            counts = {sev: sum(1 for e in entries if e[0] == sev) for sev in SEVERITIES}
            count_text = ", ".join(f"{n} {sev}" for sev, n in counts.items() if n)
            noun = "vulnerabilidad conocida" if len(entries) == 1 else "vulnerabilidades conocidas"
            parts = [f"{len(entries)} {noun} ({count_text})."]
            summary = _first_sentence(worst_vuln.get("summary", ""), 160)
            parts.append(f"Más grave: {worst_id}" + (f" ({summary.rstrip('.')})." if summary else "."))
            latest = max(fixed, key=version_key) if fixed else None
            if latest:
                parts.append(f"Actualizar a {latest} o superior corrige todas las que tienen arreglo.")
            other_ids = [e[1] for e in entries[1:6]]
            if other_ids:
                more = len(entries) - 1 - len(other_ids)
                parts.append("Otras: " + ", ".join(other_ids) + (f" y {more} más." if more else "."))

            transitive = manifest is not None and not re.search(
                rf"(^|[^a-z0-9-]){re.escape(normalize_package(name))}([^a-z0-9-]|$)", manifest
            )
            if transitive:
                parts.insert(0, "Dependencia transitiva: no está en el archivo, la versión la resolvió OSV-Scanner.")
            kind_text = " transitiva" if transitive else ""
            findings.append(
                Finding(
                    tool="osv-scanner",
                    rule=f"{info.get('ecosystem', '?')}/{name}",
                    kind="dependency",
                    severity=worst_severity,
                    title=f"Dependencia{kind_text} vulnerable: {name}@{version} ({info.get('ecosystem', '?')})",
                    file=source,
                    detail=" ".join(parts),
                    cwe=cwe[:5],
                    package=name, version=version, fixed_version=latest, transitive=transitive,
                )
            )
    return findings


SCANNERS: tuple[Scanner, ...] = (
    Scanner("Gitleaks", "gitleaks", _gitleaks_args, (0,), _parse_gitleaks),
    Scanner("Semgrep", "semgrep", _semgrep_args, (0, 1), _parse_semgrep),
    Scanner("Trivy", "trivy", _trivy_args, (0,), _parse_trivy),
    # 1 = vulnerabilities found, 128 = no package manifests found.
    Scanner("OSV-Scanner", "osv-scanner", _osv_args, (0, 1, 128), _parse_osv),
)
