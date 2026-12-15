"""Common shape for findings from every scanner.

Each tool reports in its own format; parsers turn them into `Finding`s so the
agent reads one compact list instead of several raw reports (fewer tokens).
Code snippets are deliberately not stored: the agent opens file:line only when
it needs to, and secrets never travel through the summary.
"""

from __future__ import annotations

import hashlib
from collections import Counter
from dataclasses import asdict, dataclass, field

SEVERITIES = ("critical", "high", "medium", "low", "info")
_RANK = {s: i for i, s in enumerate(SEVERITIES)}

KINDS = ("secret", "dependency", "code", "config")


@dataclass
class Finding:
    tool: str
    rule: str
    kind: str  # one of KINDS
    severity: str  # one of SEVERITIES
    title: str
    file: str | None = None
    line: int | None = None
    detail: str = ""
    cwe: list[str] = field(default_factory=list)
    owasp: list[str] = field(default_factory=list)
    also_reported_by: list[str] = field(default_factory=list)
    package: str | None = None  # dependency findings: package name, version found, version that fixes all
    version: str | None = None
    fixed_version: str | None = None
    installed_version: str | None = None
    transitive: bool = False  # dependency resolved by the scanner, not declared in the project's manifest
    id: str = ""
    # Extra text that makes the id unique when the short rule name is ambiguous
    # (e.g. two Semgrep rules both called "tainted-sql-string"). Not exported.
    fingerprint: str = field(default="", repr=False)

    def __post_init__(self) -> None:
        if self.severity not in _RANK:
            raise ValueError(f"Gravedad inválida: {self.severity!r}")
        if self.kind not in KINDS:
            raise ValueError(f"Tipo inválido: {self.kind!r}")
        if not self.id:
            key = f"{self.tool}|{self.fingerprint or self.rule}|{self.file}|{self.line}"
            self.id = hashlib.sha256(key.encode()).hexdigest()[:10]

    def to_dict(self) -> dict:
        data = asdict(self)
        data.pop("fingerprint", None)
        return {k: v for k, v in data.items() if v not in (None, "", [])}

    def short(self) -> str:
        where = f"{self.file}:{self.line}" if self.file and self.line else (self.file or "-")
        return f"[{self.severity}] {self.title} ({self.tool}:{self.rule}) {where} #{self.id}"


def severity_from_cvss(score: str | float | None) -> str:
    try:
        value = float(score)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return "medium"
    if value >= 9.0:
        return "critical"
    if value >= 7.0:
        return "high"
    if value >= 4.0:
        return "medium"
    if value > 0:
        return "low"
    return "info"


def normalize_severity(raw: str | None, default: str = "medium") -> str:
    mapping = {
        "critical": "critical",
        "high": "high",
        "error": "high",
        "medium": "medium",
        "moderate": "medium",
        "warning": "medium",
        "low": "low",
        "info": "info",
        "informational": "info",
        "note": "info",
    }
    return mapping.get((raw or "").strip().lower(), default)


def deduplicate(findings: list[Finding]) -> list[Finding]:
    """Merge repeated alerts.

    - The same tool and rule name at the same file and line (e.g. two Semgrep
      rules both called "tainted-sql-string") become one finding.
    - Secrets reported by several tools at the same file and line become one.
    """
    seen: dict[tuple, Finding] = {}
    unique: list[Finding] = []
    for f in findings:
        if f.kind == "dependency":  # same package and version in several manifests
            key = (f.tool, f.rule, f.title)
            first = seen.get(key)
            if first is not None:
                if f.file and f.file != first.file and f.file not in first.detail:
                    first.detail = (first.detail + f" También en: {f.file}.").strip()
                continue
            seen[key] = f
            unique.append(f)
            continue
        key = (f.tool, f.rule, f.file, f.line)
        first = seen.get(key)
        if first is not None:
            if _RANK[f.severity] < _RANK[first.severity]:
                first.severity = f.severity
            first.cwe += [c for c in f.cwe if c not in first.cwe]
            first.owasp += [o for o in f.owasp if o not in first.owasp]
            continue
        seen[key] = f
        unique.append(f)

    merged: dict[tuple, Finding] = {}
    result: list[Finding] = []
    for f in unique:
        if f.kind == "secret" and f.file and f.line:
            key = (f.file, f.line)
            first = merged.get(key)
            if first is not None:
                if f.tool not in first.also_reported_by and f.tool != first.tool:
                    first.also_reported_by.append(f.tool)
                if _RANK[f.severity] < _RANK[first.severity]:
                    first.severity = f.severity
                continue
            merged[key] = f
        result.append(f)
    return result


def sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (_RANK[f.severity], f.kind, f.file or "", f.line or 0))


def count_by_severity(findings: list[Finding]) -> dict[str, int]:
    counts = Counter(f.severity for f in findings)
    return {s: counts.get(s, 0) for s in SEVERITIES}
