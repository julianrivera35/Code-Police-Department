"""Scanner data kept on this machine, so scans never use the network.

Semgrep's rules and OSV-Scanner's vulnerability database are downloaded once, by ``code-police update`` and only
with the user's permission; after that every scan runs offline (and, on macOS, inside the system network block).
Gitleaks needs no data. Trivy is run only for misconfiguration and secrets, with its built-in checks: no database.
"""

from __future__ import annotations

import os
import subprocess
import tempfile
import urllib.request
from pathlib import Path

from code_police.paths import atomic_write, cache_home, ensure_private_dir, find_tool

SEMGREP_RULES_URL = "https://semgrep.dev/c/p/default"
DOWNLOAD_LIMIT = 50 * 1024 * 1024
UPDATE_TIMEOUT = 600


class OfflineDataMissing(RuntimeError):
    """A scanner cannot run offline until ``code-police update`` downloads its data."""


def data_dir() -> Path:
    return ensure_private_dir(cache_home() / "datos-escaneres")


def semgrep_rules() -> Path:
    return data_dir() / "semgrep-p-default.yml"


def osv_db_dir() -> Path:
    return data_dir() / "osv"


def trivy_cache() -> Path:
    return ensure_private_dir(data_dir() / "trivy")


def require_semgrep_rules() -> Path:
    rules = semgrep_rules()
    if not rules.is_file() or rules.stat().st_size == 0:
        raise OfflineDataMissing("faltan sus reglas locales")
    return rules


def require_osv_db() -> Path:
    folder = osv_db_dir()
    if not folder.is_dir() or not any(folder.rglob("*.zip")):
        raise OfflineDataMissing("falta su base local de vulnerabilidades")
    return folder


def status() -> dict[str, bool]:
    def present(check) -> bool:
        try:
            check()
            return True
        except OfflineDataMissing:
            return False
    return {"semgrep": present(require_semgrep_rules), "osv-scanner": present(require_osv_db)}


def _download(url: str) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": "code-police"})
    with urllib.request.urlopen(request, timeout=120) as response:  # noqa: S310 - fixed https URL
        data = response.read(DOWNLOAD_LIMIT + 1)
    if len(data) > DOWNLOAD_LIMIT:
        raise OSError("la descarga supera el límite de tamaño")
    return data


def update(project: Path) -> dict[str, str]:
    """Download what the scanners need to run offline. This is the only Code Police command that uses the network."""
    results: dict[str, str] = {}
    if find_tool("semgrep", project):
        try:
            rules = _download(SEMGREP_RULES_URL)
            if b"rules:" not in rules[:10_000]:
                raise OSError("la respuesta no parece un archivo de reglas")
            atomic_write(semgrep_rules(), rules, mode=0o600)
            results["semgrep"] = f"reglas descargadas ({len(rules) // 1024} KB)"
        except OSError as exc:
            results["semgrep"] = f"no se pudo descargar: {exc}"
    osv = find_tool("osv-scanner", project)
    if osv:
        # Downloads the databases of the ecosystems found in the project; only package names leave the machine.
        env = {**os.environ, "OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY": str(ensure_private_dir(osv_db_dir()))}
        with tempfile.TemporaryDirectory(prefix="code-police-") as tmp:
            command = [osv, "scan", "source", "--offline-vulnerabilities", "--download-offline-databases",
                       "--format", "json", "--output", str(Path(tmp) / "out.json"), "-r", str(project)]
            try:
                proc = subprocess.run(command, capture_output=True, text=True, timeout=UPDATE_TIMEOUT, env=env,
                                      stdin=subprocess.DEVNULL, check=False)
                ok = proc.returncode in (0, 1) and any(osv_db_dir().rglob("*.zip"))
                results["osv-scanner"] = "base de vulnerabilidades descargada" if ok else \
                    f"no se pudo descargar (código {proc.returncode})"
            except (OSError, subprocess.SubprocessError) as exc:
                results["osv-scanner"] = f"no se pudo descargar: {exc}"
    results["trivy"] = "no necesita descargas (usa sus comprobaciones integradas)"
    results["gitleaks"] = "no necesita descargas"
    return results
