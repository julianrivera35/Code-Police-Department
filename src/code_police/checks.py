"""All the checklist's quick checks in one call: searches by checklist id.

Running the 51 searches one by one costs the agent one step each, and every
step re-sends the whole conversation. This module runs them together over the
project's own code (not tests, migrations or dependencies) and returns, per
checklist id, the first matching lines with secret-looking values masked.

A match means "look here", never "this is a problem"; no match means "probably
not applicable or not present", never "this is fine". The agent decides.
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass
from pathlib import Path

from code_police.paths import SKIP_DIRS, iter_files, read_regular
from code_police.redact import one_line, safe_line

MAX_FILE_BYTES = 500_000
MAX_MATCHES = 3
MAX_LINE_SCAN = 2000
LINE_WIDTH = 140
_EXCLUDED_DIRS = SKIP_DIRS | {"tests", "test", "migrations", "alembic", "fixtures", "docs", "examples"}
_SCANNED = {".py", ".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx", ".html", ".htm", ".jinja", ".jinja2", ".j2",
            ".vue", ".php", ".rb", ".go", ".java", ".cs", ".toml", ".cfg", ".ini", ".yml", ".yaml", ".json",
            ".txt", ".conf"}
_SCANNED_NAMES = {"Dockerfile", ".dockerignore", ".gitignore", ".flaskenv", "Procfile", "nginx.conf"}


@dataclass(frozen=True)
class Check:
    id: str
    pattern: str  # empty: the check is whether matching files exist
    files: str = ""  # regex on the relative path, to narrow where to look
    first: str = ""  # matches of this stronger pattern are listed before the others

    def compiled(self) -> re.Pattern:
        return re.compile(self.pattern)  # case-sensitive: code names; use (?i) inside a pattern when needed


CHECKS: tuple[Check, ...] = (
    Check("AC4", r"CORS\(|Access-Control-Allow-Origin|supports_credentials|allow_credentials"),
    Check("AC5", r"send_file|send_from_directory|safe_join|os\.path\.join\(.*request|\.extractall\(|ZipFile"),
    Check("CF1", r"\bDEBUG\s*=|debug\s*=\s*True|getenv\(\s*['\"]\w*(CONFIG|ENV)|environ\.get\(\s*['\"]\w*(CONFIG|ENV)"),
    Check("CF2", r"Content-Security-Policy|Strict-Transport-Security|X-Frame-Options|X-Content-Type-Options|nosniff"),
    Check("CF3", r"SESSION_COOKIE_\w+|REMEMBER_COOKIE_\w+|set_cookie\(|(?i:httponly|samesite)"),
    Check("CF4", r"_external\s*=\s*True|request\.host\b|request\.url_root|TRUSTED_HOSTS|SERVER_NAME"),
    Check("CF5", r"^\s*(FROM|USER|COPY|ADD)\b", files=r"(^|/)Dockerfile"),
    Check("SC2", "", files=r"(requirements[^/]*\.txt|poetry\.lock|Pipfile\.lock|package-lock\.json|yarn\.lock|"
                            r"pnpm-lock\.yaml|uv\.lock)$"),
    Check("SC3", r"(curl|wget)[^|\n]*\|\s*(ba)?sh"),
    Check("CR1", r"(?i:\bmd5\b|\bsha1\b)|hashlib\.|bcrypt|scrypt|argon2|generate_password_hash|check_password_hash"),
    Check("CR2", r"Fernet|\bAES\b|encrypt\(|\biv\s*=|nonce\s*="),
    Check("CR3", r"token\w*\s*=\s*(db\.)?Column|token_hash|hash_token|sha256\(.*token"),
    Check("CR4", r"['\"]http://(?!localhost|127\.0\.0\.1)"),
    Check("IN1", r"\btext\(|\.execute\(\s*f?['\"]|\.raw\(|order_by\(.*request|ORDER BY"),
    Check("IN2", r"subprocess|os\.system|\beval\(|\bexec\(|render_template_string|Template\("),
    Check("IN3", r"\|\s*safe\b|Markup\(|mark_safe|innerHTML|dangerouslySetInnerHTML|v-html|bleach|nh3|sanitiz"),
    Check("IN4", r"requests\.(get|post)|urlopen|httpx\.|getaddrinfo|ip_address\(|is_private|is_global|"
                 r"HTTPConnection"),
    Check("IN5", r"csv\.writer|text/csv|to_csv|startswith\(\s*\(?['\"][=+\-@]"),
    Check("DS1", r"(?i:\blimiter\b|rate_?limit|throttle|lockout|failed_login)"),
    Check("DS2", r"\.count\(\)|remaining|max_attempts|UniqueConstraint|with_for_update|IntegrityError"),
    Check("DS3", r"MAX_CONTENT_LENGTH|MAX_IMAGE\w*|Image\.open|ZipFile|max_size|quota|\.thumbnail\(",
          first=r"(?i:\bmax_?\w*\s*\*\s*\d|\d\s*\*\s*max_?\w+)|MAX_IMAGE_PIXELS\s*=\s*None"),
    Check("AU1", r"(?i:\blimiter\b|rate_?limit|failed_login|login_attempt|lockout|locked_until)"),
    Check("AU2", r"def logout|logout_user\(|session\.clear\(|session_token"),
    Check("AU3", r"REMEMBER_COOKIE_DURATION|PERMANENT_SESSION_LIFETIME|expires|max_age"),
    Check("AU4", r"(?i:ya existe|already (exists|registered|taken)|not found.*(user|email)|"
                 r"correo o contrase|invalid (email|credentials))"),
    Check("AU5", r"login_user\(|session\.clear\(|regenerate|session\.modified"),
    Check("AU6", r"reset_token|password_reset|itsdangerous|jwt\.decode|algorithms\s*="),
    # Seed commands and how the app picks its environment (FLASK_ENV, NODE_ENV, MYAPP_CONFIG…).
    Check("AU7", r"def seed|create_admin|demo|\b(?:FLASK|APP|NODE|RAILS)_ENV\b|DJANGO_SETTINGS_MODULE|"
                 r"\b[A-Z][A-Z0-9]*_CONFIG\b|app\.config\[['\"]ENV"),
    Check("IT1", r"pickle|yaml\.load\(|marshal\.loads|jsonpickle"),
    Check("IT2", r"hmac\.|compare_digest|(?i:x-\w*-signature)"),
    Check("IT3", r"mimetype|content_type|as_attachment|\.verify\(\)|filetype|magic\."),
    Check("LG1", r"\blogger\b|logging\.|app\.logger|current_app\.logger"),
    Check("EX1", r"except\s+\w*:\s*$"),
    Check("EX2", r"\.commit\(\)|\.rollback\(\)"),
    Check("EX3", r"errorhandler|traceback|str\(e\)|repr\(e\)"),
    Check("EX4", r"except[^:\n]*:\s*(pass|\.\.\.)\s*$"),
    Check("SE2", r"^\s*(SECRET_KEY|secret_key|JWT_SECRET|SIGNING_KEY)\s*[:=]|\.secret_key\s*=|"
                 r"config\[['\"](SECRET_KEY|JWT_SECRET)"),
    Check("SE3", "", files=r"(^|/)\.dockerignore$"),
    Check("SE4", r"(?i:\.env|\.db|secret|key)", files=r"(^|/)\.gitignore$"),
    Check("CC3", r"(TODO|FIXME|XXX|HACK).*(?i:secur|auth|csrf|token|password|permission)"),
)

# Seed data, CLI helpers and scripts match many searches without being the code that serves users:
# their matches are listed after the others.
_LOW_VALUE = re.compile(r"(^|/)(seed\w*|fixtures?|scripts?|cli|manage|conftest)(\.py|/)|(^|/)(static|vendor)/")


def mask_line(line: str) -> str:
    return safe_line(line, LINE_WIDTH).strip()


def _files(root: Path):
    for path in iter_files(root, _EXCLUDED_DIRS):
        if path.suffix.lower() in _SCANNED or path.name in _SCANNED_NAMES:
            yield path


_IMAGE_OPEN = re.compile(r"\bImage\.open\(")
_PIXEL_LIMIT = re.compile(r"MAX_IMAGE_PIXELS\s*=\s*(?!None)\S|\bwidth\s*\*\s*\w*\.?height\b|"
                          r"\.size\[0\]\s*\*\s*\w*\.?size\[1\]|\bw\s*\*\s*h\b")
_LOGOUT_NAME = re.compile(r"(?i)log_?out|sign_?out")
_INVALIDATES = re.compile(r"(?i)rotat|regenerat|revoke|invalidat|session_token|expire|delete|new_token")


def _pixel_hint(texts: list[tuple[str, list[str]]]) -> list[str]:
    """Images opened with Pillow and no pixel limit of the project's own (DS3)."""
    opened = [(rel, n) for rel, lines in texts for n, line in enumerate(lines, 1) if _IMAGE_OPEN.search(line)]
    if not opened or any(_PIXEL_LIMIT.search(line) for _, lines in texts for line in lines):
        return []
    rel, n = opened[0]
    return [f"aviso: {rel}:{n} abre imágenes sin límite propio de píxeles (ni Image.MAX_IMAGE_PIXELS ni "
            f"ancho × alto); Pillow solo rechaza por encima de ~179 millones de píxeles (≈700 MB al decodificar)"]


def _logout_hints(texts: list[tuple[str, list[str]]]) -> list[str]:
    """What each logout handler calls, and whether any call invalidates the session on the server (AU2)."""
    hints = []
    for rel, lines in texts:
        if not rel.endswith(".py"):
            continue
        try:
            tree = ast.parse("\n".join(lines))
        except (SyntaxError, ValueError):
            continue
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) or not _LOGOUT_NAME.search(node.name):
                continue
            calls = []
            body_nodes = (inner for statement in node.body for inner in ast.walk(statement))  # not the decorators
            for call in body_nodes:
                if isinstance(call, ast.Call):
                    func = call.func
                    name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
                    if name and name not in calls:
                        calls.append(name)
            # delete_cookie / set_cookie only touch the browser's copy: not an invalidation on the server.
            server_side = [c for c in calls if _INVALIDATES.search(c) and "cookie" not in c.lower()]
            verdict = (f"invalida con {', '.join(server_side)}" if server_side
                       else "ninguna invalida la sesión en el servidor (una cookie copiada seguiría valiendo)")
            prefix = "" if server_side else "aviso: "
            hints.append(f"{prefix}{rel}:{node.lineno} {node.name}() llama a {', '.join(calls[:8]) or 'nada'}; "
                         f"{verdict}")
    return hints[:3]


def run_checks(root: Path, ids: list[str] | None = None, max_matches: int = MAX_MATCHES) -> dict:
    root = root.resolve()
    selected = [c for c in CHECKS if not ids or c.id in ids]
    texts: list[tuple[str, list[str]]] = []
    for path in _files(root):
        raw = read_regular(path, MAX_FILE_BYTES)
        if raw is not None:
            texts.append((path.relative_to(root).as_posix(), raw.decode("utf-8", "replace").splitlines()))
    texts.sort(key=lambda item: (bool(_LOW_VALUE.search(item[0])), item[0]))
    results = {}
    for check in selected:
        pattern = check.compiled()
        where = re.compile(check.files) if check.files else None
        strong = re.compile(check.first) if check.first else None
        matches, strong_matches, total = [], [], 0
        for rel, lines in texts:
            if where is not None and not where.search(rel):
                continue
            if not check.pattern:
                total += 1
                if len(matches) < max_matches:
                    matches.append(one_line(rel))
                continue
            for number, full_line in enumerate(lines, 1):
                line = full_line[:MAX_LINE_SCAN]  # minified files: a long line must not stall the search
                if pattern.search(line) or (strong and strong.search(line)):
                    total += 1
                    shown = f"{one_line(rel)}:{number}: {mask_line(line)}"
                    if strong and strong.search(line):
                        strong_matches.append(shown)
                    else:
                        matches.append(shown)
        results[check.id] = {"total": total, "matches": (strong_matches + matches)[:max_matches]}
    for check_id, hint in (("DS3", _pixel_hint), ("AU2", _logout_hints)):
        if check_id in results:
            found = hint(texts)
            if found:
                results[check_id]["hints"] = found
    return {
        "note": ("Coincidencias para orientar la revisión: una coincidencia no es un problema y ninguna "
                 "coincidencia no significa que esté bien. Los ids sin búsqueda (`without_search`) se revisan "
                 "con la superficie (AC1-AC3, CC2), el escaneo (SC1, SE1) o leyendo el código (DS4, LG2, EN1, "
                 "EN2, CC1)."),
        "without_search": ["AC1", "AC2", "AC3", "DS4", "SC1", "SE1", "LG2", "EN1", "EN2", "CC1", "CC2"],
        "files_searched": len(texts),
        "checks": results,
    }
