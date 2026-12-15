"""Send one request to the app Code Police started, and keep the evidence.

Everything goes through code_police.guard (locked to loopback and to the app's
own port). Identities (`--as alice`) keep their own cookies, so access-control
attacks can be tried as different users. Every request and response is saved
under code-police-out/evidence/ for the report.
"""

from __future__ import annotations

import json
import re
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import urlencode

from code_police.guard import LocalTarget, local_request, lockdown, update_jar
from code_police.paths import atomic_write, create_exclusive
from code_police.redact import mask_cookie_for_display
from code_police.service import OUT, verify_running

BODY_PREVIEW = 1500
BODY_EVIDENCE = 20_000
BRIEF_HEADERS = ("content-type", "location")
SHOWN_HEADERS = BRIEF_HEADERS + ("content-security-policy", "x-frame-options", "x-content-type-options",
                                 "strict-transport-security", "server", "www-authenticate")


def jar_path(project: Path, identity: str) -> Path:
    safe = "".join(c for c in identity if c.isalnum() or c in "-_") or "anon"
    return project / OUT / "sessions" / f"{safe}.json"


def _load_jar(path: Path) -> dict[str, str]:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def _next_evidence(project: Path, label: str | None) -> Path:
    folder = project / OUT / "evidence"
    folder.mkdir(parents=True, exist_ok=True)
    existing = [int(m.group()) for p in folder.glob("[0-9][0-9][0-9][0-9]*.json") if (m := re.match(r"\d+", p.name))]
    number = max(existing, default=0) + 1
    tag = "".join(c for c in (label or "") if c.isalnum() or c in "-_")[:20]
    return folder / (f"{number:04d}-{tag}.json" if tag else f"{number:04d}.json")


_CSRF_INPUT = re.compile(
    r"<input[^>]*?name=[\"'](?P<name>csrf_token|csrfmiddlewaretoken|_token|authenticity_token|_csrf)[\"'][^>]*>",
    re.IGNORECASE,
)
_VALUE = re.compile(r"value=[\"'](?P<value>[^\"']*)[\"']", re.IGNORECASE)
_CSRF_META = re.compile(r"<meta[^>]*name=[\"']csrf-token[\"'][^>]*content=[\"'](?P<value>[^\"']+)[\"']", re.IGNORECASE)


def extract_csrf(html: str) -> tuple[str, str] | None:
    """(field name, token) from a form or a <meta name="csrf-token">, if present."""
    m = _CSRF_INPUT.search(html)
    if m:
        value = _VALUE.search(m.group(0))
        if value:
            return m.group("name"), value.group("value")
    meta = _CSRF_META.search(html)
    if meta:
        return "csrf_token", meta.group("value")
    return None


def _evidence(project, label, identity, method, path, request_headers, body, resp, elapsed_ms) -> Path:
    evidence = {
        "label": label,
        "identity": identity,
        "request": {"method": method, "path": path, "headers": request_headers,
                    "body": body.decode("utf-8", "replace") if body else None},
        "response": {"status": resp.status, "headers": resp.headers, "set_cookies": resp.set_cookies,
                     "redirects": resp.redirects, "elapsed_ms": elapsed_ms,
                     "body": resp.body[:BODY_EVIDENCE].decode("utf-8", "replace"),
                     "body_truncated": len(resp.body) > BODY_EVIDENCE},
    }
    payload = json.dumps(evidence, ensure_ascii=False, indent=2) + "\n"
    while True:
        evidence_file = _next_evidence(project, label)
        if create_exclusive(evidence_file, payload):
            return evidence_file


def send(
    project: Path,
    method: str,
    path: str,
    *,
    identity: str = "anon",
    headers: dict[str, str] | None = None,
    data: str | None = None,
    json_body: str | None = None,
    label: str | None = None,
    follow: bool = True,
    cookies: dict[str, str] | None = None,
    fresh: bool = False,
    csrf_from: str | None = None,
    find: str | None = None,
    parallel: int = 1,
    verbose: bool = False,
) -> dict:
    project = project.resolve()
    state = verify_running(project)
    lockdown()  # from here on, this process cannot reach anything but loopback
    target = LocalTarget(state.port)
    method = method.upper()
    if not 1 <= parallel <= 50:
        raise ValueError("--parallel debe estar entre 1 y 50.")
    pattern = re.compile(find) if find else None

    jar_file = jar_path(project, identity)
    jar = {} if fresh else _load_jar(jar_file)
    jar.update(cookies or {})

    def cookie_header() -> dict[str, str]:
        return {"Cookie": "; ".join(f"{k}={v}" for k, v in jar.items())} if jar else {}

    csrf_note = None
    if csrf_from:
        page = local_request(target, csrf_from, cookie_jar=jar)
        update_jar(jar, page.set_cookies)
        found = extract_csrf(page.body.decode("utf-8", "replace"))
        if found is None:
            raise ValueError(f"No se encontró un token CSRF en {csrf_from} (status {page.status}).")
        field_name, token = found
        csrf_note = f"token CSRF tomado de {csrf_from} (campo {field_name})"
        if data is not None or json_body is None:
            data = (data + "&" if data else "") + urlencode({field_name: token})
        headers = {**(headers or {}), "X-CSRFToken": token, "X-CSRF-Token": token}

    request_headers = dict(headers or {})
    user_cookie = any(k.lower() == "cookie" for k in request_headers)
    body: bytes | None = None
    if json_body is not None:
        json.loads(json_body)
        body = json_body.encode()
        request_headers.setdefault("Content-Type", "application/json")
    elif data is not None:
        body = data.encode()
        request_headers.setdefault("Content-Type", "application/x-www-form-urlencoded")
    if not user_cookie:
        request_headers.update(cookie_header())

    def one() -> tuple:
        started = time.perf_counter()
        jar_for_hops = None if user_cookie else dict(jar)
        resp = local_request(target, path, method=method, headers=request_headers, body=body,
                             follow_redirects=follow, cookie_jar=jar_for_hops)
        return resp, round((time.perf_counter() - started) * 1000)

    if parallel == 1:
        responses = [one()]
    else:
        with ThreadPoolExecutor(max_workers=parallel) as pool:
            responses = list(pool.map(lambda _: one(), range(parallel)))

    for resp, _ in responses:
        update_jar(jar, resp.set_cookies)
    atomic_write(jar_file, json.dumps(jar), mode=0o600)
    files = [_evidence(project, label, identity, method, path, request_headers, body, r, ms) for r, ms in responses]

    resp, elapsed_ms = responses[0]
    text = resp.body.decode("utf-8", "replace")
    result = {
        "status": resp.status,
        "elapsed_ms": elapsed_ms,
        "headers": {k: v for k, v in resp.headers.items()
            if k.lower() in (SHOWN_HEADERS if verbose else BRIEF_HEADERS)},
        "set_cookies": [mask_cookie_for_display(c) for c in resp.set_cookies],
        "redirects": resp.redirects,
        "body_bytes": len(resp.body),
        "evidence": str(files[0].relative_to(project)),
    }
    if pattern:
        result["matches"] = [line.strip()[:300] for line in text.splitlines() if pattern.search(line)][:20]
    else:
        result["body"] = text[:BODY_PREVIEW]
    if csrf_note:
        result["csrf"] = csrf_note
    if parallel > 1:
        statuses = [r.status for r, _ in responses]
        counts = {str(st): statuses.count(st) for st in sorted(set(statuses))}
        result["parallel"] = {"requests": parallel, "statuses": counts,
                              "evidence": [str(f.relative_to(project)) for f in files]}
    return result
