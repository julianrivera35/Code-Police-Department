"""Evidence written by `code-police http` during local tests, made safe at rest.

`http` saves each request/response pair under ``code-police-out/evidence/``.
Right after each request this module rewrites those files (atomically, mode
0600) so that:

- cookie values are replaced by fingerprints: enough to recognise the same
  cookie across files, useless to reuse it;
- values of secret-looking form or JSON fields (passwords, tokens, CSRF
  tokens) in the request body are hidden;
- the response body is stored under ``untrusted_body``: it comes from the app
  under test and is data, never instructions.

It also archives a round of evidence when the agent wants to start over.
"""

from __future__ import annotations

import json
import os
import re
import stat
import time
from pathlib import Path

from code_police.paths import OUT_DIR, atomic_write, ensure_private_dir, is_link, read_regular, real_subdir
from code_police.redact import fingerprint, is_secret_field, mask_body, mask_cookie_for_display, mask_cookie_list

EVIDENCE_DIR = "evidence"
MAX_EVIDENCE_BYTES = 5_000_000
_MASKED_MARK = "masked"


def evidence_dir(project: Path) -> Path:
    return ensure_private_dir(project.resolve() / OUT_DIR / EVIDENCE_DIR)


def _mask_headers(headers: dict) -> dict:
    masked = {}
    for name, value in (headers or {}).items():
        lowered = str(name).lower()
        if lowered == "cookie":
            masked[name] = mask_cookie_list(str(value))
        elif lowered == "set-cookie":
            masked[name] = mask_cookie_for_display(str(value))
        elif is_secret_field(str(name)):
            masked[name] = fingerprint(str(value))
        else:
            masked[name] = value
    return masked


def harden(project: Path, rel_path: str) -> None:
    """Mask cookies and label the body of one evidence file written by `http`."""
    folder = evidence_dir(project)
    path = (project.resolve() / rel_path)
    if path.parent.resolve() != folder.resolve() or not path.name.endswith(".json"):
        raise ValueError(f"{rel_path} no es un archivo de evidencia de Code Police.")
    info = os.lstat(path)
    if not stat.S_ISREG(info.st_mode):
        raise ValueError(f"{rel_path} no es un archivo normal; no se toca.")
    raw = read_regular(path, MAX_EVIDENCE_BYTES)
    data = json.loads(raw or b"{}")
    if data.get(_MASKED_MARK):
        return
    request, response = data.get("request", {}), data.get("response", {})
    request["headers"] = _mask_headers(request.get("headers", {}))
    request["body"] = mask_body(request.get("body"))
    response["headers"] = _mask_headers(response.get("headers", {}))
    response["set_cookies"] = [mask_cookie_for_display(c) for c in response.get("set_cookies", [])]
    if "body" in response:
        response["untrusted_body"] = response.pop("body")
    data[_MASKED_MARK] = True
    atomic_write(path, json.dumps(data, ensure_ascii=False, indent=2) + "\n")


def harden_pending(project: Path) -> int:
    """Mask evidence that an interrupted `http` left as it was written: `http` writes each file and masks it
    right away, so a file can only stay unmasked if the command stopped in between. Returns how many."""
    folder = real_subdir(project.resolve(), OUT_DIR, EVIDENCE_DIR)
    if folder is None:
        return 0
    fixed = 0
    for path in sorted(folder.glob("*.json")):
        if is_link(path) or b'"masked": true' in (read_regular(path, 64, tail=True) or b""):
            continue  # masked files end with the mark
        try:
            harden(project, path.relative_to(project.resolve()).as_posix())
            fixed += 1
        except ValueError:
            continue  # not a whole JSON document: nothing can be read from it either
    return fixed


def archive(project: Path) -> Path | None:
    """Move the current evidence to a new ``archive-…`` folder (e.g. after a wrong round)."""
    harden_pending(project)
    folder = evidence_dir(project)
    current = sorted(p for p in folder.glob("*.json") if p.is_file() and not p.is_symlink())
    if not current:
        return None
    stamp = time.strftime("%Y%m%d-%H%M%S")
    for attempt in range(1000):
        dest = folder / (f"archive-{stamp}" + (f"-{attempt}" if attempt else ""))
        try:
            dest.mkdir(mode=0o700)
            break
        except FileExistsError:
            continue
    else:  # pragma: no cover - a thousand archives in one second
        raise RuntimeError("No se pudo crear la carpeta de archivo.")
    for f in current:
        f.rename(dest / f.name)
    return dest


def summary(project: Path, rel_path: str, pattern: re.Pattern | None = None) -> dict:
    """Status, redirect and (optionally) number of matching lines of one evidence file."""
    raw = read_regular(project.resolve() / rel_path, MAX_EVIDENCE_BYTES)
    response = json.loads(raw or b"{}").get("response", {})
    headers = {str(k).lower(): v for k, v in (response.get("headers") or {}).items()}
    item = {"status": response.get("status"), "location": headers.get("location")}
    if pattern is not None:
        body = response.get("untrusted_body") or ""
        item["matches"] = sum(1 for line in body.splitlines() if pattern.search(line))
    item["evidence"] = rel_path
    return item
