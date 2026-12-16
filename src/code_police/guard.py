"""Local-only enforcement. Every byte Code Police sends to a running app goes through here.

Layers implemented in this module:

1. Strict addresses. Only literal loopback IPs (127.0.0.0/8, ::1) and the exact
   name "localhost" are accepted; "localhost" is turned into 127.0.0.1 without any
   DNS lookup. Anything else (domains, private network IPs, decimal or short IP
   forms, IPv6 zone ids, user:pass@host tricks) is refused.
2. Own service only. A `LocalTarget` is tied to the single port of the service
   Code Police started. Other services on the same machine (the user's real
   database admin, other apps) are out of scope too.
3. Guarded HTTP client. No proxies (proxy environment variables are ignored,
   since a proxy would carry traffic elsewhere), and every redirect is checked
   before it is followed.
4. Process lockdown. `lockdown()` installs a Python audit hook, which cannot be
   removed, that blocks any socket connection, datagram or name lookup to
   something that is not loopback (Unix sockets included), whatever library
   tries it.

The audit hook covers this Python process only. Programs Code Police starts (the
app under test, its setup commands, the scanners) are confined separately: by the
system network block where the OS offers one (``netblock``, macOS) and by a
Python-level hook loaded into the app (``netguard``).
"""

from __future__ import annotations

import ipaddress
import socket
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Iterable


class LocalOnlyError(PermissionError):
    """Raised whenever something would reach beyond this machine's loopback."""


_LOCALHOST_NAMES = {"localhost"}
_SCHEMES = {"http", "https"}


def check_address(host: str) -> str:
    """Return a literal loopback IP for `host`, or raise LocalOnlyError.

    Never performs DNS: only "localhost" and literal loopback IPs are accepted.
    """
    if not isinstance(host, str) or not host:
        raise LocalOnlyError("Dirección vacía o inválida.")
    candidate = host.strip()
    if candidate.startswith("[") and candidate.endswith("]"):
        candidate = candidate[1:-1]
    if candidate.lower() in _LOCALHOST_NAMES:
        return "127.0.0.1"
    if "%" in candidate:
        raise LocalOnlyError(f"{host!r}: no se permiten identificadores de zona IPv6.")
    try:
        ip = ipaddress.ip_address(candidate)
    except ValueError:
        raise LocalOnlyError(
            f"{host!r} no es una dirección local. Code Police solo trabaja con 127.0.0.1, ::1 o localhost."
        ) from None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        raise LocalOnlyError(f"{host!r}: no se permiten direcciones IPv4 mapeadas en IPv6.")
    if not ip.is_loopback:
        raise LocalOnlyError(f"{host!r} no es una dirección de este computador (loopback).")
    return str(ip)


def check_url(url: str, allowed_ports: Iterable[int] | None = None, allowed_hosts: Iterable[str] | None = None,
              allowed_schemes: Iterable[str] | None = None) -> str:
    """Validate a URL and return it with its host replaced by a literal loopback IP.

    ``allowed_*`` pin the URL to one service: a redirect to the same port on
    another loopback address or with another scheme is refused.
    """
    try:
        parts = urllib.parse.urlsplit(url)
        port = parts.port
    except ValueError as exc:
        raise LocalOnlyError(f"URL inválida: {exc}") from None
    if parts.scheme.lower() not in _SCHEMES:
        raise LocalOnlyError(f"Esquema no permitido: {parts.scheme!r}. Solo http y https.")
    if "@" in parts.netloc:
        raise LocalOnlyError("No se permiten usuario o contraseña dentro de la URL.")
    if parts.hostname is None:
        raise LocalOnlyError("La URL no tiene dirección.")
    ip = check_address(parts.hostname)
    if port is None:
        port = 443 if parts.scheme.lower() == "https" else 80
    if allowed_ports is not None and port not in set(allowed_ports):
        raise LocalOnlyError(f"El puerto {port} no pertenece al servicio que Code Police inició.")
    if allowed_hosts is not None and ip not in set(allowed_hosts):
        raise LocalOnlyError(f"La dirección {ip} no es la del servicio que Code Police inició.")
    if allowed_schemes is not None and parts.scheme.lower() not in set(allowed_schemes):
        raise LocalOnlyError(f"El esquema {parts.scheme} no es el del servicio que Code Police inició.")
    host = f"[{ip}]" if ":" in ip else ip
    return urllib.parse.urlunsplit((parts.scheme.lower(), f"{host}:{port}", parts.path, parts.query, ""))


def free_local_port() -> int:
    """A free TCP port on 127.0.0.1, for a service Code Police is about to start."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def local_port_answers(port: int, timeout: float = 2.0) -> bool:
    """Something accepts connections on 127.0.0.1:port (a service Code Police started): only that address."""
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=timeout):
            return True
    except OSError:
        return False


@dataclass(frozen=True)
class LocalTarget:
    """The one service Code Police started and is allowed to test."""

    port: int
    scheme: str = "http"
    host: str = "127.0.0.1"

    def __post_init__(self) -> None:
        object.__setattr__(self, "host", check_address(self.host))
        if self.scheme not in _SCHEMES:
            raise LocalOnlyError(f"Esquema no permitido: {self.scheme!r}")
        if not (0 < int(self.port) < 65536):
            raise LocalOnlyError(f"Puerto inválido: {self.port}")

    @property
    def base_url(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"{self.scheme}://{host}:{self.port}"

    def url(self, path: str) -> str:
        """Build a URL for a path on this target. `path` can never change the host."""
        if not path.startswith("/") or path.startswith("//") or "\\" in path:
            raise LocalOnlyError(f"Ruta no permitida: {path!r}. Debe empezar con una sola '/'.")
        if any(ord(c) < 0x20 for c in path):
            raise LocalOnlyError("La ruta contiene caracteres de control.")
        return self.pin(self.base_url + path)

    def pin(self, url: str) -> str:
        """Validate that ``url`` points exactly at this target (host, port and scheme)."""
        return check_url(url, allowed_ports={self.port}, allowed_hosts={self.host}, allowed_schemes={self.scheme})


@dataclass
class Response:
    status: int
    headers: dict[str, str]
    body: bytes
    url: str
    redirects: list[str] = field(default_factory=list)
    set_cookies: list[str] = field(default_factory=list)  # every Set-Cookie header, in order


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401
        return None  # we follow redirects ourselves, after checking them


_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
MAX_BODY = 5 * 1024 * 1024  # bytes read from any response; the rest is discarded


def _cookie_pairs(set_cookies: list[str]) -> dict[str, str | None]:
    """name -> value from Set-Cookie headers (None means the cookie was deleted)."""
    pairs: dict[str, str | None] = {}
    for header in set_cookies:
        name, _, value = header.split(";", 1)[0].partition("=")
        lowered = header.lower()
        deleted = value == "" or "max-age=0" in lowered or "expires=thu, 01 jan 1970" in lowered
        if name.strip():
            pairs[name.strip()] = None if deleted else value
    return pairs


def update_jar(jar: dict[str, str], set_cookies: list[str]) -> None:
    for name, value in _cookie_pairs(set_cookies).items():
        if value is None:
            jar.pop(name, None)
        else:
            jar[name] = value


def local_request(
    target: LocalTarget,
    path: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    timeout: float = 15.0,
    max_redirects: int = 5,
    follow_redirects: bool = True,
    cookie_jar: dict[str, str] | None = None,
) -> Response:
    """Send one HTTP request to `target`, following only redirects that stay on it.

    With ``cookie_jar``, cookies set on any hop (including a 302 after a login)
    are stored in the jar and sent on the following hops.
    """
    url = target.url(path)
    followed: list[str] = []
    all_cookies: list[str] = []
    base_headers = {k: v for k, v in (headers or {}).items() if cookie_jar is None or k.lower() != "cookie"}
    while True:
        hop_headers = dict(base_headers)
        if cookie_jar:
            hop_headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in cookie_jar.items())
        request = urllib.request.Request(url, data=body, method=method, headers=hop_headers)
        try:
            with _OPENER.open(request, timeout=timeout) as resp:
                cookies = resp.headers.get_all("Set-Cookie") or []
                all_cookies += cookies
                if cookie_jar is not None:
                    update_jar(cookie_jar, cookies)
                return Response(resp.status, dict(resp.headers.items()), resp.read(MAX_BODY), url, followed,
                                all_cookies)
        except urllib.error.HTTPError as err:
            cookies = err.headers.get_all("Set-Cookie") or []
            all_cookies += cookies
            if cookie_jar is not None:
                update_jar(cookie_jar, cookies)
            location = err.headers.get("Location") if err.code in (301, 302, 303, 307, 308) else None
            if location is None or not follow_redirects:
                return Response(err.code, dict(err.headers.items()), err.read(MAX_BODY), url, followed,
                                all_cookies)
            err.close()
            if len(followed) >= max_redirects:
                raise LocalOnlyError(f"Demasiadas redirecciones (más de {max_redirects}).") from None
            url = target.pin(urllib.parse.urljoin(url, location))  # raises if it leaves the target
            followed.append(url)
            if err.code == 303 or (err.code in (301, 302) and method != "HEAD"):
                method, body = "GET", None


# --- Process lockdown ---------------------------------------------------------

_LOCKED = False


def _is_loopback_literal(host: object) -> bool:
    if isinstance(host, bytes):
        host = host.decode("ascii", "replace")
    if not isinstance(host, str) or host.strip("[]").lower() in _LOCALHOST_NAMES:
        # At connect time only literal IPs are accepted: a name could resolve anywhere.
        return False
    try:
        check_address(host)
    except LocalOnlyError:
        return False
    return True


# Ways to run code outside this process's audit hook (child processes, native libraries).
_BLOCKED_AFTER_LOCKDOWN = frozenset({"subprocess.Popen", "os.system", "os.exec", "os.posix_spawn", "os.spawn",
                                     "os.fork", "os.forkpty", "ctypes.dlopen", "pty.spawn"})


def _audit(event: str, args: tuple) -> None:
    if event in ("socket.connect", "socket.sendto", "socket.sendmsg"):
        address = args[-1]
        # Unix sockets are refused too: the Docker daemon's, for one, could start a container with network access.
        if address is None and event != "socket.connect":
            return  # send on an already-connected socket: its connect was checked
        host = address[0] if isinstance(address, tuple) and address else address
        if not _is_loopback_literal(host):
            raise LocalOnlyError(f"Code Police bloqueó una conexión a {host!r}: solo se permite este computador.")
    elif event in _BLOCKED_AFTER_LOCKDOWN:
        raise LocalOnlyError(f"Code Police bloqueó {event} durante las pruebas: ningún proceso nuevo ni "
                             "código nativo puede saltarse el bloqueo de red.")
    elif event in ("socket.getaddrinfo", "socket.gethostbyname", "socket.gethostbyaddr", "socket.getnameinfo"):
        host = args[0]
        if isinstance(host, tuple):  # getnameinfo receives (host, port)
            host = host[0] if host else None
        if host is None:
            return
        if isinstance(host, bytes):
            host = host.decode("ascii", "replace")
        try:
            check_address(host)
        except LocalOnlyError:
            raise LocalOnlyError(
                f"Code Police bloqueó la búsqueda de {host!r}: solo se permite este computador."
            ) from None


def lockdown() -> None:
    """Block, for the rest of this process, any network traffic that is not loopback.

    Irreversible by design: Python audit hooks cannot be removed.
    """
    global _LOCKED
    if _LOCKED:
        return
    sys.addaudithook(_audit)
    _LOCKED = True


def is_locked() -> bool:
    return _LOCKED
