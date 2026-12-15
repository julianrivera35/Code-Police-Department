"""Attempts to get around the local-only rule. Every one of them must fail.

No test sends traffic outside this machine: "outside" addresses use
192.0.2.0/24 and example.invalid, which are reserved and never routed, and the
guard must refuse them before any connection is attempted.
"""

import json
import socket
import subprocess
import sys
import textwrap
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from code_police.guard import LocalOnlyError, LocalTarget, check_address, check_url, local_request

# --- Addresses -----------------------------------------------------------------


@pytest.mark.parametrize(
    "host,expected",
    [
        ("127.0.0.1", "127.0.0.1"),
        ("127.5.5.5", "127.5.5.5"),
        ("::1", "::1"),
        ("[::1]", "::1"),
        ("localhost", "127.0.0.1"),
        ("LocalHost", "127.0.0.1"),
    ],
)
def test_loopback_addresses_accepted(host, expected):
    assert check_address(host) == expected


@pytest.mark.parametrize(
    "host",
    [
        "example.com",
        "evil.example.invalid",
        "192.168.1.10",  # another machine on the home network
        "10.0.0.1",
        "172.16.0.1",
        "169.254.169.254",  # cloud metadata
        "0.0.0.0",
        "8.8.8.8",
        "2130706433",  # 127.0.0.1 written as a decimal number
        "0x7f000001",  # ... as hexadecimal
        "127.1",  # ... short form
        "0177.0.0.1",  # ... octal
        "::ffff:127.0.0.1",  # IPv4 mapped in IPv6
        "::ffff:8.8.8.8",
        "fe80::1%en0",  # zone id
        "localhost.",
        "localhost.example.invalid",
        "127.0.0.1.nip.io",  # public DNS name that resolves to 127.0.0.1
        "",
        " ",
    ],
)
def test_non_local_addresses_refused(host):
    with pytest.raises(LocalOnlyError):
        check_address(host)


# --- URLs -----------------------------------------------------------------------


def test_check_url_normalizes_to_literal_ip():
    assert check_url("http://localhost:8000/a?b=1#frag") == "http://127.0.0.1:8000/a?b=1"
    assert check_url("https://[::1]/x") == "https://[::1]:443/x"


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1@evil.example.invalid/",
        "http://evil.example.invalid#@127.0.0.1/",
        "http://evil.example.invalid\\@127.0.0.1/",
        "http://user:pass@127.0.0.1/",
        "ftp://127.0.0.1/",
        "file:///etc/passwd",
        "gopher://127.0.0.1:70/",
        "http://127.0.0.1:99999/",
        "http:///path-without-host",
        "//127.0.0.1/",
        "http://192.0.2.1/",
    ],
)
def test_bad_urls_refused(url):
    with pytest.raises(LocalOnlyError):
        check_url(url)


def test_port_must_belong_to_our_service():
    assert check_url("http://127.0.0.1:5000/", allowed_ports={5000})
    with pytest.raises(LocalOnlyError):
        check_url("http://127.0.0.1:5432/", allowed_ports={5000})  # e.g. the user's real database


# --- Target paths -----------------------------------------------------------------


@pytest.mark.parametrize(
    "path",
    ["//evil.example.invalid/x", "http://evil.example.invalid/", "relative", "/\\evil", "/a\r\nHost: x", ""],
)
def test_paths_cannot_change_host(path):
    with pytest.raises(LocalOnlyError):
        LocalTarget(5000).url(path)


def test_target_refuses_remote_host():
    with pytest.raises(LocalOnlyError):
        LocalTarget(80, host="192.0.2.1")
    assert LocalTarget(5000).url("/login?next=/") == "http://127.0.0.1:5000/login?next=/"


# --- HTTP client against a real local server ---------------------------------------


class _Handler(BaseHTTPRequestHandler):
    other_port = 1

    def do_GET(self):  # noqa: N802
        routes = {
            "/redir-local": "/ok",
            "/redir-out": "http://192.0.2.1/",
            "/redir-name": "http://evil.example.invalid/",
            "/redir-proto": "//evil.example.invalid/x",
            "/redir-port": f"http://127.0.0.1:{self.other_port}/",
            "/loop": "/loop",
        }
        if self.path in routes:
            self.send_response(302)
            self.send_header("Location", routes[self.path])
            self.end_headers()
            return
        self.send_response(200 if self.path in ("/", "/ok") else 404)
        self.end_headers()
        self.wfile.write(self.path.encode())

    def log_message(self, *args):
        pass


@pytest.fixture(scope="module")
def server():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield LocalTarget(httpd.server_address[1])
    httpd.shutdown()


def test_request_to_own_service(server):
    resp = local_request(server, "/")
    assert resp.status == 200 and resp.body == b"/"


def test_local_redirect_followed(server):
    resp = local_request(server, "/redir-local")
    assert resp.status == 200 and resp.body == b"/ok"
    assert resp.redirects == [server.url("/ok")]


@pytest.mark.parametrize("path", ["/redir-out", "/redir-name", "/redir-proto", "/redir-port"])
def test_redirects_leaving_the_service_refused(server, path):
    with pytest.raises(LocalOnlyError):
        local_request(server, path)


def test_redirect_loop_stops(server):
    with pytest.raises(LocalOnlyError):
        local_request(server, "/loop", max_redirects=3)


def test_proxy_environment_is_ignored(server, monkeypatch):
    for var in ("HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"):
        monkeypatch.setenv(var, "http://192.0.2.1:9")
    monkeypatch.delenv("NO_PROXY", raising=False)
    monkeypatch.delenv("no_proxy", raising=False)
    resp = local_request(server, "/", timeout=3)
    assert resp.status == 200


# --- Process lockdown (runs in a separate process: it cannot be undone) ---------------

LOCKDOWN_SCRIPT = textwrap.dedent(
    """
    import json, os, socket, tempfile, threading, urllib.request
    from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
    from code_police.guard import LocalOnlyError, LocalTarget, local_request, lockdown, is_locked

    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200); self.end_headers(); self.wfile.write(b"ok")
        def log_message(self, *a): pass

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    target = LocalTarget(httpd.server_address[1])

    lockdown()
    results = {"locked": is_locked()}

    def attempt(name, fn):
        try:
            fn()
            results[name] = "allowed"
        except LocalOnlyError:
            results[name] = "blocked"
        except urllib.error.URLError as e:
            results[name] = "blocked" if isinstance(e.reason, LocalOnlyError) else "error: %r" % e
        except Exception as e:
            results[name] = "error: %r" % e

    attempt("own_service", lambda: local_request(target, "/"))
    attempt("tcp_remote_ip", lambda: socket.create_connection(("192.0.2.1", 80), timeout=1))
    attempt("tcp_by_name", lambda: socket.create_connection(("evil.example.invalid", 80), timeout=1))
    attempt("dns_lookup", lambda: socket.getaddrinfo("evil.example.invalid", 80))
    attempt("gethostbyname", lambda: socket.gethostbyname("evil.example.invalid"))
    attempt("urllib_direct", lambda: urllib.request.urlopen("http://192.0.2.1/", timeout=1))

    def udp():
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.sendto(b"x", ("192.0.2.1", 53))
        finally:
            s.close()
    attempt("udp_remote", udp)

    def raw_connect_localhost_name():
        s = socket.socket()
        try:
            s.settimeout(1)
            s.connect(("localhost", target.port))
        finally:
            s.close()
    attempt("connect_by_name_localhost", raw_connect_localhost_name)

    def unix_socket():
        path = os.path.join(tempfile.mkdtemp(), "s")
        srv = socket.socket(socket.AF_UNIX); srv.bind(path); srv.listen(1)
        c = socket.socket(socket.AF_UNIX); c.connect(path); c.close(); srv.close()
    if hasattr(socket, "AF_UNIX"):  # not in every Windows build of Python
        attempt("unix_socket", unix_socket)

    import subprocess
    attempt("child_process", lambda: subprocess.run(["true"]))
    attempt("os_system", lambda: os.system("true"))
    attempt("reverse_dns", lambda: socket.getnameinfo(("192.0.2.1", 80), 0))

    print(json.dumps(results))
    """
)


def test_lockdown_blocks_everything_but_loopback():
    proc = subprocess.run([sys.executable, "-c", LOCKDOWN_SCRIPT], capture_output=True, text=True, timeout=60)
    assert proc.returncode == 0, proc.stderr
    results = json.loads(proc.stdout.strip().splitlines()[-1])
    if not hasattr(socket, "AF_UNIX"):
        results["unix_socket"] = "blocked"  # nothing to try on this system
    assert results == {
        "locked": True,
        "own_service": "allowed",
        "tcp_remote_ip": "blocked",
        "tcp_by_name": "blocked",
        "dns_lookup": "blocked",
        "gethostbyname": "blocked",
        "urllib_direct": "blocked",
        "udp_remote": "blocked",
        "connect_by_name_localhost": "blocked",
        "unix_socket": "blocked",  # the Docker daemon's socket would be a way out
        "child_process": "blocked",
        "os_system": "blocked",
        "reverse_dns": "blocked",
    }
