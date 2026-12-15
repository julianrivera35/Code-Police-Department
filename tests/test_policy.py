"""Structural rules that keep the local-only guarantee from eroding as the code grows.

They check the Python code of Code Police itself (which modules may open connections). The programs it starts
(the app, setup commands, scanners) are confined by netblock.py; tests for that live in test_fullmode.py and
test_scan.py.
"""

import argparse
import ast
from pathlib import Path

from code_police import cli

SRC = Path(cli.__file__).parent

# Modules that can open network connections. Only guard.py may use them, so
# every request is forced through its checks.
NETWORK_MODULES = {
    "socket", "ssl", "http.client", "urllib.request", "urllib3", "requests", "httpx",
    "aiohttp", "asyncio", "websockets", "ftplib", "smtplib", "telnetlib", "xmlrpc.client",
}
ALLOWED_NETWORK_USERS = {
    "guard.py",    # requests to the app under test, on loopback only
    "offline.py",  # `code-police update`: downloads scanner data, only with the user's permission
}


def _imported_modules(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            names.add(node.module)
            names.update(f"{node.module}.{alias.name}" for alias in node.names)
    return names


def test_only_guard_touches_the_network():
    offenders = {}
    for path in SRC.rglob("*.py"):
        if path.name in ALLOWED_NETWORK_USERS:
            continue
        used = {
            m for m in _imported_modules(path)
            if any(m == n or m.startswith(n + ".") for n in NETWORK_MODULES)
        }
        if used:
            offenders[str(path.relative_to(SRC))] = sorted(used)
    assert offenders == {}, f"Usa code_police.guard en lugar de importar red directamente: {offenders}"


def _all_options(parser: argparse.ArgumentParser):
    for action in parser._actions:
        yield action
        if isinstance(action, argparse._SubParsersAction):
            for sub in action.choices.values():
                yield from _all_options(sub)


def test_cli_has_no_way_to_pass_a_network_target():
    forbidden = ("url", "target", "host", "ip", "address", "domain", "endpoint", "proxy")
    for action in _all_options(cli.build_parser()):
        names = [action.dest, *action.option_strings]
        for name in names:
            words = name.strip("-").lower().replace("-", "_").split("_")
            assert not set(words) & set(forbidden), f"Opción no permitida en el CLI: {name}"


def test_scan_treats_a_url_as_a_missing_folder(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    assert cli.main(["scan", "http://192.0.2.1/"]) == 2
    assert "No existe la carpeta" in capsys.readouterr().err


def test_scanner_data_is_downloaded_only_by_the_update_command():
    callers = [p.name for p in SRC.rglob("*.py")
               if "offline.update(" in p.read_text(encoding="utf-8") and p.name != "offline.py"]
    assert callers == ["cli.py"]
