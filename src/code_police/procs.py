"""The processes of the app Code Police starts: who they are, where they listen, how to stop them all.

One interface, one implementation per system, chosen once:

- **POSIX** (macOS, Linux): ``ps`` and ``lsof`` from the system folders; the app leads its own process
  group, so stopping the group stops everything it started.
- **Windows**: the process snapshot and process times of ``kernel32`` (through ctypes), ``netstat -ano``
  for listening sockets, and ``TerminateProcess`` on every process of the tree.

A process is recognised by its id *and* its start time, so a reused id never redirects a kill. Only the
standard library: no new dependencies.
"""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import time
from typing import Callable, Iterable

from code_police.paths import system_tool

POLL_SECONDS = 0.1


class ProcessToolError(RuntimeError):
    """A system tool Code Police needs to watch the app is missing."""


def descendants(root: int, parents: Iterable[tuple[int, int]],
                same_lineage: Callable[[int, int], bool] = lambda child, parent: True) -> set[int]:
    """``root`` and every process below it, from (pid, parent pid) pairs.

    ``same_lineage(child, parent)`` can reject a child whose recorded parent id was reused by an
    unrelated process (on Windows, a parent id is never cleared when the parent exits).
    """
    children: dict[int, list[int]] = {}
    for pid, ppid in parents:
        if pid != ppid:
            children.setdefault(ppid, []).append(pid)
    found, stack = {root}, [root]
    while stack:
        parent = stack.pop()
        for child in children.get(parent, []):
            if child not in found and same_lineage(child, parent):
                found.add(child)
                stack.append(child)
    return found


def parse_netstat(output: str) -> list[tuple[str, int, int]]:
    """(host, port, pid) of every listening TCP socket in ``netstat -ano`` output (Windows).

    The state column is translated on non-English Windows ("ESCUCHANDO"), so a listening socket is
    recognised by its remote address instead: always ``0.0.0.0:0`` or ``[::]:0``.
    """
    found = []
    for line in output.splitlines():
        parts = line.split()
        if len(parts) != 5 or parts[0].upper() != "TCP" or parts[2] not in ("0.0.0.0:0", "[::]:0"):
            continue
        host, _, port = parts[1].rpartition(":")
        if port.isdigit() and parts[4].isdigit():
            found.append((host.strip("[]"), int(port), int(parts[4])))
    return found


def parse_lsof(output: str) -> list[tuple[str, int]]:
    """(host, port) pairs from ``lsof -Fn`` output (POSIX)."""
    found: list[tuple[str, int]] = []
    for line in output.splitlines():
        if not line.startswith("n"):
            continue
        host, _, port = line[1:].rpartition(":")
        pair = (host.strip("[]"), int(port)) if port.isdigit() else None
        if pair and pair not in found:
            found.append(pair)
    return found


class _Posix:
    # Its own process group: signalling the group reaches everything the command started.
    popen_options: dict = {"start_new_session": True}

    @staticmethod
    def _run(tool: str, *args: str) -> str:
        exe = system_tool(tool)
        if exe is None:
            raise ProcessToolError(f"No encuentro `{tool}` en las carpetas del sistema; Code Police lo necesita "
                                   "para vigilar la app.")
        return subprocess.run([exe, *args], capture_output=True, text=True, check=False).stdout

    def start_time(self, pid: int) -> str:
        return self._run("ps", "-o", "lstart=", "-p", str(pid)).strip()

    def tree(self, root: int) -> set[int]:
        pairs = []
        for line in self._run("ps", "-A", "-o", "pid=", "-o", "ppid=").splitlines():
            parts = line.split()
            if len(parts) == 2 and parts[0].isdigit() and parts[1].isdigit():
                pairs.append((int(parts[0]), int(parts[1])))
        return descendants(root, pairs)

    def listeners(self, root: int) -> list[tuple[str, int]]:
        pids = ",".join(str(p) for p in sorted(self.tree(root)))
        return parse_lsof(self._run("lsof", "-nP", "-a", "-iTCP", "-sTCP:LISTEN", "-p", pids, "-Fn"))

    @staticmethod
    def leads_group(pid: int) -> bool:
        try:
            return os.getpgid(pid) == pid
        except ProcessLookupError:
            return False

    @staticmethod
    def stop_tree(pid: int, grace: float) -> None:
        """SIGTERM to the whole group, then SIGKILL to whatever is still there after ``grace`` seconds."""
        try:
            os.killpg(pid, signal.SIGTERM)
            deadline = time.monotonic() + grace
            while time.monotonic() < deadline:
                time.sleep(POLL_SECONDS)
                os.killpg(pid, 0)
            os.killpg(pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass

    @staticmethod
    def kill_tree(pid: int) -> None:
        try:
            os.killpg(pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass


class _Windows:
    # No console window of its own, and Ctrl-C in the agent's console does not reach it.
    popen_options: dict = {"creationflags": getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
                           | getattr(subprocess, "CREATE_NO_WINDOW", 0)}
    _QUERY_LIMITED_INFORMATION = 0x1000
    _SNAPSHOT_PROCESSES = 0x2

    def __init__(self) -> None:
        self._k32 = None

    def _kernel32(self):
        """kernel32 through ctypes, loaded once (before `http` locks the process down)."""
        if self._k32 is None:
            import ctypes
            from ctypes import wintypes

            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            k32.OpenProcess.restype = wintypes.HANDLE
            k32.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
            k32.GetProcessTimes.restype = wintypes.BOOL
            k32.GetProcessTimes.argtypes = (wintypes.HANDLE,) + (ctypes.POINTER(wintypes.FILETIME),) * 4
            k32.CloseHandle.argtypes = (wintypes.HANDLE,)
            k32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
            k32.CreateToolhelp32Snapshot.argtypes = (wintypes.DWORD, wintypes.DWORD)

            class ProcessEntry(ctypes.Structure):
                _fields_ = [("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD),
                            ("th32ProcessID", wintypes.DWORD), ("th32DefaultHeapID", ctypes.c_size_t),
                            ("th32ModuleID", wintypes.DWORD), ("cntThreads", wintypes.DWORD),
                            ("th32ParentProcessID", wintypes.DWORD), ("pcPriClassBase", ctypes.c_long),
                            ("dwFlags", wintypes.DWORD), ("szExeFile", ctypes.c_wchar * 260)]

            k32.Process32FirstW.argtypes = (wintypes.HANDLE, ctypes.POINTER(ProcessEntry))
            k32.Process32NextW.argtypes = (wintypes.HANDLE, ctypes.POINTER(ProcessEntry))
            self._entry, self._ctypes, self._wintypes, self._k32 = ProcessEntry, ctypes, wintypes, k32
        return self._k32

    def _created(self, pid: int) -> int | None:
        """The process creation time (100 ns ticks), or None if it no longer exists."""
        k32 = self._kernel32()
        handle = k32.OpenProcess(self._QUERY_LIMITED_INFORMATION, False, pid)
        if not handle:
            return None
        try:
            times = [self._wintypes.FILETIME() for _ in range(4)]
            if not k32.GetProcessTimes(handle, *(self._ctypes.byref(t) for t in times)):
                return None
            return (times[0].dwHighDateTime << 32) | times[0].dwLowDateTime
        finally:
            k32.CloseHandle(handle)

    def _pairs(self) -> list[tuple[int, int]]:
        k32 = self._kernel32()
        snapshot = k32.CreateToolhelp32Snapshot(self._SNAPSHOT_PROCESSES, 0)
        if not snapshot or snapshot == self._ctypes.c_void_p(-1).value:
            raise ProcessToolError("Windows no entregó la lista de procesos.")
        try:
            entry = self._entry()
            entry.dwSize = self._ctypes.sizeof(entry)
            pairs = []
            ok = k32.Process32FirstW(snapshot, self._ctypes.byref(entry))
            while ok:
                pairs.append((entry.th32ProcessID, entry.th32ParentProcessID))
                ok = k32.Process32NextW(snapshot, self._ctypes.byref(entry))
            return pairs
        finally:
            k32.CloseHandle(snapshot)

    def start_time(self, pid: int) -> str:
        created = self._created(pid)
        return str(created) if created is not None else ""

    def tree(self, root: int, root_created: int | None = None) -> set[int]:
        times: dict[int, int | None] = {root: root_created if root_created is not None else self._created(root)}

        def created(pid: int) -> int | None:
            if pid not in times:
                times[pid] = self._created(pid)
            return times[pid]

        def same_lineage(child: int, parent: int) -> bool:
            # A child is never older than its parent: if it is, the parent id was reused.
            child_time, parent_time = created(child), created(parent)
            return child_time is not None and (parent_time is None or child_time >= parent_time)

        return descendants(root, self._pairs(), same_lineage)

    def listeners(self, root: int) -> list[tuple[str, int]]:
        netstat = system_tool("netstat")
        if netstat is None:
            raise ProcessToolError("No encuentro `netstat` en la carpeta del sistema; Code Police lo necesita "
                                   "para vigilar la app.")
        output = subprocess.run([netstat, "-ano"], capture_output=True, check=False).stdout
        pids = self.tree(root)
        found: list[tuple[str, int]] = []
        for host, port, pid in parse_netstat(output.decode("ascii", "replace")):
            if pid in pids and (host, port) not in found:
                found.append((host, port))
        return found

    @staticmethod
    def leads_group(pid: int) -> bool:
        return True  # no process groups: the start time alone identifies the process

    def stop_tree(self, pid: int, grace: float) -> None:
        self.kill_tree(pid)  # TerminateProcess has no gentler form that reaches a detached console app

    def kill_tree(self, pid: int) -> None:
        """TerminateProcess on the process and all its descendants, including ones started meanwhile."""
        root_created = self._created(pid)
        if root_created is None:
            return
        done: set[int] = set()
        for _ in range(3):  # a process may start a child between the snapshot and the kill
            pending = self.tree(pid, root_created) - done
            if not pending:
                return
            for member in pending:
                try:
                    os.kill(member, signal.SIGTERM)  # on Windows: TerminateProcess
                except OSError:
                    pass
            done |= pending


_SYSTEM = _Windows() if sys.platform == "win32" else _Posix()

POPEN_OPTIONS: dict = _SYSTEM.popen_options
start_time: Callable[[int], str] = _SYSTEM.start_time
tree: Callable[[int], set[int]] = _SYSTEM.tree
listeners: Callable[[int], list[tuple[str, int]]] = _SYSTEM.listeners
leads_group: Callable[[int], bool] = _SYSTEM.leads_group
stop_tree: Callable[[int, float], None] = _SYSTEM.stop_tree
kill_tree: Callable[[int], None] = _SYSTEM.kill_tree
