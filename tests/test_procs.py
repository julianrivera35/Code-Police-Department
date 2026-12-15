"""The app's processes on every system: identity, tree, listening sockets and stopping them all."""

import socket
import subprocess
import sys
import time

from code_police import procs

NETSTAT = """
Conexiones activas

  Proto  Dirección local          Dirección remota        Estado           PID
  TCP    0.0.0.0:135            0.0.0.0:0              ESCUCHANDO       1000
  TCP    127.0.0.1:5000         0.0.0.0:0              ESCUCHANDO       2000
  TCP    127.0.0.1:5000         127.0.0.1:50123        ESTABLECIDO      2000
  TCP    [::]:445               [::]:0                 LISTENING        4
  TCP    [::1]:5001             [::]:0                 LISTENING        2001
  UDP    0.0.0.0:5353           *:*                                     3000
"""


def test_netstat_listening_sockets_in_any_language():
    found = procs.parse_netstat(NETSTAT)
    assert ("127.0.0.1", 5000, 2000) in found and ("::1", 5001, 2001) in found and ("0.0.0.0", 135, 1000) in found
    assert all(port != 5353 for _, port, _ in found)  # UDP is not a listening TCP socket
    assert len([f for f in found if f[2] == 2000]) == 1  # an established connection is not a listener


def test_lsof_pairs():
    assert procs.parse_lsof("p123\nn127.0.0.1:5000\nn[::1]:5000\nn127.0.0.1:5000\n") == [("127.0.0.1", 5000),
                                                                                       ("::1", 5000)]


def test_tree_ignores_a_child_whose_parent_id_was_reused():
    pairs = [(10, 1), (11, 10), (12, 11), (20, 10)]  # 20 claims parent 10, but is older than 10
    created = {10: 100, 11: 110, 12: 120, 20: 50}
    found = procs.descendants(10, pairs, lambda child, parent: created[child] >= created[parent])
    assert found == {10, 11, 12}


SPAWNER = ("import socket, subprocess, sys, time; "
           "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)']); "
           "s = socket.socket(); s.bind(('127.0.0.1', 0)); s.listen(); "
           "print(child.pid, s.getsockname()[1], flush=True); time.sleep(60)")


def test_real_process_tree_listener_and_kill():
    proc = subprocess.Popen([sys.executable, "-c", SPAWNER], stdout=subprocess.PIPE, text=True,
                            **procs.POPEN_OPTIONS)
    try:
        child, port = map(int, proc.stdout.readline().split())
        started = procs.start_time(proc.pid)
        assert started and started == procs.start_time(proc.pid)  # stable: it identifies the process
        assert {proc.pid, child} <= procs.tree(proc.pid)
        assert ("127.0.0.1", port) in procs.listeners(proc.pid)
        assert procs.leads_group(proc.pid)
        procs.kill_tree(proc.pid)
        proc.wait(timeout=10)
        deadline = time.monotonic() + 10
        while procs.start_time(child) and time.monotonic() < deadline:
            time.sleep(0.1)
        assert not procs.start_time(child)  # the grandchild is gone too
    finally:
        if proc.poll() is None:
            proc.kill()


def test_a_process_that_does_not_exist_has_no_start_time():
    with socket.socket() as s:  # any free number works as a pid that is very unlikely to exist
        s.bind(("127.0.0.1", 0))
        pid = 4_000_000 + s.getsockname()[1]
    assert procs.start_time(pid) == ""
