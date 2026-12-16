"""The full mode's test database (PostgreSQL or MySQL in Docker): isolated, loopback only, cleaned up.

Docker is faked by a small script that records every call. The real test (CODE_POLICE_REAL_DATABASE=1) starts
PostgreSQL in Docker, checks it cannot reach the internet and is only on 127.0.0.1, and removes it.
"""

import json
import os
import socket
import subprocess
import sys

import pytest
from oscompat import fake_tool, path_with

from code_police import cli, localdb
from code_police.docker_local import find_docker, project_id
from code_police.paths import run_dir

REAL = os.environ.get("CODE_POLICE_REAL_DATABASE") == "1"
REAL_HOME = os.path.expanduser("~")  # read before the tests get a private HOME: Docker Desktop's CLI lives there

FAKE_DOCKER = """
import json, os, sys, pathlib, shutil
state = pathlib.Path({state!r})
args = sys.argv[1:]
with open(state / "docker.log", "a") as log:
    log.write(json.dumps(args) + "\\n")
data = json.loads((state / "docker.json").read_text()) if (state / "docker.json").exists() else {{
    "images": [], "containers": {{}}, "networks": {{}}}}
boxes, nets = data["containers"], data["networks"]
binding_ip = (state / "binding-ip").read_text() if (state / "binding-ip").exists() else "127.0.0.1"


def value(flag):
    return args[args.index(flag) + 1] if flag in args else None


def save():
    (state / "docker.json").write_text(json.dumps(data))


if args[:2] == ["context", "inspect"]:
    print("unix:///fake/docker.sock")
elif args[:2] == ["image", "inspect"]:
    sys.exit(0 if args[2] in data["images"] else 1)
elif args[0] == "pull":
    data["images"].append(args[1])
elif args[:2] == ["network", "create"]:
    nets[args[-1]] = {{"internal": "--internal" in args}}
elif args[:2] == ["network", "inspect"]:
    print("true" if nets.get(args[-1], {{}}).get("internal") else "false")
elif args[:2] == ["network", "connect"]:
    boxes[args[-1]]["networks"].append(args[-2])
elif args[:2] == ["network", "rm"]:
    nets.pop(args[-1], None)
elif args[0] in ("run", "create"):
    label = value("--label").split("=", 1)[1]
    ports = {{}}
    if value("-p"):
        ip, host_port, port = value("-p").rsplit(":", 2)
        ports[port + "/tcp"] = [{{"HostIp": binding_ip if ip == "127.0.0.1" else ip, "HostPort": host_port}}]
    boxes[value("--name")] = {{"networks": [value("--network")], "label": label, "ports": ports, "args": args}}
elif args[0] == "cp":
    shutil.copyfile(args[1], state / "relevo.cfg")
elif args[0] == "start":
    boxes[args[1]]["running"] = True
elif args[0] == "inspect":
    box = boxes.get(args[-1])
    if box is None:
        sys.exit(1)
    if "Networks" in args[2]:
        print(json.dumps({{n: {{}} for n in box["networks"]}}))
    elif "PortBindings" in args[2]:
        print(json.dumps(box["ports"]))
    else:
        print(box["label"])
elif args[0] == "exec":
    sql = sys.stdin.read()
    name = args[4]
    with open(state / "exec.log", "a") as log:
        log.write(json.dumps({{"args": args, "networks": boxes[name]["networks"], "sql": sql}}) + "\\n")
    if "FALLA" in sql:
        sys.stderr.write("ERROR: syntax error at or near FALLA\\n")
        sys.exit(3)
    print(" id \\n----\\n  1")
elif args[0] == "rm":
    for name in args[2:]:
        boxes.pop(name, None)
save()
"""


@pytest.fixture
def docker(tmp_path, monkeypatch):
    state = tmp_path / "fake-docker"
    state.mkdir()
    bin_dir = tmp_path / "bin"
    fake_tool(bin_dir / "docker", FAKE_DOCKER.format(state=str(state)))
    monkeypatch.setenv("PATH", path_with(bin_dir))
    monkeypatch.delenv("DOCKER_HOST", raising=False)
    monkeypatch.setattr(localdb, "_reachable", lambda port: True)  # nothing listens behind a fake relay
    return state


def calls(state):
    return [json.loads(line) for line in (state / "docker.log").read_text().splitlines()]


def project(tmp_path, monkeypatch, files=None):
    root = tmp_path / "tienda"
    for rel, text in {"app.py": "print(1)\n", "db/migrations/002_datos.sql": "insert into t values (1);\n",
                      "db/migrations/001_tablas.sql": "create table t (id int);\r\n", **(files or {})}.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="")
    monkeypatch.chdir(root)
    return root


def test_the_database_has_no_way_out_and_only_the_relay_is_published_on_loopback(tmp_path, monkeypatch, capsys,
                                                                                  docker):
    root = project(tmp_path, monkeypatch)
    assert cli.main(["database", "start", "postgres", "--migrations", "db/migrations"]) == 0
    out = json.loads(capsys.readouterr().out)
    state = localdb.running(root)
    owner = project_id(root)
    assert state.owner == owner and out["url"] == f"postgresql://codepolice:***@127.0.0.1:{state.port}/app"
    assert state.password not in json.dumps(out)
    assert out["downloaded"] == ["postgres:17-alpine", "haproxy:3.0-alpine"]  # the first time only

    made = {c[0]: c for c in calls(docker) if c[0] in ("run", "create")}
    database = made["run"]
    assert database[database.index("--network") + 1] == f"{owner}-db-sin-salida" and "-p" not in database
    assert "--tmpfs" in database and f"POSTGRES_PASSWORD={state.password}" in database
    nets = json.loads((docker / "docker.json").read_text())["networks"]
    assert nets[f"{owner}-db-sin-salida"]["internal"] and not nets[f"{owner}-db-puente"]["internal"]
    assert made["create"][made["create"].index("-p") + 1] == f"127.0.0.1:{state.port}:5432"
    assert f"server db {owner}-db:5432" in (docker / "relevo.cfg").read_text()

    applied = [json.loads(line) for line in (docker / "exec.log").read_text().splitlines()]
    migrations = [e for e in applied if "select 1;" not in e["sql"]]
    assert [e["sql"] for e in migrations] == ["create table t (id int);\n", "insert into t values (1);\n"]
    assert all(e["networks"] == [f"{owner}-db-sin-salida"] and "ON_ERROR_STOP=1" in e["args"] for e in applied)
    assert state.migrations == ["001_tablas.sql", "002_datos.sql"]

    assert cli.main(["database", "info"]) == 0
    assert json.loads(capsys.readouterr().out)["address"] == f"127.0.0.1:{state.port}"
    assert cli.main(["database", "query", "select id from t"]) == 0
    assert "1" in capsys.readouterr().out

    assert cli.main(["database", "stop"]) == 0
    left = json.loads((docker / "docker.json").read_text())
    assert left["containers"] == {} and left["networks"] == {} and localdb.running(root) is None
    assert not (run_dir(root) / localdb.RELAY_CONFIG).exists()


def test_apps_reach_the_database_through_placeholders_only(tmp_path, monkeypatch):
    root = project(tmp_path, monkeypatch)
    show = "import os; print(os.environ['U'].rsplit('@', 1)[1]); print(os.environ['CODE_POLICE_NETGUARD_PORTS'])"
    run = [sys.executable, "-m", "code_police", "prepare", "--env", "U={DATABASE_URL}", "--", sys.executable, "-c",
           show]
    assert cli.main(["sandbox"]) == 0
    refused = subprocess.run(run, cwd=root, capture_output=True, text=True, timeout=60)
    assert refused.returncode == 2 and "no hay base de prueba" in refused.stderr

    localdb.DbState("postgres", project_id(root), "clave-de-prueba", port=54999).save(run_dir(root))
    assert cli.main(["sandbox"]) == 0  # a fresh copy keeps the database's state
    out = json.loads(subprocess.run(run, cwd=root, capture_output=True, text=True, timeout=60).stdout)
    assert out["exit_code"] == 0 and out["output_tail"][0] == "127.0.0.1:54999/app"
    assert "54999" in out["output_tail"][1].split(",")  # its port is allowed, nothing else of the database's


def test_a_failing_migration_removes_everything(tmp_path, monkeypatch, capsys, docker):
    root = project(tmp_path, monkeypatch, {"db/migrations/003_mala.sql": "FALLA aqui;\n"})
    assert cli.main(["database", "start", "postgres", "--migrations", "db/migrations"]) == 2
    assert "003_mala.sql falló" in capsys.readouterr().err
    left = json.loads((docker / "docker.json").read_text())
    assert left["containers"] == {} and left["networks"] == {} and localdb.DbState.load(run_dir(root)) is None


def test_a_relay_published_beyond_loopback_is_refused(tmp_path, monkeypatch, capsys, docker):
    root = project(tmp_path, monkeypatch)
    (docker / "binding-ip").write_text("0.0.0.0")  # Docker would have ignored the address it was given
    assert cli.main(["database", "start", "mysql"]) == 2
    assert "fuera de 127.0.0.1" in capsys.readouterr().err
    assert json.loads((docker / "docker.json").read_text())["containers"] == {}
    assert localdb.DbState.load(run_dir(root)) is None


def test_stop_never_removes_a_container_it_did_not_create(tmp_path, monkeypatch, docker):
    root = project(tmp_path, monkeypatch)
    owner = project_id(root)
    localdb.DbState("postgres", owner, "x", port=1).save(run_dir(root))
    data = {"images": [], "networks": {}, "containers": {f"{owner}-db": {"networks": [], "label": "otro", "ports": {}}}}
    (docker / "docker.json").write_text(json.dumps(data))
    assert localdb.stop(root)
    assert f"{owner}-db" in json.loads((docker / "docker.json").read_text())["containers"]  # not its label: kept


def test_migrations_come_from_a_folder_of_the_project(tmp_path, monkeypatch, capsys, docker):
    project(tmp_path, monkeypatch)
    for folder in ("../fuera", "no-existe"):
        assert cli.main(["database", "start", "postgres", "--migrations", folder]) == 2
        assert "--migrations" in capsys.readouterr().err
    assert cli.main(["database", "start", "sqlserver"]) == 2


@pytest.mark.skipif(not REAL, reason="CODE_POLICE_REAL_DATABASE=1 runs PostgreSQL in Docker (downloads images)")
def test_real_postgres_cannot_reach_the_internet_and_is_only_on_loopback(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("HOME", REAL_HOME)
    root = project(tmp_path, monkeypatch)
    docker = find_docker(root)
    try:
        assert cli.main(["database", "start", "postgres", "--migrations", "db/migrations"]) == 0
        state = localdb.running(root)
        capsys.readouterr()
        with socket.create_connection(("127.0.0.1", state.port), timeout=3):
            pass
        assert "1" in "\n".join(localdb.query(root, "select count(*) from t;"))
        with pytest.raises(localdb.LocalDbError):  # no route out, whatever the SQL tries
            localdb.query(root, "create extension if not exists dblink; "
                                "select dblink_connect('hostaddr=1.1.1.1 port=443 dbname=x connect_timeout=3');")
        out = subprocess.run([docker, "inspect", "--format", "{{json .HostConfig.PortBindings}}",
                              state.relay], capture_output=True, text=True).stdout
        assert {b["HostIp"] for items in json.loads(out).values() for b in items} == {"127.0.0.1"}
    finally:
        localdb.stop(root)
    names = subprocess.run([docker, "ps", "-a", "--format", "{{.Names}}"], capture_output=True, text=True).stdout
    networks = subprocess.run([docker, "network", "ls", "--format", "{{.Name}}"], capture_output=True, text=True)
    assert project_id(root) not in names and project_id(root) not in networks.stdout
