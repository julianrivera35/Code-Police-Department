import json

import pytest

from code_police import cli
from code_police.stack import detect


def write(root, files):
    for rel, content in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)


def test_flask_app_without_tests(tmp_path):
    write(tmp_path, {
        "app.py": "from flask import Flask\napp = Flask(__name__)\n",
        "templates/index.html": "<h1>hola</h1>",
        "requirements.txt": "flask==3.1.3\n# comentario\n-r otros.txt\n",
        "Dockerfile": "FROM python:3.12-slim\n",
        "node_modules/x/index.js": "ignored",
        ".venv/lib/x.py": "ignored",
    })
    st = detect(tmp_path)
    assert st.frameworks == ["flask"]
    assert st.languages == {"python": 1, "html": 1}
    assert st.entry_points == ["app.py"]
    assert st.test_files == 0 and st.test_command is None
    assert st.has_dockerfile and not st.large
    assert st.test_client == "app.test_client()"
    assert st.verification_level == "in-process"
    assert "No hay pruebas automáticas." in st.notes


def test_django_with_postgres_and_pytest(tmp_path):
    write(tmp_path, {
        "manage.py": "import django\n",
        "shop/wsgi.py": "from django.core.wsgi import get_wsgi_application\n",
        "requirements.txt": "Django>=4.2\npsycopg2-binary\npytest-django\npytest\n",
        "shop/tests/test_views.py": "def test_x(): pass\n",
        "docker-compose.yml": "services: {}\n",
    })
    st = detect(tmp_path)
    assert "django" in st.frameworks
    assert st.services == ["postgresql"]
    assert st.test_frameworks == ["pytest"]
    assert st.test_files == 1
    assert st.test_command == "python -m pytest"
    assert st.verification_level == "docker"
    assert set(st.entry_points) == {"shop/wsgi.py", "manage.py"}


def test_express_with_jest_script(tmp_path):
    write(tmp_path, {
        "package.json": json.dumps({
            "dependencies": {"express": "^4.19.0", "pg": "^8"},
            "devDependencies": {"jest": "^29", "supertest": "^7"},
            "scripts": {"test": "jest"},
        }),
        "src/server.ts": "import express from 'express'\nconst app = express()\n",
        "src/server.test.ts": "test('x', () => {})\n",
    })
    st = detect(tmp_path)
    assert st.frameworks == ["express"]
    assert set(st.test_frameworks) == {"jest", "supertest"}
    assert st.test_command == "npm test"
    assert st.services == ["postgresql"]
    assert st.entry_points == ["src/server.ts"]
    assert st.test_client == "supertest"


@pytest.mark.parametrize("files, command", [
    ({"pnpm-lock.yaml": ""}, "pnpm test"),
    ({"yarn.lock": ""}, "yarn test"),
    ({"bun.lock": ""}, "bun run test"),  # `bun test` would be Bun's own runner, not the script
    ({"package-lock.json": "{}"}, "npm test"),
    ({}, "npm test"),
])
def test_test_command_uses_the_projects_package_manager(tmp_path, files, command):
    write(tmp_path, {"package.json": json.dumps({"scripts": {"test": "vitest run"}}), **files})
    assert detect(tmp_path).test_command == command


def test_declared_package_manager_wins_over_a_stray_lockfile(tmp_path):
    write(tmp_path, {"package.json": json.dumps({"packageManager": "pnpm@9.12.0", "scripts": {"test": "vitest"}}),
                     "package-lock.json": "{}"})
    st = detect(tmp_path)
    assert st.package_manager == "pnpm" and st.test_command == "pnpm test"


def test_default_npm_test_script_is_ignored(tmp_path):
    write(tmp_path, {"package.json": json.dumps({
        "dependencies": {"react": "18"},
        "scripts": {"test": 'echo "Error: no test specified" && exit 1'},
    })})
    st = detect(tmp_path)
    assert st.test_command is None
    assert st.verification_level == "browser"


def test_static_site(tmp_path):
    write(tmp_path, {"index.html": "<form></form>", "app.js": "document.body"})
    st = detect(tmp_path)
    assert st.static_site and st.frameworks == []
    assert st.verification_level == "browser"


def test_large_project_flag(tmp_path):
    write(tmp_path, {f"pkg/m{i}.py": "x = 1\n" for i in range(51)})
    assert detect(tmp_path).large


def test_cli_stack(tmp_path, capsys):
    write(tmp_path, {"app.py": "from flask import Flask\napp = Flask(__name__)\n", "requirements.txt": "flask\n"})
    assert cli.main(["stack", str(tmp_path), "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["frameworks"] == ["flask"] and data["verification_level"] == "in-process"
    # Keys the skill reads are present even when empty.
    assert data["test_files"] == 0 and data["test_command"] is None and data["test_frameworks"] == []
    assert data["large"] is False
    assert cli.main(["stack", str(tmp_path)]) == 0
    assert "Verificación sugerida: en proceso" in capsys.readouterr().out
    assert cli.main(["stack", str(tmp_path / "nope")]) == 2


def test_large_project_mentions_graphify_only_when_installed(tmp_path, monkeypatch):
    from code_police import stack as stack_module

    write(tmp_path, {f"pkg/m{i}.py": "x = 1\n" for i in range(51)})
    monkeypatch.setattr(stack_module, "find_tool", lambda name, root=None: None)
    assert any("graphify no está instalado: ofrécelo una vez" in note for note in detect(tmp_path).notes)
    monkeypatch.setattr(stack_module, "find_tool", lambda name, root=None: "/opt/bin/graphify")
    assert any("construye el mapa de graphify" in note for note in detect(tmp_path).notes)
