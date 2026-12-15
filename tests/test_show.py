import subprocess

import pytest

from code_police import cli
from code_police.paths import UnsafePathError
from code_police.show import ShowError, grep, show

README = """# Demo
| Rol | Correo | Contraseña |
| Admin | `admin@shop.example` | `AdminDemo123` |
Token: `acme_demo_ana_9f3c2b7e5d1a4c8b`
Instala con pip.
"""


def git(root, *args):
    subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True)


def test_show_masks_credentials_and_keeps_line_numbers(tmp_path):
    (tmp_path / "README.md").write_text(README)
    out = show(tmp_path, "README.md:2-5")
    assert "AdminDemo123" not in out and "9f3c2b7e5d1a4c8b" not in out
    assert "3: | Admin | `admin@shop.example` | `…` |" in out
    assert "5: Instala con pip." in out and "1: # Demo" not in out
    assert show(tmp_path, "README.md", find="token").count("\n") == 1
    both = show(tmp_path, "README.md", find=["token", "pip"])
    assert both.count("\n") == 2 and "5: Instala con pip." in both
    assert "ninguna línea coincide" in show(tmp_path, "README.md", find=["nada"])


def test_show_reads_past_revisions_masked(tmp_path):
    git(tmp_path, "init", "-q")
    (tmp_path / "README.md").write_text(README)
    git(tmp_path, "add", ".")
    git(tmp_path, "-c", "user.email=t@t", "-c", "user.name=t", "commit", "-qm", "x")
    (tmp_path / "README.md").write_text("vacío\n")
    out = show(tmp_path, "README.md", rev="HEAD")
    assert "@ HEAD" in out and "AdminDemo123" not in out and "admin@shop.example" in out
    with pytest.raises(ShowError):
        show(tmp_path, "README.md", rev="--output=/tmp/x")


def test_show_refuses_paths_outside_the_project(tmp_path):
    (tmp_path / "p").mkdir()
    (tmp_path / "secret.txt").write_text("x")
    with pytest.raises(UnsafePathError):
        show(tmp_path / "p", "../secret.txt")


def test_cli_show(tmp_path, monkeypatch, capsys):
    (tmp_path / "README.md").write_text(README)
    monkeypatch.chdir(tmp_path)
    assert cli.main(["show", "README.md:3"]) == 0
    assert "AdminDemo123" not in capsys.readouterr().out
    assert cli.main(["show", "README.md", "--find", "token", "--find", "admin"]) == 0
    out = capsys.readouterr().out
    assert "3: " in out and "4: " in out and "9f3c2b7e5d1a4c8b" not in out
    assert cli.main(["show", "nope.md"]) == 2


def test_masking_keeps_ordinary_text_near_secret_words():
    from code_police.redact import mask_secret_values as mask

    for line in ('flash("Contraseña actualizada.", "success")',
                 '@bp.route("/perfil/contraseña", methods=["POST"])',
                 'if scheme.lower() != "bearer":  # token de API',
                 'password = PasswordField("Contraseña", validators=[Length(min=8)])',
                 'export FLASK_SECRET_KEY="$(python -c x)"',
                 'SECRET_KEY = None',
                 'def _get_certificate_or_404(code: str):',
                 'digest = sha256_hexdigest_v2(data)'):
        assert mask(line) == line
    assert mask('SECRET_KEY = "dev-insecure-key"') == 'SECRET_KEY = "…"'  # signing secret: nothing
    assert mask('app.config["SECRET_KEY"] = "abc123xyz"') == 'app.config["SECRET_KEY"] = "…"'
    assert mask('create_user(email="a@b.co", password="Hunter22!")') == 'create_user(email="a@b.co", password="…")'
    assert mask("export FLASK_SECRET_KEY=abcdef123") == "export FLASK_SECRET_KEY=…"
    assert mask('API_TOKEN = "tok_live_value_9"') == 'API_TOKEN = "tok_…"'  # tokens: at most 4 characters
    assert mask('{"password": "s3cr3tvalue", "name": "Ana"}') == '{"password": "…", "name": "Ana"}'
    assert mask("key = AKIAIOSFODNN7EXAMPLE") == "key = AKIA…"
    assert "9f3c2b7e5d1a4c8b" not in mask("Token: `acme_demo_ana_9f3c2b7e5d1a4c8b`")


def test_grep_masks_secrets_and_skips_dependencies(tmp_path, monkeypatch, capsys):
    from code_police.show import grep

    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "seed.py").write_text('DEMO_TOKEN = "acme_demo_ana_9f3c2b7e5d1a4c8b"\nPASSWORD = "Hunter22!"\n')
    (tmp_path / "app" / "views.py").write_text("def quiz(token):\n    return Quiz(token)\n")
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "lib.js").write_text("token = 1\n")
    out = grep(tmp_path, ["token", "PASSWORD"])
    assert "app/seed.py:1:" in out and "app/views.py:1:" in out and "node_modules" not in out
    assert "9f3c2b7e5d1a4c8b" not in out and "Hunter22" not in out
    assert "app/views.py:2:" in grep(tmp_path, ["Quiz("])  # not a valid regex: searched literally
    assert grep(tmp_path, ["nada"], ["app/views.py"]) == "(sin coincidencias)"

    monkeypatch.chdir(tmp_path)
    assert cli.main(["grep", "DEMO_TOKEN", "--in", "app"]) == 0
    assert "9f3c2b7e5d1a4c8b" not in capsys.readouterr().out
    assert cli.main(["grep", "Quiz", "token", "--in", "app/views.py", "app/seed.py"]) == 0  # several paths
    out = capsys.readouterr().out
    assert "app/views.py:2:" in out and "app/seed.py:1:" in out
    assert cli.main(["show", "app/views.py", "--find", "Quiz("]) == 0  # no crash on regex characters


def test_masking_covers_the_forms_found_in_review():
    from code_police.redact import mask_body, safe_line
    from code_police.redact import mask_secret_values as mask

    secrets = {
        "password: CorrectHorseBattery": "CorrectHorse",
        "pass: tr0ub4dor&3": "tr0u",
        "REDIS_URL=redis://:S3cretRedisPw@cache:6379": "S3cret",
        "DATABASE_URL: postgresql://admin:Tr0ub4dor@db:5432/app": "Tr0ub",
        "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY": "wJal",
        "POSTGRES_PASSWORD: SuperSecretPass": "SuperSecret",
        "password = plaintextpw": "plaintext",
        "Demo login: admin / SuperAdmin2024!": "SuperAdmin",
        "alice:Wonderland99 bob:Builder2024": "Wonderland",
        "ADMIN_PIN=482913": "482913",
    }
    for line, secret in secrets.items():
        assert secret not in mask(line), line
    readable = ["def login(password: str, remember: bool):", "password = form.password.data", "SECRET_KEY = None",
                "Visit http://example.com/docs at 10:30", "FLASK_APP=wsgi.py",
                "cwd /private/var/folders/ab/c1d2e3f4g5h6/T/pytest-of-someone/pytest-262/x",
                "PASSWORD_MIN = 8", "TOKEN_TTL=3600", "SECRET_KEY = 'change-me'"]
    for line in readable:
        assert mask(line) == line, line
    long_line = "CONFIG = {" + "x" * 220 + ' "password": "correcthorsebatterystaple"}'
    assert "correct" not in safe_line(long_line, 240)  # masked before it is cut
    assert safe_line("ok \x1b[2J\x1b[31mFAKE‮") == "ok FAKE"
    assert mask_body("pw=Hunter2&pin=1234&name=ana") == "pw=<hidden>&pin=<hidden>&name=ana"


def test_one_walker_skips_any_virtualenv_and_reads_ci_folders(tmp_path):
    from code_police.checks import run_checks
    from code_police.paths import iter_files
    from code_police.surface import map_surface

    venv = tmp_path / "env"
    (venv / "lib").mkdir(parents=True)
    (venv / "pyvenv.cfg").write_text("home = /usr\n")
    (venv / "lib" / "dep.py").write_text("@app.post('/internal')\ndef x(): eval(y)\n")
    (tmp_path / ".github" / "workflows").mkdir(parents=True)
    (tmp_path / ".github" / "workflows" / "ci.yml").write_text("run: curl https://x.example/i.sh | sh\n")
    (tmp_path / ".env").write_text("SECRET_KEY=abc123def\n")
    files = {p.relative_to(tmp_path).as_posix() for p in iter_files(tmp_path)}
    assert "env/lib/dep.py" not in files and ".github/workflows/ci.yml" in files
    assert map_surface(tmp_path).to_dict()["routes_total"] == 0
    assert run_checks(tmp_path, ["SC3"])["checks"]["SC3"]["total"] == 1  # the CI pipeline pipes curl to sh
    out = grep(tmp_path, ["SECRET_KEY"])
    assert ".env:1:" in out and "abc123def" not in out


def test_show_ranges_say_what_happened(tmp_path):
    (tmp_path / "a.txt").write_text("uno\ndos\ntres\n")
    assert show(tmp_path, "a.txt:0-0").count("\n") == 0  # nothing, not the whole file
    assert "el archivo tiene 3 líneas" in show(tmp_path, "a.txt:10-12")
