import json

from code_police import cli
from code_police.checks import mask_line, run_checks


def write(root, files):
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)


def test_checks_group_matches_by_id_and_skip_tests(tmp_path):
    write(tmp_path, {
        "app/config.py": "SECRET_KEY = 'super-secret-dev-key'\nSESSION_COOKIE_SECURE = False\n",
        "app/auth.py": "def logout():\n    logout_user()\n",
        "requirements.txt": "flask==3.1\n",
        "tests/test_auth.py": "SECRET_KEY = 'x'\nlogout_user()\n",
    })
    data = run_checks(tmp_path)["checks"]
    assert data["SE2"]["total"] == 1 and "super-secret" not in data["SE2"]["matches"][0]
    assert data["SE2"]["matches"][0].startswith("app/config.py:1:")
    assert data["CF3"]["total"] == 1 and data["AU2"]["total"] == 2
    assert data["SC2"]["matches"] == ["requirements.txt"]
    assert data["AC4"] == {"total": 0, "matches": []}
    assert not any("tests/" in m for c in data.values() for m in c["matches"])


def test_mask_line_hides_token_like_values():
    fake_key = "sk_" + "live_51HxDemoNotReal0000000000"  # assembled: secret scanners must not flag the test
    assert "51HxDemo" not in mask_line(f"STRIPE = '{fake_key}'")
    assert "9f3c2b7e5d1a4c8b" not in mask_line("- **Token de API**: `acme_demo_ana_9f3c2b7e5d1a4c8b`")
    row = mask_line("| Admin | `admin@shop.example` | `AdminDemo123` | Gestiona |")
    assert "AdminDemo123" not in row and "admin@shop.example" in row
    assert mask_line("title = 'Introducción a Python'") == "title = 'Introducción a Python'"
    assert mask_line('flash("Correo o contraseña incorrectos.")') == 'flash("Correo o contraseña incorrectos.")'


def test_strong_matches_first_and_seed_last(tmp_path):
    write(tmp_path, {
        "app/seed.py": "from PIL import Image\nimg = Image.open(path)\n",
        "app/images.py": "MAX_CONTENT_LENGTH = 10\nquota = 3\nif w > max_dim * 4:\n",
    })
    matches = run_checks(tmp_path, ["DS3"])["checks"]["DS3"]["matches"]
    assert matches[0].startswith("app/images.py:3:")
    assert matches[-1].startswith("app/images.py:")  # seed.py is listed after the app's own files


def test_cli_checks_by_id(tmp_path, monkeypatch, capsys):
    write(tmp_path, {"app.py": "app.config['SESSION_COOKIE_SECURE'] = True\nlogger.info('x')\n"})
    monkeypatch.chdir(tmp_path)
    assert cli.main(["checks", "--id", "CF3,LG1"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert set(data["checks"]) == {"CF3", "LG1"}


def test_hints_for_pixel_limits_and_logout(tmp_path):
    write(tmp_path, {
        "app/images.py": "from PIL import Image\ndef load(data):\n    return Image.open(data)\n",
        "app/auth.py": "@bp.route('/salir')\ndef logout():\n    logout_user()\n    return redirect('/')\n",
        "app/admin.py": "def force_logout(user):\n    user.rotate_session_token()\n",
    })
    data = run_checks(tmp_path, ["DS3", "AU2"])["checks"]
    assert data["DS3"]["hints"][0].startswith("aviso: app/images.py:3 abre imágenes sin límite propio")
    hints = data["AU2"]["hints"]
    assert any(h.startswith("aviso: app/auth.py:2 logout() llama a logout_user, redirect;") for h in hints)
    assert any(h.startswith("app/admin.py:1 force_logout()") and "invalida con rotate_session_token" in h
               for h in hints)

    write(tmp_path, {"app/config.py": "Image.MAX_IMAGE_PIXELS = 40_000_000\n"})
    assert "hints" not in run_checks(tmp_path, ["DS3"])["checks"]["DS3"]


def test_logout_that_only_deletes_the_cookie_is_flagged(tmp_path):
    write(tmp_path, {"app/auth.py": "def logout():\n    resp.delete_cookie('remember_token')\n    logout_user()\n"})
    [hint] = run_checks(tmp_path, ["AU2"])["checks"]["AU2"]["hints"]
    assert hint.startswith("aviso:") and "ninguna invalida" in hint
