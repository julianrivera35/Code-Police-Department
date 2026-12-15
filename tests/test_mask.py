from oscompat import symlink

from code_police import cli
from code_police.mask import mask_text

# Fake keys, assembled at run time so secret scanners (and push protection) do not take them for real ones.
FAKE_STRIPE = "sk_" + "live_51HxDemoNotReal0000000000aBcDeF"
PEM = "-----BEGIN "  # + "PRIVATE KEY-----"

ENV = f"""# comentario
DATABASE_URL=postgres://admin:Pa55w0rd!@db.internal:5432/shop
REDIS_URL="redis://localhost:6379/0"
export STRIPE_KEY={FAKE_STRIPE}
SECRET_KEY='super-secret-dev-key-123'
DB_PASSWORD=hunter2hunter2
DEBUG=true
EMPTY=
  nested: value-in-yaml-style-123
not an assignment line with Pa55w0rd!
"""


def test_mask_never_reveals_values():
    out = mask_text(ENV)
    for secret in ("Pa55w0rd", "admin", "db.internal", "51HxDemo", "super-secret", "hunter2", "value-in-yaml"):
        assert secret not in out


def test_mask_keeps_what_the_report_needs():
    lines = mask_text(ENV).splitlines()
    assert lines[0] == "# <comentario>"  # free-text comments are not shown
    assert lines[1] == "DATABASE_URL=postgres://… (incluye usuario y contraseña)"
    assert lines[2] == "REDIS_URL=redis://…"
    assert lines[3] == "export STRIPE_KEY=sk_live_…"  # kind of key, nothing more
    assert lines[4] == "SECRET_KEY=****"  # signing secret: nothing shown, not even the length
    assert lines[5] == "DB_PASSWORD=****"
    assert lines[6] == "DEBUG=true"  # settings that cannot be secrets are shown whole
    assert lines[7] == "EMPTY="
    assert lines[8] == "  nested:valu… (23 caracteres)"
    assert lines[9] == "<línea omitida>"


def test_cli_mask(tmp_path, capsys):
    env = tmp_path / ".env"
    env.write_text("TOKEN=abcdefghijklmnop\n")
    assert cli.main(["mask", str(env)]) == 0
    assert capsys.readouterr().out.strip() == "TOKEN=****"
    assert cli.main(["mask", str(tmp_path / "missing")]) == 2


def test_commented_keys_and_pem_blocks_are_hidden():
    text = f"""# STRIPE_SECRET_KEY=sk_live_viejo_que_sigue_valido
#DATABASE_PASSWORD=hunter2
# una nota normal con Pa55w0rd
PRIVATE_KEY="{PEM}PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwgg=
-----END PRIVATE KEY-----"
{PEM}RSA PRIVATE KEY-----
MIIBOgIBAAJBAKj34GkxFhD90vcNLYLInFEX6Ppy1tPf9Cnzj4p4WGeKLs1Pt8Qu
-----END RSA PRIVATE KEY-----
APP_NAME=Academia
"""
    out = mask_text(text)
    for secret in ("sk_live_viejo", "hunter2", "Pa55w0rd", "MIIEvQ", "MIIBOg", "KLs1Pt8Qu"):
        assert secret not in out
    lines = out.splitlines()
    assert lines[0] == "# STRIPE_SECRET_KEY=****"
    assert lines[1] == "# DATABASE_PASSWORD=****"
    assert lines[2] == "# <comentario>"
    assert lines[3] == "PRIVATE_KEY=<valor de varias líneas oculto>"
    assert lines[4] == "<valor de varias líneas oculto>"
    assert lines[5] == "APP_NAME=Acad… (8 caracteres)" or lines[5] == "APP_NAME=**** (8 caracteres)"


def test_mask_refuses_special_files(tmp_path):
    import os

    import pytest

    if not hasattr(os, "mkfifo"):
        pytest.skip("Windows has no FIFOs")
    fifo = tmp_path / ".env"
    os.mkfifo(fifo)
    assert cli.main(["mask", str(fifo)]) == 2


def test_mask_refuses_symlinks(tmp_path):
    real = tmp_path / "real.env"
    real.write_text("A=1\n")
    link = tmp_path / ".env"
    symlink(link, real)
    assert cli.main(["mask", str(link)]) == 2


def test_settings_that_cannot_be_secrets_are_shown_whole():
    from code_police.mask import mask_text

    out = mask_text("FLASK_APP=wsgi.py\nFLASK_DEBUG=1\nACADEMIA_CONFIG=development\nAPP=pkg.app:create_app\n"
                    "DB_USER=hunter22\nSECRET_KEY=production\n")
    assert "FLASK_APP=wsgi.py" in out and "FLASK_DEBUG=1" in out
    assert "ACADEMIA_CONFIG=development" in out and "APP=pkg.app:create_app" in out
    assert "hunter22" not in out and "SECRET_KEY=****" in out  # secret names never show a value
