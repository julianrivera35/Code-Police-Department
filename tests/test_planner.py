import json

from code_police import cli
from code_police.planner import plan


def write(root, files):
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)


AUTH = '''
from flask import Blueprint
from app.services.users import check
bp = Blueprint("auth", __name__)

@bp.route("/login", methods=["GET", "POST"])
def login():
    return check()
'''
SHOP = '''
from flask import Blueprint, request
from app.services.pay import charge
bp = Blueprint("shop", __name__, url_prefix="/shop")

@bp.route("/orders/<int:order_id>/pay", methods=["POST"])
def pay(order_id):
    f = request.files["receipt"]
    return charge(order_id)
'''
BLOG = '''
from flask import Blueprint
bp = Blueprint("blog", __name__)

@bp.route("/posts")
@login_required
def posts():
    return "ok"
'''


def test_modules_core_order_and_batches(tmp_path):
    write(tmp_path, {
        "app/auth/routes.py": AUTH, "app/shop.py": SHOP, "app/blog.py": BLOG,
        "app/services/users.py": "def check():\n    return 1\n",
        "app/services/pay.py": "def charge(i):\n" + "    x = 1\n" * 300,
        "app/config.py": "SECRET_KEY = 'x'\n", "app/models.py": "class User: pass\n",
        "tests/test_x.py": "def test(): pass\n",
    })
    data = plan(tmp_path)
    names = [m["name"] for m in data["modules"]]
    assert names[0] == "auth"  # authentication first
    assert names.index("shop") < names.index("blog")  # riskier before safer
    shop = next(m for m in data["modules"] if m["name"] == "shop")
    assert "app/services/pay.py" in shop["files"] and "uploads" in shop["flags"] and shop["unguarded_writes"] == 1
    assert data["core"]["files"] == ["app/config.py", "app/models.py"]
    assert data["recommendation"] == "todo de una vez" and len(data["batches"]) == 1

    small = plan(tmp_path, budget=45_000)
    assert small["recommendation"] == "por módulos" and len(small["batches"]) > 1
    assert small["batches"][0]["modules"][0].startswith("núcleo")


def test_cli_plan(tmp_path, monkeypatch, capsys):
    write(tmp_path, {"app/shop.py": SHOP})
    monkeypatch.chdir(tmp_path)
    assert cli.main(["plan", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["modules"][0]["name"] == "shop"
    assert cli.main(["plan", "--mode", "completo"]) == 0
    assert "Sesión 1" in capsys.readouterr().out


def test_planner_fixes_from_review(tmp_path):
    from code_police.planner import _lines, plan

    (tmp_path / "shop").mkdir()
    (tmp_path / "shop" / "helpers.py").write_text("def h():\n    return 1\n")
    (tmp_path / "shop" / "routes.py").write_text(
        "from . import helpers\n@bp.route('/a')\ndef a():\n    return helpers.h()\n")
    (tmp_path / "admin").mkdir()
    (tmp_path / "admin" / "routes.py").write_text("@bp.route('/b')\ndef b():\n    pass\n")
    (tmp_path / "admin" / "views.py").write_text("@bp.route('/c')\ndef c():\n    pass\n")
    for name in ("alpha", "beta", "gamma"):
        (tmp_path / f"{name}.py").write_text("@app.route('/%s')\ndef f():\n    pass\n" % name + "x = 1\n" * 3000)
    assert _lines(tmp_path / "shop" / "helpers.py") == 2
    data = plan(tmp_path, budget=150_000)
    shop = next(m for m in data["modules"] if "shop" in m["name"])
    assert "shop/helpers.py" in shop["files"]  # `from . import helpers` counts
    names = [m["name"] for m in data["modules"]]
    assert len(names) == len(set(names))  # admin/routes and admin/views are told apart
    big = [b for b in data["batches"] if any(n in ("alpha", "beta", "gamma") for n in b["modules"])]
    assert all(len([n for n in b["modules"] if n in ("alpha", "beta", "gamma")]) == 1 for b in big[1:])
    assert data["estimated_tokens_by_sessions"] >= data["estimated_tokens_whole_project"]
