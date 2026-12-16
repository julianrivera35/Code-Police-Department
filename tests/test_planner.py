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


POLICY = "create policy \"own notes\" on public.notes for all using (auth.uid() = user_id);\n"


def test_a_react_and_supabase_app_without_backend_routes_is_planned_by_folder(tmp_path):
    write(tmp_path, {
        "package.json": "{}",
        "src/main.tsx": "import App from './App'\nrender(App)\n",
        "src/App.tsx": "export default function App() { return null }\n" * 20,
        "src/pages/Login.tsx": "export const Login = () => supabase.auth.signInWithPassword({})\n" * 30,
        "src/pages/Notes.tsx": "supabase.from('notes').insert({ body })\n" * 40,
        "src/components/Note.tsx": "<div dangerouslySetInnerHTML={{ __html: body }} />\n" * 10,
        "src/integrations/supabase/client.ts": "export const supabase = createClient(url, anonKey)\n",
        "src/integrations/supabase/types.ts": "export type Database = {\n  public: { Tables: {} }\n}\n" * 500,
        "src/vite-env.d.ts": "/// <reference types=\"vite/client\" />\n",
        "src/App.test.tsx": "test('x', () => {})\n" * 100,
        "supabase/migrations/20240101000000_init.sql": "create table public.notes (id bigint);\n" + POLICY * 5,
        "supabase/functions/send-email/index.ts": "Deno.serve(() => fetch(url))\n" * 25,
    })
    data = plan(tmp_path)
    names = [m["name"] for m in data["modules"]]
    assert data["lines_in_modules"] > 0 and data["code_files"] == 8  # no tests, generated types or .d.ts
    assert data["core"]["files"] == ["src/integrations/supabase/client.ts"]
    assert names[0] == "src/pages" and data["modules"][0]["auth"]  # sign-in code first
    pages = data["modules"][0]
    assert "direct_writes" in pages["flags"]
    migrations = next(m for m in data["modules"] if m["name"] == "supabase/migrations")
    assert "policies" in migrations["flags"] and migrations["risk"] > 0
    assert "src/components" in names
    edge = next(m for m in data["modules"] if m["name"] == "send-email")  # an edge function is a route
    assert edge["routes"] == 1 and "outbound_http" in edge["flags"]
    assert not any("types.ts" in f or "App.test" in f for m in data["modules"] for f in m["files"])


def test_a_folder_too_big_for_one_review_is_split(tmp_path):
    from code_police.planner import MODULE_MAX_LINES

    third, two_thirds = MODULE_MAX_LINES // 3, MODULE_MAX_LINES * 2 // 3
    write(tmp_path, {f"supabase/migrations/2024010{i}_m.sql": "select 1;\n" * third for i in range(5)})
    write(tmp_path, {"src/features/billing/a.ts": "x\n" * two_thirds, "src/features/billing/b.ts": "x\n" * two_thirds,
                     "src/features/chat/a.ts": "x\n" * 10, "src/app.ts": "x\n" * 10})
    names = sorted(m["name"] for m in plan(tmp_path)["modules"])
    assert names == ["src (archivos sueltos)", "src/features/billing (1/2)", "src/features/billing (2/2)",
                     "src/features/chat", "supabase/migrations (1/2)", "supabase/migrations (2/2)"]


def test_route_modules_are_named_by_their_feature(tmp_path):
    from code_police.planner import _module_name

    assert _module_name("apps/web/app/api/orders/[id]/route.ts") == "orders"
    assert _module_name("services/pagos/src/server.js") == "pagos"
    assert _module_name("supabase/functions/send-email/index.ts") == "send-email"
    assert _module_name("app/(tienda)/carrito/+server.ts") == "carrito"
    assert _module_name("app/auth/routes.py") == "auth" and _module_name("shop.py") == "shop"
