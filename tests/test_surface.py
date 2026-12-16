import json

from code_police import cli
from code_police.surface import map_surface

FLASK = '''
from flask import Blueprint, request, redirect
from sqlalchemy import text
import requests

bp = Blueprint("admin", __name__, url_prefix="/admin")

@bp.route("/users/<int:user_id>/delete", methods=["POST"])
def delete_user(user_id):
    db.session.execute(text("DELETE FROM users WHERE id = :i"), {"i": user_id})

@bp.post("/avatar")
@login_required
def avatar():
    f = request.files["avatar"]

@bp.get("/orders/<int:order_id>")
@login_required
def order(order_id):
    order = get_order_or_404(order_id)
    if order.user_id != current_user.id:
        abort(403)

@bp.get("/notes/<int:note_id>")
@login_required
def note(note_id):
    return Note.query.get(note_id)

def _own_invoice(invoice_id):
    invoice = Invoice.query.get(invoice_id)
    if invoice.owner_id != current_user.id:
        abort(404)
    return invoice

@bp.get("/courses/<int:course_id>/certificate")
@login_required
def certificate(course_id):
    return issue_certificate(current_user, Course.query.get(course_id))

@bp.post("/lessons/<int:lesson_id>/complete")
@login_required
def complete(lesson_id):
    if not is_enrolled(user, lesson.course):
        abort(403)

@bp.get("/invoices/<int:invoice_id>")
@login_required
def invoice(invoice_id):
    return render(_own_invoice(invoice_id), url_for("x"))

@bp.get("/preview")
@login_required
def preview():
    return requests.get(request.args["url"]).text
'''

FASTAPI = '''
from fastapi import APIRouter, Depends
router = APIRouter(prefix="/api")

@router.get("/items/{item_id}")
def item(item_id: int, user=Depends(current_user)):
    return {}
'''

EXPRESS = """
const app = express();
app.post('/orders/:orderId/cancel', requireAuth, (req, res) => {});
router.delete('/admin/purge', (req, res) => {});
"""


def write(root, files):
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)


def test_flask_fastapi_express_routes_and_template_risks(tmp_path):
    write(tmp_path, {
        "app/admin.py": FLASK, "api/items.py": FASTAPI, "web/server.js": EXPRESS,
        "templates/search.html": "<h1>{{ q|safe }}</h1>", "static/app.js": "el.innerHTML = data;",
        "node_modules/x/index.js": "app.get('/ignored', f)",
    })
    data = map_surface(tmp_path).to_dict()
    routes = {(tuple(r["method"]), r["path"]): r for r in data["routes"]}

    delete = routes[(("POST",), "/admin/users/<int:user_id>/delete")]
    assert delete["unguarded_write"] and delete["path_ids"] == ["user_id"] and "raw_sql" in delete["touches"]
    avatar = routes[(("POST",), "/admin/avatar")]
    assert not avatar["unguarded_write"] and "uploads" in avatar["touches"]
    assert "outbound_http" in routes[(("GET",), "/admin/preview")]["touches"]
    assert routes[(("GET",), "/api/items/{item_id}")]["guards"] == ["Depends(current_user)"]
    assert routes[(("POST",), "/orders/:orderId/cancel")]["guards"] == ["requireAuth"]
    assert routes[(("DELETE",), "/admin/purge")]["unguarded_write"]
    assert ("/ignored" not in json.dumps(data))
    assert data["routes_with_auth_guard"] + len(data["routes_without_guard"]) == data["routes_total"]
    order = routes[(("GET",), "/admin/orders/<int:order_id>")]
    assert order["ownership"] == ["get_order_or_404()", "order.user_id != current_user.id"]
    assert any("/admin/notes/<int:note_id>" in line and "sin chequeo de dueño" in line for line in data["read_first"])
    assert not any("/admin/orders/" in line for line in data["read_first"])
    for path in ("/admin/courses/<int:course_id>/certificate", "/admin/lessons/<int:lesson_id>/complete"):
        assert not any(path in line for line in data["read_first"]), path
    invoice = routes[(("GET",), "/admin/invoices/<int:invoice_id>")]
    assert invoice["ownership"] == ["_own_invoice() [helper]"]  # one level of local helpers, url_for ignored
    assert not any("/admin/invoices/" in line for line in data["read_first"])
    assert {r["pattern"] for r in data["template_risks"]} == {"jinja |safe", "innerHTML"}
    assert any("/admin/users/<int:user_id>/delete" in line for line in data["read_first"])


def test_cli_surface_is_compact_by_default(tmp_path, monkeypatch, capsys):
    write(tmp_path, {"app.py": FLASK})
    monkeypatch.chdir(tmp_path)
    assert cli.main(["surface"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert "routes" not in data and data["routes_total"] == 8
    assert cli.main(["surface", "--full"]) == 0
    grouped = json.loads(capsys.readouterr().out)["routes"]
    lines = [line for file_lines in grouped.values() for line in file_lines]
    assert len(lines) == 8 and all(isinstance(line, str) for line in lines)
    assert any(" · dueño: _own_invoice() [helper]" in line for line in lines)
    assert cli.main(["surface", "--json-full"]) == 0
    assert isinstance(json.loads(capsys.readouterr().out)["routes"][0], dict)


def test_surface_fixes_from_review(tmp_path):
    from code_police.surface import map_surface

    (tmp_path / "app.py").write_text('''from flask import Flask
app = Flask(__name__)

@login_required
@app.route("/admin/borrar/<int:user_id>", methods=["POST"])
def borrar(user_id):
    cur.fetchall()
    db.exec(query)

@app.route("/img/<provider>/<int:width>/<int:pk>")
@login_required
def img(provider, width, pk):
    pass
''')
    (tmp_path / "api.py").write_text('''from fastapi import FastAPI, Depends
app = FastAPI()

@app.delete("/users/{user_id}")
def delete_user(user_id: int, db=Depends(get_db)):
    pass

@app.get("/me")
def me(user=Depends(get_current_user)):
    pass
''')
    (tmp_path / "server.js").write_text("const port = app.get('port');\\napi.post('/items/:itemId', auth, h);\\n")
    data = map_surface(tmp_path).to_dict()
    routes = {r["path"]: r for r in data["routes"]}
    borrar = routes["/admin/borrar/<int:user_id>"]
    assert borrar["guards"] == [] and borrar["misplaced_guards"] == ["login_required"]
    assert "outbound_http" not in borrar["touches"] and "dynamic_code" not in borrar["touches"]
    assert any("encima de la ruta" in line for line in data["read_first"])
    assert routes["/img/<provider>/<int:width>/<int:pk>"]["path_ids"] == ["pk"]
    assert "/users/{user_id}" in data["routes_without_guard"][0] or any(
        "/users/{user_id}" in line for line in data["routes_without_guard"])  # Depends(get_db) is not auth
    assert not any("/me " in line for line in data["routes_without_guard"])
    assert "port" not in routes and routes["/items/:itemId"]["path_ids"] == ["itemId"]


def test_routes_by_file_edge_functions_and_supabase_calls(tmp_path):
    write(tmp_path, {
        "supabase/functions/send-email/index.ts": (
            "Deno.serve(async (req) => {\n  const body = await req.json()\n"
            "  const admin = createClient(url, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY'))\n"
            "  await fetch('https://api.mail.example/send', { method: 'POST' })\n})\n"),
        "supabase/functions/me/index.ts": ("Deno.serve(async (req) => {\n"
                                           "  const { data } = await supabase.auth.getUser()\n})\n"),
        "supabase/functions/_shared/cors.ts": "export const cors = {}\n",
        "app/api/orders/[orderId]/route.ts": "export async function DELETE(req) { return db.delete() }\n",
        "pages/api/users/index.ts": "export default function handler(req, res) { const s = getServerSession() }\n",
        "src/routes/(app)/notes/+server.ts": "export const POST = async () => new Response()\n",
        "server/api/items/[id].get.ts": "export default defineEventHandler(() => 1)\n",
        "src/pages/Notes.tsx": ("import { supabase } from '@/integrations/supabase/client'\n"
                                "const a = await supabase.from('notes').select('*')\n"
                                "await supabase\n  .from('notes')\n  .insert({ body })\n"
                                "await supabase.rpc('make_admin', { id })\n"
                                "await supabase.storage.from('avatars').upload(path, file)\n"),
        "src/lib/other.ts": "query.from('ignored').select()\n",  # not Supabase
    })
    data = map_surface(tmp_path).to_dict()
    routes = {r["path"]: r for r in data["routes"]}
    send = routes["/functions/v1/send-email"]
    assert send["file"] == "supabase/functions/send-email/index.ts" and send["method"] == ["ALL"]
    assert {"service_role", "outbound_http", "json_input"} <= set(send["touches"]) and not send["guards"]
    assert routes["/functions/v1/me"]["guards"] == ["auth.getUser"]
    assert not any("_shared" in path for path in routes)
    assert routes["/api/orders/:orderId"]["method"] == ["DELETE"] and routes["/api/orders/:orderId"]["path_ids"]
    assert routes["/api/users"]["guards"] == ["getServerSession"]
    assert routes["/notes"]["method"] == ["POST"]  # the (app) route group is not part of the URL
    assert routes["/api/items/:id"]["method"] == ["GET"]
    assert any("/functions/v1/send-email" in line and "service_role" in line for line in data["read_first"])
    assert data["data_access"] == [
        "bucket avatars: upload (src/pages/Notes.tsx:7)",
        "rpc make_admin: execute (src/pages/Notes.tsx:6)",
        "tabla notes: insert, select (src/pages/Notes.tsx:2, src/pages/Notes.tsx:4)",
    ]


def test_next_server_actions_and_sql_built_from_input(tmp_path):
    write(tmp_path, {
        "app/dashboard/actions.ts": ('// acciones del panel\n"use server"\n'
                                     "export async function borrarCuenta(userId: string) {\n"
                                     "  await db.query(`delete from users where id = ${userId}`)\n}\n"
                                     "export const renombrar = async (id, nombre) => {\n"
                                     "  const { user } = await auth()\n"
                                     "  await db.query('update t set n = $1 where id = $2', [nombre, id])\n}\n"),
        "app/notas/page.tsx": ("export default function Page() {\n"
                               "  async function guardar(formData) {\n    'use server'\n    await save(formData)\n  }\n"
                               "  return <form action={guardar} />\n}\n"),
        "app/otra/page.tsx": "export async function noEsAccion() { return 1 }\n",
        "server.js": ("app.post('/a/:id', (req, res) => db.query('select * from t where id = ' + req.params.id))\n"
                      "app.get('/b', (req, res) => res.send(1))\n"),
    })
    data = map_surface(tmp_path).to_dict()
    routes = {r["path"]: r for r in data["routes"]}
    borrar = routes["(acción de servidor) borrarCuenta"]
    assert borrar["method"] == ["POST"] and borrar["line"] == 3 and borrar["path_ids"] == ["userId"]
    assert "raw_sql" in borrar["touches"] and borrar["unguarded_write"]
    renombrar = routes["(acción de servidor) renombrar"]
    assert renombrar["guards"] == ["auth"] and "raw_sql" not in renombrar["touches"]  # parameters, not built
    assert routes["(acción de servidor) guardar"]["file"] == "app/notas/page.tsx"
    assert not any("noEsAccion" in path for path in routes)
    assert "raw_sql" in routes["/a/:id"]["touches"] and not routes["/b"]["touches"]  # each route its own body
    assert any("borrarCuenta" in line and "raw_sql" in line for line in data["read_first"])


def test_next_middleware_that_checks_the_session_guards_the_routes_it_matches(tmp_path):
    write(tmp_path, {
        "apps/web/src/middleware.ts": ("export function middleware(req) {\n"
                                       "  if (!req.cookies.get('session')) return NextResponse.redirect('/login')\n}\n"
                                       "export const config = { matcher: ['/api/admin/:path*', '/dashboard'] }\n"),
        "apps/web/src/app/api/admin/users/[id]/route.ts": "export async function DELETE() {}\n",
        "apps/web/src/app/api/public/route.ts": "export async function GET() {}\n",
        "apps/otra/app/api/admin/route.ts": "export async function POST() {}\n",  # another app: not its middleware
        "apps/i18n/middleware.ts": "export function middleware(req) { return rewrite(req, 'es') }\n",
        "apps/i18n/app/api/x/route.ts": "export async function POST() {}\n",
    })
    routes = {r.file: r for r in map_surface(tmp_path).routes}
    assert routes["apps/web/src/app/api/admin/users/[id]/route.ts"].guards == [
        "middleware auth (apps/web/src/middleware.ts)"]
    assert routes["apps/web/src/app/api/admin/users/[id]/route.ts"].guarded
    assert not routes["apps/web/src/app/api/public/route.ts"].guards  # outside the matcher
    assert not routes["apps/otra/app/api/admin/route.ts"].guards
    assert not routes["apps/i18n/app/api/x/route.ts"].guards  # that middleware does not check a session
