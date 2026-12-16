import base64
import json
import secrets

from code_police import cli
from code_police.stack import detect
from code_police.supabase import SqlModel, open_expression, qname, review, split_sql, statements


def write(root, files):
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")


def fake_jwt(role, iss="supabase"):
    """A JWT-shaped key assembled at runtime: no token-like literal in the repository for secret scanners."""
    def part(data):
        return base64.urlsafe_b64encode(json.dumps(data).encode()).rstrip(b"=").decode()
    payload = {"iss": iss, "ref": "abcdefghijklmnopqrst", "role": role, "iat": 1700000000, "exp": 2000000000}
    return ".".join([part({"alg": "HS256", "typ": "JWT"}), part(payload), secrets.token_urlsafe(32)])


SERVICE = fake_jwt("service_role")
ANON = fake_jwt("anon")
DEMO = fake_jwt("service_role", iss="supabase-demo")
SB_SECRET = "sb_" + "secret_" + secrets.token_urlsafe(24)

CONFIG = """project_id = "tienda"

[api]
port = 54321
schemas = ["public", "api", "graphql_public"]

[functions.stripe-webhook]
verify_jwt = false

[functions."hello"]
verify_jwt = true # comment

[storage.buckets.avatars]
public = true

[storage.buckets.docs]
public = false
"""

INIT = """-- Tables
create table public.todos (id bigint primary key, user_id uuid, title text);
CREATE TABLE IF NOT EXISTS "public"."Profiles" (id uuid primary key);
create table notes (id int, user_id uuid);
create table private.secrets (id int);
create table public.audit (id int);
revoke all on table public.audit from anon, authenticated;
create temp table scratch (id int);
create table public.invoices (id int);
alter table public.invoices enable row level security;
create table public.dropped (id int);
drop table if exists public.dropped cascade;
create table api.items (id int);
alter table if exists "public"."Profiles" enable row level security;
do $$
begin
  alter table public.doblock enable row level security;
end
$$;
create table public.doblock (id int);
/* a /* nested */ comment; with a semicolon */
create policy "Allow all" on public.todos for all using (true) with check (true);
create policy "Public read" on public.notes for select to anon using ( true );
create policy "Owner update" on public.notes for update to authenticated using (auth.uid() = user_id);
create policy "Any user deletes" on public.notes for delete to authenticated using ( auth.uid() IS NOT NULL );
create policy "Temp open" on public.notes for insert with check (true);
create policy "r" on public.notes as restrictive for select using (true);
create policy "svc" on public.notes for all to service_role using (true);
create policy "Anyone uploads" on storage.objects for insert to anon, authenticated with check (bucket_id = 'docs');
create or replace function public.handle_new_user() returns trigger language plpgsql security definer as $$
begin
  insert into public."Profiles" (id) values (new.id); -- a ; in the body
  create table public.fake (id int);
  return new;
end;
$$;
create function public.is_admin() returns boolean language sql security definer set search_path = '' as $fn$
  select 'it''s ; fine' is not null;
$fn$;
create function public.delete_everything(uid uuid) returns void language plpgsql security definer
  set search_path = public as $fn$ begin delete from public.todos where user_id = uid; end; $fn$;
revoke execute on function public.delete_everything(uuid) from public, anon;
create function public.only_public_revoked() returns int security definer set search_path = '' language sql
  as 'select 1';
revoke all on function public.only_public_revoked() from public;
CREATE OR REPLACE FUNCTION "public"."dump_fn"() RETURNS "trigger" LANGUAGE "plpgsql" SECURITY DEFINER
  SET "search_path" TO '' AS $$ begin return new; end; $$;
create function public.later_fixed() returns void language sql security definer as $$ select 1 $$;
create function public.plain() returns int language sql as $$ select 1 $$;
create view public.todo_stats as select count(*) from public.todos;
create view public.safe_stats with (security_invoker = true) as select 1;
create view public.later_safe as select 1;
create materialized view public.mv as select 1;
create view private.internal as select 1;
insert into storage.buckets (id, name, public) values ('invoices', 'invoices', true), ('avatars2', 'avatars2', false);
insert into storage.buckets (id, name) values ('plain', 'plain');
"""

LATER = """ALTER TABLE ONLY public.notes ENABLE ROW LEVEL SECURITY;
alter table public.invoices disable row level security;
drop policy if exists "Temp open" on public.notes;
alter function public.later_fixed() set search_path = '';
revoke execute on function public.later_fixed from anon;
alter view public.later_safe set (security_invoker = on);
"""


def supabase_project(root):
    write(root, {
        "package.json": json.dumps({"dependencies": {"react": "18", "@supabase/supabase-js": "2"}}),
        "supabase/config.toml": CONFIG,
        "supabase/migrations/20240101000000_init.sql": INIT,
        "supabase/migrations/20240201000000_fix.sql": LATER,
        "supabase/tests/database/rls.test.sql": "create table public.pgtap_only (id int);\n",
        "supabase/functions/stripe-webhook/index.ts":
            "const admin = createClient(url, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!)\n"
            "return new Response('ok', { headers: { 'Access-Control-Allow-Origin': '*' } })\n",
        "supabase/functions/hello/index.ts":
            "const headers = { 'Access-Control-Allow-Origin': 'https://shop.example' }\n",
        "supabase/functions/_shared/cors.ts":
            "export const corsHeaders = {\n  'Access-Control-Allow-Origin': '*',\n}\n",
        ".env": f"VITE_SUPABASE_SERVICE_ROLE_KEY={SERVICE}\n",
        ".env.local": f"VITE_SUPABASE_ANON_KEY={ANON}\nSUPABASE_SERVICE_ROLE_KEY={SERVICE}\n",
        ".env.production": f"VITE_SUPABASE_KEY='{SERVICE}'\n",
        "src/lib/supabase.ts": f'const anon = "{ANON}"\nexport const admin = createClient(url, "{SERVICE}")\n',
        "src/lib/secret.ts": f"export const key = '{SB_SECRET}'\n",
        "src/admin.ts": "const key = process.env.SUPABASE_SERVICE_ROLE_KEY\n",
        "src/components/Note.tsx": "// never use SUPABASE_SERVICE_ROLE_KEY here\nexport const Note = () => null\n",
        "src/actions.ts": "'use server'\nconst key = process.env.SUPABASE_SERVICE_ROLE_KEY\n",
        "src/lib/supabase.test.ts": f'const key = "{SERVICE}"\n',
        "app/api/admin/route.ts": "const key = process.env.SUPABASE_SERVICE_ROLE_KEY\n",
        "scripts/seed.ts": f'const local = "{DEMO}"\nawait supabase.storage.createBucket("uploads", {{\n'
                           "  public: true,\n})\n",
        "vite.config.ts": "export default { define: { KEY: process.env.SUPABASE_SERVICE_ROLE_KEY } }\n",
    })


def by_id(data, sb):
    return [f"{i['file']}:{i['line']} {i['text']}" for i in data["issues"] if i["id"] == sb]


def has(lines, *parts):
    return any(all(part in line for part in parts) for line in lines)


def test_split_sql_respects_quotes_bodies_and_comments():
    sql = ("create function f() returns int as $body$ select 1; select 2; $body$ language sql;\n"
           "-- a comment; still a comment\n"
           "select 'a;b', \"we;ird\", E'it\\'s;' /* x; /* y; */ z; */ from t;\n"
           "select $$;$$;")
    found = split_sql(sql)
    assert len(found) == 3
    assert found[0][1].startswith("create function f()") and "select 2" not in found[0][1]
    assert found[0][2][0][1] == " select 1; select 2; "
    assert "comment" not in found[1][1] and "'a;b'" in found[1][1] and '"we;ird"' in found[1][1]
    assert [st.line for st in statements("x.sql", sql)] == [1, 3, 4]


def test_names_and_open_expressions():
    assert qname('"public"."Profiles"') == ("public", "Profiles")
    assert qname("Notes") == ("public", "notes") and qname("api . Items") == ("api", "items")
    assert open_expression(" ( TRUE ) ") == "true"
    assert open_expression('("auth"."uid"() IS NOT NULL)') == "cualquier sesión"
    assert open_expression("(select auth.role()) = 'authenticated'") == "cualquier sesión"
    assert open_expression("(\"bucket_id\" = 'avatars'::\"text\")") == "solo el bucket"
    assert open_expression("auth.uid() = user_id") is None and open_expression(None) is None


def test_model_follows_migrations_in_order(tmp_path):
    model = SqlModel()
    model.read("a.sql", INIT)
    model.read("b.sql", LATER)
    assert ("public", "fake") not in model.relations  # a CREATE TABLE inside a function body is not a table
    assert model.relations[("public", "notes")].rls and model.relations[("public", "doblock")].rls
    assert not model.relations[("public", "invoices")].rls
    assert ("public", "notes", "Temp open") not in model.policies
    assert model.functions[("public", "later_fixed")].search_path


def test_review_finds_each_supabase_mistake(tmp_path):
    supabase_project(tmp_path)
    data = review(tmp_path)
    assert data["exposed_schemas"] == ["api", "public"]

    sb1 = by_id(data, "SB1")
    assert has(sb1, "init.sql:2 public.todos: RLS nunca se activa")
    assert has(sb1, "public.invoices: RLS se desactiva en supabase/migrations/20240201000000_fix.sql:2")
    assert has(sb1, "api.items")
    for negative in ("Profiles", "notes", "secrets", "audit", "scratch", "dropped", "doblock", "fake", "pgtap"):
        assert not has(sb1, negative), negative

    sb2 = by_id(data, "SB2")
    assert has(sb2, '"Allow all"', "ALL para todos (sin TO)", "USING true, WITH CHECK true", "cualquiera (sin cuenta)")
    assert has(sb2, '"Public read"', "SELECT para anon")
    assert has(sb2, '"Any user deletes"', "DELETE para authenticated", "cualquier sesión")
    assert has(sb2, "storage.objects", '"Anyone uploads"', "solo el bucket")
    for negative in ('"Owner update"', '"Temp open"', '"r"', '"svc"'):
        assert not has(sb2, negative), negative
    assert data["issues"][0]["id"] == "SB9"  # the order follows the likely severity

    sb3 = by_id(data, "SB3")
    assert has(sb3, "public.handle_new_user(): SECURITY DEFINER sin SET search_path")
    assert len(sb3) == 1  # set search_path = '' / TO '' / a later ALTER FUNCTION … SET search_path all count

    sb4 = by_id(data, "SB4")
    assert has(sb4, "public.is_admin()") and has(sb4, "public.only_public_revoked()", "REVOKE … FROM public no basta")
    for negative in ("handle_new_user", "delete_everything", "dump_fn", "later_fixed", "plain"):
        assert not has(sb4, negative), negative
    assert any("1 funciones SECURITY INVOKER" in note for note in data["notes"])

    sb5 = by_id(data, "SB5")
    assert has(sb5, "public.todo_stats: vista sin security_invoker") and has(sb5, "public.mv: vista materializada")
    assert len(sb5) == 2

    sb6 = by_id(data, "SB6")
    assert has(sb6, "config.toml:14 bucket 'avatars' público") and has(sb6, "bucket 'invoices' público")
    assert has(sb6, "scripts/seed.ts:2 bucket 'uploads'")
    assert not has(sb6, "'docs'") and not has(sb6, "avatars2") and not has(sb6, "'plain'")

    sb7 = by_id(data, "SB7")
    assert sb7 == ["supabase/config.toml:8 función edge 'stripe-webhook': verify_jwt = false · usa la llave "
                   "service_role; no se ve verificación de firma ni de usuario"]

    sb8 = by_id(data, "SB8")
    assert has(sb8, "stripe-webhook/index.ts:2") and has(sb8, "_shared/cors.ts:2") and not has(sb8, "hello")

    sb9 = by_id(data, "SB9")
    assert has(sb9, ".env:1 VITE_SUPABASE_SERVICE_ROLE_KEY")
    assert has(sb9, ".env.production:1 VITE_SUPABASE_KEY: llave service_role con prefijo público")
    assert has(sb9, "src/lib/supabase.ts:2 llave service_role (JWT) escrita en código del frontend")
    assert has(sb9, "src/lib/secret.ts:1 llave secreta sb_secret_…")
    assert has(sb9, "src/admin.ts:1 SUPABASE_SERVICE_ROLE_KEY en código que parece del frontend")
    assert has(sb9, "vite.config.ts:1 la configuración del empaquetador")
    for negative in (".env.local", "Note.tsx", "actions.ts", "supabase.test.ts", "route.ts", "seed.ts",
                     "stripe-webhook", "supabase.ts:1"):
        assert not has(sb9, negative), negative


def test_no_key_value_reaches_the_output(tmp_path, capsys):
    supabase_project(tmp_path)
    assert cli.main(["supabase", str(tmp_path)]) == 0
    text = capsys.readouterr().out
    assert cli.main(["supabase", str(tmp_path), "--json"]) == 0
    raw = capsys.readouterr().out
    data = json.loads(raw)
    assert "SB1 · Tablas sin RLS" in text and data["counts"]["SB9"] >= 6
    for token in (SERVICE, ANON, DEMO, SB_SECRET):
        for piece in token.split("."):
            assert piece not in text and piece not in raw
    assert SB_SECRET[10:] not in text and SB_SECRET[10:] not in raw


def test_project_without_sql_says_what_cannot_be_checked(tmp_path, capsys):
    write(tmp_path, {"package.json": json.dumps({"dependencies": {"@supabase/supabase-js": "2"}}),
                     "src/main.ts": "const url = import.meta.env.VITE_SUPABASE_URL\n"})
    data = review(tmp_path)
    assert data["issues_total"] == 0 and data["exposed_schemas"] == ["public"]
    assert any("No hay archivos SQL" in note for note in data["notes"])


def test_stack_recognises_supabase_and_edge_functions(tmp_path):
    supabase_project(tmp_path)
    st = detect(tmp_path)
    assert st.services == ["supabase"] and "deno" in st.frameworks and "react" in st.frameworks
    assert st.verification_level == "browser"  # Supabase alone is not a reason for the Docker level
    assert any("`code-police supabase`" in note and "funciones edge en Deno: 2" in note for note in st.notes)

    python = tmp_path / "py"
    write(python, {"requirements.txt": "supabase==2.3\nfastapi\n"})
    assert detect(python).services == ["supabase"]

    nested = tmp_path / "mono"
    write(nested, {"apps/web/package.json": json.dumps({"dependencies": {"@supabase/ssr": "0.5"}}),
                   "apps/web/src/app.ts": "x\n"})
    assert detect(nested).services == ["supabase"]

    cli_only = tmp_path / "cli-only"
    write(cli_only, {"backend/supabase/migrations/1_init.sql": "create table t (id int);\n"})
    st = detect(cli_only)
    assert st.services == ["supabase"] and "deno" not in st.frameworks


def test_brief_has_a_short_supabase_section_only_for_supabase_projects(tmp_path, monkeypatch, capsys):
    supabase_project(tmp_path)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("PATH", "/nonexistent")  # no scanners: the brief still works
    assert cli.main(["brief"]) == 0
    out = capsys.readouterr().out
    section = out.split("## Supabase", 1)[1].split("\n## ", 1)[0]
    assert "Avisos (" in section and "SB1 " in section
    assert "- [SB9] .env:1 VITE_SUPABASE_SERVICE_ROLE_KEY" in section
    assert "… y " in section and "code-police-out/supabase.json" in section
    assert len([line for line in section.splitlines() if line.startswith("- [")]) == 12
    for piece in SERVICE.split("."):
        assert piece not in out
    saved = json.loads((tmp_path / "code-police-out" / "supabase.json").read_text(encoding="utf-8"))
    assert saved["issues_total"] > 12

    plain = tmp_path / "plain"
    write(plain, {"app.py": "from flask import Flask\napp = Flask(__name__)\n", "requirements.txt": "flask\n"})
    monkeypatch.chdir(plain)
    assert cli.main(["brief"]) == 0
    assert "## Supabase" not in capsys.readouterr().out


RLS_MISTAKES = """create table public.profiles (
  id uuid primary key references auth.users,
  display_name text,
  "role" text default 'user',
  credits int default 0,
  constraint name_len check (char_length(display_name) < 80)
);
alter table public.profiles enable row level security;
create policy "own profile" on public.profiles for update to authenticated using (auth.uid() = id);

create table public.notes (id bigint primary key, user_id uuid, body text, is_admin boolean);
alter table public.notes enable row level security;
revoke update on public.notes from authenticated;
grant update (body) on public.notes to authenticated;
create policy "own notes" on public.notes for update to authenticated using (auth.uid() = user_id);

create table public.reports (id bigint primary key, body text);
alter table public.reports enable row level security;
create policy "admins read" on public.reports for select to authenticated
  using ((auth.jwt() -> 'user_metadata' ->> 'role') = 'admin');
create function public.is_admin() returns boolean language sql security definer set search_path = ''
  as $$ select coalesce((select raw_user_meta_data ->> 'role' from auth.users where id = auth.uid()), '') = 'admin' $$;
create policy "admins delete" on public.reports for delete to authenticated using (public.is_admin());
create policy "app admins" on public.reports for update to authenticated
  using ((auth.jwt() -> 'app_metadata' ->> 'role') = 'admin');

create table public.posts (id bigint primary key, body text);
alter table public.posts enable row level security;
create policy "members read" on public.posts for select to authenticated using (auth.uid() is not null);
"""


def test_rls_mistakes_users_can_exploit_themselves(tmp_path):
    write(tmp_path, {"supabase/config.toml": 'project_id = "x"\n',
                     "supabase/migrations/20240101000000_init.sql": RLS_MISTAKES})
    data = review(tmp_path)
    sb10, sb11 = by_id(data, "SB10"), by_id(data, "SB11")
    assert has(sb10, "public.reports", '"admins read"', "lee user_metadata", "app_metadata")
    assert has(sb10, '"admins delete"', "public.is_admin()", "user_metadata")
    assert not has(sb10, '"app admins"')  # app_metadata only changes on the server
    assert has(sb11, "public.profiles", '"own profile"', "role, credits") and not has(sb11, "display_name")
    assert not has(sb11, "public.notes")  # authenticated may only UPDATE (body)
    # Open sign-up (the CLI's default): "any session" is anyone who creates an account. The file only sets
    # the local copy, so the finding asks to confirm it in the hosted project's dashboard.
    assert has(by_id(data, "SB2"), "public.posts", "basta con crear una cuenta", "confírmalo en el panel de Supabase")


def test_closed_signup_keeps_any_session_as_users_only(tmp_path):
    write(tmp_path, {"supabase/config.toml": 'project_id = "x"\n\n[auth]\nenable_signup = false\n',
                     "supabase/migrations/20240101000000_init.sql": RLS_MISTAKES})
    sb2 = by_id(review(tmp_path), "SB2")
    assert has(sb2, "public.posts", "cualquier usuario con sesión", "registro cerrado según la configuración local",
               "confírmalo en el panel de Supabase") and not has(sb2, "basta con crear una cuenta")
    write(tmp_path, {"supabase/config.toml": 'project_id = "x"\n\n[auth.email]\nenable_signup = false\n\n'
                                             '[auth.external.github]\nenabled = true\n'})
    assert has(by_id(review(tmp_path), "SB2"), "basta con crear una cuenta")  # GitHub sign-in still creates accounts


def test_without_config_any_session_points_to_the_dashboard(tmp_path):
    write(tmp_path, {"supabase/migrations/20240101000000_init.sql": RLS_MISTAKES})
    sb2 = by_id(review(tmp_path), "SB2")
    assert has(sb2, "public.posts", "cualquier usuario con sesión",
               "si el registro está abierto en el panel de Supabase")
