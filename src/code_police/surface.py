"""Deterministic map of a project's attack surface: what the agent should read first.

Instead of reading the whole code base, the agent starts from this map:

- every HTTP route (path, methods, file:line, handler), with the decorators that
  guard it (login, roles, CSRF exemptions) and what it touches: uploaded files,
  form/JSON input, raw SQL, outgoing HTTP requests, shell commands, templates
  rendered from strings, redirects built from input, ids in the path;
- templates and scripts that turn off escaping (``|safe``, ``innerHTML``…);
- where the code talks to Supabase directly (tables, ``rpc`` functions and
  storage buckets, with the operation): in an app without its own backend, that
  is the surface, and its row-level security is what protects it.

Routes come from Python frameworks (via ``ast``), Express-style JavaScript
(``app.get('/x')``), file-based API routes (Next.js, SvelteKit, Nuxt) and
Supabase edge functions. It is a static, best-effort reading. Its job is to
prioritise, never to declare something safe.
"""

from __future__ import annotations

import ast
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path

from code_police.paths import iter_files, read_regular

MAX_FILE_BYTES = 500_000
MAX_FILES = 5000
HTTP_METHODS = ("get", "post", "put", "patch", "delete")
STATE_CHANGING = {"POST", "PUT", "PATCH", "DELETE"}
PRIORITY_TOUCHES = {"uploads", "raw_sql", "outbound_http", "shell", "template_from_string", "deserialization",
                    "dynamic_code", "redirect_from_input", "archives", "bulk_import", "service_role"}

_AUTH_HINTS = re.compile(r"required|requires|auth|permission|role|admin|instructor|teacher|staff|owner|member|"
                         r"protect|guard|verified|jwt|current_user", re.IGNORECASE)
# Path parameters that name a record: id, pk, uuid, user_id, courseId… (not provider, width, slugs of pages)
_ID_PARAM = re.compile(r"^(?:id|pk|uuid|guid)$|_(?:id|pk|uuid)$|[a-z]Id$")
# Built-ins that run code: only as bare names (db.exec() or model.eval() are something else)
_BUILTIN_ONLY = {"eval", "exec"}

# Attribute/call names in a handler body -> what it touches.
_TOUCHES = {
    "request.files": "uploads",
    "request.form": "form_input",
    "request.json": "json_input",
    "request.get_json": "json_input",
    "request.args": "query_input",
    "request.headers": "header_input",
    "request.cookies": "cookie_input",
    "subprocess": "shell",
    "os.system": "shell",
    "render_template_string": "template_from_string",
    "send_file": "file_download",
    "send_from_directory": "file_download",
    "requests": "outbound_http",
    "urlopen": "outbound_http",
    "httpx": "outbound_http",
    "pickle": "deserialization",
    "yaml.load": "deserialization",
    "eval": "dynamic_code",
    "exec": "dynamic_code",
}

_TEMPLATE_RISKS = [
    (re.compile(r"\|\s*safe\b"), "jinja |safe"),
    (re.compile(r"{%\s*autoescape\s+(false|off)", re.IGNORECASE), "autoescape off"),
    (re.compile(r"\bmark_safe\s*\("), "mark_safe"),
    (re.compile(r"\.innerHTML\s*="), "innerHTML"),
    (re.compile(r"dangerouslySetInnerHTML"), "dangerouslySetInnerHTML"),
    (re.compile(r"\bv-html\b"), "v-html"),
    (re.compile(r"document\.write\s*\("), "document.write"),
]
# app.get('/x'), router.post('/x'), api.delete('/x'): any object, but the path must start with "/"
# (app.get('port') reads a setting, it is not a route)
_JS_ROUTE = re.compile(r"\b\w+\.(get|post|put|patch|delete|all)\s*\(\s*['\"`](/[^'\"`]*)['\"`]")
_JS_CODE = (".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx")
# Routes defined by where a file is: (pattern on the relative path, URL prefix).
_FILE_ROUTES = (
    (re.compile(r"(?:^|/)supabase/functions/(?P<path>[^/_][^/]*)/index\.[jt]s$"), "/functions/v1/"),  # edge function
    (re.compile(r"(?:^|/)pages/api/(?P<path>.+)\.[jt]sx?$"), "/api/"),  # Next.js, pages router
    (re.compile(r"(?:^|/)app/(?P<path>(?:.+/)?)route\.[jt]sx?$"), "/"),  # Next.js, app router
    (re.compile(r"(?:^|/)src/routes/(?P<path>(?:.+/)?)\+server\.[jt]s$"), "/"),  # SvelteKit
    (re.compile(r"(?:^|/)server/(?P<prefix>api|routes)/(?P<path>.+?)(?:\.(?P<verb>get|post|put|patch|delete))?"
                r"\.[jt]s$"), "/"),  # Nuxt
)
_EXPORTED_VERB = re.compile(r"export\s+(?:async\s+)?(?:function\s+|const\s+)(GET|POST|PUT|PATCH|DELETE)\b")
_FILE_GUARD = re.compile(r"\b((?:\w+\.)?\w*(?:[Aa]uth|[Ss]ession|[Pp]ermission|[Rr]ole|[Jj]wt|getUser|getClaims|"
                         r"currentUser)\w*)\s*\(|headers\.get\(\s*['\"](Authorization)['\"]")
_JS_TOUCHES = (
    (re.compile(r"\bfetch\s*\(|\baxios\b"), "outbound_http"),
    (re.compile(r"(?i)service_role"), "service_role"),  # a Supabase client that skips row-level security
    (re.compile(r"child_process|Deno\.Command|\bexecSync\b"), "shell"),
    (re.compile(r"\.formData\s*\(|\.upload\s*\("), "uploads"),
    (re.compile(r"\beval\s*\(|new Function\s*\("), "dynamic_code"),
    (re.compile(r"\.(?:json|text)\s*\(\s*\)"), "json_input"),
    # SQL built with the input: a template with ${…} or a string joined with +.
    (re.compile(r"(?:\.(?:query|execute|raw|unsafe)|\$(?:query|execute)RawUnsafe)\s*\(\s*(?:`[^`]*\$\{|"
                r"['\"][^'\"]*['\"]\s*\+)"), "raw_sql"),
)
# Next.js Server Actions: functions the browser can call with a POST, in a "use server" file or with the
# directive as their first line.
_USE_SERVER_FILE = re.compile(r"\A\s*(?:(?://[^\n]*|/\*.*?\*/)\s*)*['\"]use server['\"]", re.DOTALL)
_EXPORTED_ACTION = re.compile(r"export\s+(?:default\s+)?(?:async\s+function\s+(\w+)\s*\(([^)]*)\)|"
                              r"const\s+(\w+)\s*=\s*async\s*\(([^)]*)\))")
_INLINE_ACTION = re.compile(r"(?:async\s+function\s+(\w+)\s*\(([^)]*)\)|const\s+(\w+)\s*=\s*async\s*\(([^)]*)\)\s*=>)"
                            r"\s*\{\s*['\"]use server['\"]")
_ACTION_BODY = 1500
# Next.js middleware (proxy.ts since Next 16) runs before the routes its `matcher` names: when it checks the session,
# it guards them.
_NEXT_MIDDLEWARE = re.compile(r"(?:^|/)(?:middleware|proxy)\.[jt]s$")
_NEXT_ROUTE = re.compile(r"(?:^|/)(?:pages/api/.+|app/(?:.+/)?route)\.[jt]sx?$")
_MIDDLEWARE_AUTH = re.compile(r"(?i)auth|session|token|login|cookies\.get|status:\s*40[13]")
_MATCHER = re.compile(r"matcher\s*:\s*(\[[^\]]*\]|['\"`][^'\"`]*['\"`])")
# Supabase from the code: supabase.from('notes').insert(…), .rpc('fn'), storage.from('avatars').upload(…).
_DB_CALL = re.compile(r"(?P<storage>\.storage\s*)?\.from\(\s*['\"`](?P<name>[\w.-]+)['\"`]\s*\)"
                      r"|\.rpc\(\s*['\"`](?P<rpc>[\w.]+)['\"`]")
_TABLE_OPS = re.compile(r"\.\s*(select|insert|update|upsert|delete)\s*\(")
_BUCKET_OPS = re.compile(r"\.\s*(upload|update|download|remove|list|move|copy|createSignedUrls?|getPublicUrl)\s*\(")


@dataclass
class Route:
    method: list[str]
    path: str
    file: str
    line: int
    handler: str
    guards: list[str] = field(default_factory=list)
    touches: list[str] = field(default_factory=list)
    path_ids: list[str] = field(default_factory=list)
    ownership: list[str] = field(default_factory=list)
    misplaced_guards: list[str] = field(default_factory=list)  # auth decorators above @route: they do nothing

    @property
    def guarded(self) -> bool:
        return any(_AUTH_HINTS.search(g) for g in self.guards)

    @property
    def unguarded_write(self) -> bool:
        return bool(set(self.method) & STATE_CHANGING) and not self.guarded


@dataclass
class Surface:
    routes: list[Route] = field(default_factory=list)
    template_risks: list[dict] = field(default_factory=list)
    data_access: list[dict] = field(default_factory=list)  # {kind, name, operation, file, line}
    files_scanned: int = 0

    def compact_routes(self) -> dict[str, list[str]]:
        """Routes grouped by file, one short line each: line method path · guards · owner check · touches."""
        grouped: dict[str, list[str]] = {}
        for r in self.routes:
            guard = ",".join(g.split(".")[-1] for g in r.guards) or "SIN GUARDA"
            parts = [f"{r.line} {'/'.join(r.method)} {r.path}", guard]
            if r.ownership:
                parts.append("dueño: " + ",".join(r.ownership))
            if r.touches:
                parts.append(",".join(r.touches))
            grouped.setdefault(r.file, []).append(" · ".join(parts))
        return grouped

    def to_dict(self) -> dict:
        routes = [{**asdict(r), "unguarded_write": r.unguarded_write} for r in self.routes]

        def idor_candidate(r: dict) -> bool:
            return bool(r["path_ids"]) and not r["ownership"] and not any(
                re.search(r"admin|staff|superuser", g, re.IGNORECASE) for g in r["guards"])

        priority = [f"{'/'.join(r['method'])} {r['path']} ({r['file']}:{r['line']})"
                    + (f" · toca: {', '.join(t for t in r['touches'] if t in PRIORITY_TOUCHES)}"
                       if PRIORITY_TOUCHES & set(r["touches"]) else "")
                    + (" · id sin chequeo de dueño visible" if idor_candidate(r) else "")
                    + (f" · {', '.join(r['misplaced_guards'])} está encima de la ruta: no la protege"
                       if r["misplaced_guards"] else "")
                    for r in routes
                    if r["unguarded_write"] or PRIORITY_TOUCHES & set(r["touches"]) or idor_candidate(r)
                    or r["misplaced_guards"]]
        # Public routes, listed so nobody has to work them out from the full map.
        without_guard = [f"{'/'.join(r.method)} {r.path} ({r.file}:{r.line})" for r in self.routes if not r.guarded]
        return {"files_scanned": self.files_scanned, "routes_total": len(routes),
                "routes_with_auth_guard": len(routes) - len(without_guard), "routes_without_guard": without_guard,
                "read_first": priority, "routes": routes, "template_risks": self.template_risks,
                "data_access": self.data_access_lines()}

    def data_access_lines(self) -> list[str]:
        """One line per table, rpc function or bucket the code reaches: its operations and up to three places."""
        grouped: dict[tuple[str, str], list[dict]] = {}
        for access in self.data_access:
            grouped.setdefault((access["kind"], access["name"]), []).append(access)
        lines = []
        for (kind, name), items in sorted(grouped.items()):
            operations = sorted({a["operation"] for a in items})
            places = ", ".join(f"{a['file']}:{a['line']}" for a in items[:3])
            more = f" y {len(items) - 3} más" if len(items) > 3 else ""
            lines.append(f"{kind} {name}: {', '.join(operations)} ({places}{more})")
        return lines


def source_files(root: Path):
    return iter_files(root, max_files=MAX_FILES)


def _dotted(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return f"{_dotted(node.value)}.{node.attr}"
    if isinstance(node, ast.Call):
        return _dotted(node.func)
    return ""


def _string_arg(call: ast.Call, index: int = 0) -> str | None:
    arg = call.args[index] if len(call.args) > index else None
    if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
        return arg.value
    return None


def _keyword_strings(call: ast.Call, name: str) -> list[str]:
    for kw in call.keywords:
        if kw.arg == name and isinstance(kw.value, (ast.List, ast.Tuple)):
            return [e.value.upper() for e in kw.value.elts if isinstance(e, ast.Constant) and isinstance(e.value, str)]
        if kw.arg == name and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
            return [kw.value.value]
    return []


def _blueprint_prefixes(tree: ast.Module) -> dict[str, str]:
    """``bp = Blueprint("x", __name__, url_prefix="/x")`` -> {"bp": "/x"}."""
    prefixes = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call) and \
                _dotted(node.value.func).split(".")[-1] in ("Blueprint", "APIRouter"):
            prefix = _keyword_strings(node.value, "url_prefix") or _keyword_strings(node.value, "prefix")
            for target in node.targets:
                if isinstance(target, ast.Name):
                    prefixes[target.id] = prefix[0] if prefix else ""
    return prefixes


_HELPER_HINTS = [
    (re.compile(r"upload|save_image|store_file|save_file|attachment|avatar"), "uploads"),
    (re.compile(r"^fetch(?!_?(?:one|all|many|row|rows|val|first|scalar))|preview|deliver|send_webhook|safe_http|"
                r"http_get|import_from_url|download_url"), "outbound_http"),
    (re.compile(r"zipfile|unzip|extract|archive|zip_\w+|\w+_zip"), "archives"),
    (re.compile(r"csv|import_rows|bulk"), "bulk_import"),
]


_OWNERSHIP_CALL = re.compile(r"(get_\w+_or_(404|403|abort)|editable|can_\w+|check_\w*access|_access$|owner|"
                             r"enroll?ed|is_member|membership|"
                             r"authori[sz]e|ensure_\w+|require_\w+|has_perm|(?<!url)_for$|for_user)", re.IGNORECASE)
_DENIES = re.compile(r"abort\(\s*(401|403|404)|Forbidden|NotFound|Unauthorized|PermissionDenied|get_or_404|"
                     r"first_or_404|one_or_404")


def _is_ownership_helper(func: ast.AST) -> bool:
    """A local helper that denies access (abort 403/404, Forbidden…) or compares with current_user."""
    body = ast.unparse(func)
    return bool(_DENIES.search(body)) or "current_user" in body


def _ownership(func: ast.AST, helpers: dict[str, ast.AST] | None = None) -> list[str]:
    """How a handler ties the record to the user: helper calls, or comparisons/filters with current_user.

    ``helpers`` are the module's own functions: a call to one that denies access
    (one level deep) counts as an ownership check.
    """
    helpers = helpers or {}
    found: list[str] = []
    for node in ast.walk(func):
        text = ""
        if isinstance(node, ast.Call):
            name = _dotted(node.func).split(".")[-1]
            if name == "url_for":
                continue
            if _OWNERSHIP_CALL.search(name):
                text = f"{name}()"
            elif name in helpers and _is_ownership_helper(helpers[name]):
                text = f"{name}() [helper]"
            elif any(_dotted(value).startswith("current_user")
                     for value in [*node.args, *(k.value for k in node.keywords)]
                     if isinstance(value, (ast.Attribute, ast.Name))):
                text = ast.unparse(node)[:80]  # scoped to the logged-in user: f(current_user, …), filter_by(user_id=…)
        elif isinstance(node, ast.Compare) and "current_user" in ast.unparse(node):
            text = ast.unparse(node)[:80]
        if text and text not in found:
            found.append(text)
    return found[:5]


def _is_sql_string(node: ast.AST) -> bool:
    """A string built in code (literal, f-string, concatenation or %-format): raw SQL when passed to execute."""
    if isinstance(node, ast.Constant):
        return isinstance(node.value, str)
    return isinstance(node, (ast.JoinedStr, ast.BinOp)) or (
        isinstance(node, ast.Call) and _dotted(node.func).endswith(".format"))


def _mentions_request(node: ast.AST) -> bool:
    return any(isinstance(n, ast.Name) and n.id == "request" for n in ast.walk(node))


def _touches(func: ast.AST) -> list[str]:
    found: set[str] = set()
    for node in ast.walk(func):
        if isinstance(node, ast.Call):
            callee = _dotted(node.func)
            if callee.split(".")[-1] == "text" or (callee.endswith("execute") and node.args
                                                   and _is_sql_string(node.args[0])):
                found.add("raw_sql")
            if callee.split(".")[-1] == "redirect" and any(_mentions_request(a) for a in node.args):
                found.add("redirect_from_input")
            # Helpers named after what they do (the real work is often in a service module).
            last = callee.split(".")[-1].lower()
            for pattern, label in _HELPER_HINTS:
                if pattern.search(last):
                    found.add(label)
        name = _dotted(node) if isinstance(node, (ast.Attribute, ast.Name, ast.Call)) else ""
        if not name:
            continue
        for key, label in _TOUCHES.items():
            if key in _BUILTIN_ONLY:
                if name == key:
                    found.add(label)
            elif name == key or name.startswith(key + ".") or name.endswith("." + key):
                found.add(label)
    return sorted(found)


def _route_owner(dec: ast.AST) -> str:
    return _dotted(dec.func).rpartition(".")[0] if isinstance(dec, ast.Call) else ""


_AUTH_BODY = re.compile(r"current_user|login|abort\((401|403)|Unauthorized|Forbidden|token", re.IGNORECASE)


def _before_request_guards(tree: ast.Module) -> dict[str, list[str]]:
    """Blueprint-wide guards: ``@bp.before_request`` functions that check the user."""
    guards: dict[str, list[str]] = {}
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for dec in node.decorator_list:
            name = _dotted(dec)
            if name.endswith(".before_request") or name.endswith(".before_app_request"):
                body = ast.unparse(node)
                label = f"before_request:{node.name}" + (" (auth)" if _AUTH_BODY.search(body) else "")
                guards.setdefault(name.rpartition(".")[0], []).append(label)
    return guards


def _route_from_decorator(dec: ast.AST, prefixes: dict[str, str]) -> tuple[list[str], str] | None:
    if not isinstance(dec, ast.Call):
        return None
    func = _dotted(dec.func)
    owner, _, verb = func.rpartition(".")
    path = _string_arg(dec)
    if path is None:
        return None
    prefix = prefixes.get(owner, "")
    if verb == "route":
        methods = _keyword_strings(dec, "methods") or ["GET"]
    elif verb in HTTP_METHODS or verb == "api_route":
        methods = [verb.upper()] if verb in HTTP_METHODS else (_keyword_strings(dec, "methods") or ["GET"])
    else:
        return None
    return methods, prefix + path


def _python_routes(rel: str, text: str) -> list[Route]:
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError):
        return []
    prefixes = _blueprint_prefixes(tree)
    blueprint_guards = _before_request_guards(tree)
    helpers = {n.name: n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
    routes = []
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        decorators = node.decorator_list
        route_at = [i for i, d in enumerate(decorators) if _route_from_decorator(d, prefixes)]
        if not route_at:
            continue
        found = [_route_from_decorator(decorators[i], prefixes) for i in route_at]
        # Decorators apply bottom-up: only those below the route decorator wrap the function it registers.
        # `@login_required` above `@app.route` leaves the route public (a classic mistake).
        top = route_at[0]
        guards = [_dotted(d) for i, d in enumerate(decorators) if i > top and i not in route_at]
        misplaced = [_dotted(d) for i, d in enumerate(decorators[:top]) if _AUTH_HINTS.search(_dotted(d))]
        owners = {_route_owner(decorators[i]) for i in route_at}
        guards += [g for owner in owners for g in blueprint_guards.get(owner, [])]
        for arg_default in [*node.args.defaults, *node.args.kw_defaults]:
            if isinstance(arg_default, ast.Call) and _dotted(arg_default.func).endswith("Depends"):
                guards.append(f"Depends({_dotted(arg_default.args[0]) if arg_default.args else ''})")
        touches = _touches(node)
        for methods, route_path in found:
            params = [a or b for a, b in re.findall(r"<(?:\w+:)?(\w+)>|\{(\w+)(?::[^}]*)?\}", route_path)]
            routes.append(Route(methods, route_path, rel, node.lineno, node.name, guards, touches,
                                [p for p in params if _ID_PARAM.search(p)], _ownership(node, helpers), misplaced))
    return routes


def _js_routes(rel: str, text: str) -> list[Route]:
    routes = []
    matches = list(_JS_ROUTE.finditer(text))
    for i, match in enumerate(matches):
        line = text.count("\n", 0, match.start()) + 1
        verb, path = match.group(1).upper(), match.group(2)
        snippet = text[match.end(): match.end() + 300]
        guards = sorted(set(re.findall(r"\b(\w*(?:auth|login|require|permission|role)\w*)\b", snippet,
                                       re.IGNORECASE)))
        ids = [p for p in re.findall(r":(\w+)", path) if _ID_PARAM.search(p)]
        end = matches[i + 1].start() if i + 1 < len(matches) else len(text)  # up to the next route
        touches = _js_touches(text[match.end(): min(end, match.end() + _ACTION_BODY)])
        routes.append(Route(["ALL"] if verb == "ALL" else [verb], path, rel, line, "", guards, touches, ids))
    return routes


def _file_route_path(prefix: str, path: str) -> str:
    """URL of a file-based route: index and route groups dropped, [id] as :id, [...slug] as *."""
    parts = [p for p in path.strip("/").split("/") if p and p != "index" and not re.fullmatch(r"\(.*\)", p)]
    parts = ["*" if p.startswith("[...") or p.startswith("[[...") else
             ":" + p.strip("[]") if p.startswith("[") else p for p in parts]
    return prefix + "/".join(parts)


def _file_routes(rel: str, text: str) -> list[Route]:
    for pattern, prefix in _FILE_ROUTES:
        match = pattern.search(rel)
        if not match:
            continue
        groups = match.groupdict()
        url = _file_route_path(prefix + (groups["prefix"] + "/" if groups.get("prefix") == "api" else ""),
                               groups["path"])
        verbs = sorted(set(_EXPORTED_VERB.findall(text))) or [(groups.get("verb") or "all").upper()]
        guards, touches = _file_guards(text), _js_touches(text)
        ids = [p[1:] for p in url.split("/") if p.startswith(":") and _ID_PARAM.search(p[1:])]
        line = next((text.count("\n", 0, m.start()) + 1 for m in re.finditer(r"Deno\.serve|serve\(|export", text)), 1)
        return [Route(verbs, url, rel, line, "", guards, touches, ids)]
    return []


def _js_touches(text: str) -> list[str]:
    return sorted({touch for pattern, touch in _JS_TOUCHES if pattern.search(text)})


def _file_guards(text: str) -> list[str]:
    return sorted({g for found in _FILE_GUARD.findall(text) for g in found if g})[:5]


def _server_actions(rel: str, text: str) -> list[Route]:
    pattern = _EXPORTED_ACTION if _USE_SERVER_FILE.match(text) else _INLINE_ACTION
    actions = []
    for match in pattern.finditer(text):
        name = match.group(1) or match.group(3)
        params = re.findall(r"\b([A-Za-z_]\w*)\b", (match.group(2) or match.group(4) or "").split("=")[0])
        body = text[match.start(): match.start() + _ACTION_BODY]
        body = body[:body.find("\nexport ", 1)] if "\nexport " in body[1:] else body
        ids = list(dict.fromkeys(p for p in params if _ID_PARAM.search(p)))
        actions.append(Route(["POST"], f"(acción de servidor) {name}", rel, text.count("\n", 0, match.start()) + 1,
                             name, _file_guards(body), _js_touches(body), ids))
    return actions


def _data_access(rel: str, text: str) -> list[dict]:
    if "supabase" not in text.lower():
        return []  # .from('x') of another library
    found = []
    for match in _DB_CALL.finditer(text):
        after = text[match.end(): match.end() + 400]
        if match.group("rpc"):
            kind, name, operation = "rpc", match.group("rpc"), "execute"
        else:
            kind = "bucket" if match.group("storage") else "tabla"
            op = (_BUCKET_OPS if kind == "bucket" else _TABLE_OPS).search(after)
            name, operation = match.group("name"), op.group(1) if op else "?"
        found.append({"kind": kind, "name": name, "operation": operation, "file": rel,
                      "line": text.count("\n", 0, match.start()) + 1})
    return found


def _template_risks(rel: str, text: str) -> list[dict]:
    risks = []
    for pattern, label in _TEMPLATE_RISKS:
        for match in pattern.finditer(text):
            risks.append({"file": rel, "line": text.count("\n", 0, match.start()) + 1, "pattern": label})
    return risks


def _matches(pattern: str, path: str) -> bool:
    """A middleware matcher (path-to-regexp: /dashboard/:path*, or a regular expression) against a route path."""
    regex = re.sub(r":\w+\*", ".*", pattern)
    regex = re.sub(r":\w+\+", ".+", regex)
    regex = re.sub(r":\w+\?", "[^/]*", regex)
    regex = re.sub(r":\w+", "[^/]+", regex)
    sample = re.sub(r":\w+", "1", path).replace("*", "x")
    try:
        return re.fullmatch(regex + "/?", sample) is not None
    except re.error:
        return True  # a matcher we cannot read: it may cover the route, the guard is listed for the agent to check


def _apply_middleware(routes: list[Route], rel: str, text: str) -> None:
    if not _MIDDLEWARE_AUTH.search(text):
        return  # redirects, headers or languages: not a session check
    folder = rel.rpartition("/")[0]
    app_root = folder.rpartition("/")[0] if folder == "src" or folder.endswith("/src") else folder  # src/middleware.ts
    found = _MATCHER.search(text)
    matchers = re.findall(r"['\"`]([^'\"`]+)['\"`]", found.group(1)) if found else []
    for route in routes:
        inside = not app_root or route.file.startswith(app_root + "/")
        if inside and _NEXT_ROUTE.search(route.file) and (not found or any(_matches(m, route.path) for m in matchers)):
            route.guards.append(f"middleware auth ({rel})")


def map_surface(root: Path) -> Surface:
    root = root.resolve()
    surface = Surface()
    middlewares: dict[str, str] = {}
    for path in source_files(root):
        suffix = path.suffix.lower()
        if suffix not in (".py", ".js", ".ts", ".mjs", ".cjs", ".html", ".htm", ".jinja", ".jinja2", ".j2",
                          ".vue", ".jsx", ".tsx", ".erb", ".twig"):
            continue
        raw = read_regular(path, MAX_FILE_BYTES)
        if raw is None:
            continue
        surface.files_scanned += 1
        text = raw.decode("utf-8", "replace")
        rel = path.relative_to(root).as_posix()
        if suffix == ".py":
            surface.routes += _python_routes(rel, text)
        elif suffix in _JS_CODE:
            surface.routes += _file_routes(rel, text) or (_js_routes(rel, text) if suffix in _JS_CODE[:4] else [])
            surface.routes += _server_actions(rel, text)
            surface.data_access += _data_access(rel, text)
            if _NEXT_MIDDLEWARE.search(rel):
                middlewares[rel] = text
        if suffix != ".py":
            surface.template_risks += _template_risks(rel, text)
    for rel, text in middlewares.items():
        _apply_middleware(surface.routes, rel, text)
    surface.routes.sort(key=lambda r: (r.file, r.line))
    return surface
