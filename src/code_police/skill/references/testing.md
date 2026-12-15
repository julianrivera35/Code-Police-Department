# Writing tests for the user's project

## Principles

- **Run tests only in the isolated copy, never in the project folder**: there they would load the real `.env`, the user's shell credentials and the network. After writing or changing test files, refresh the copy and run them there: `code-police sandbox` (or `sandbox --keep FILE` to carry a test database over), then `code-police prepare --env SECRET_KEY=dummy-secret-for-tests [--env …] -- /abs/path/.venv/bin/python -m pytest …` (on Windows the interpreter is `.venv\Scripts\python.exe`) (no extra `-q`: with a project `-q` it becomes `-qq` and the summary line disappears). When the same `--env` values repeat, keep them in a shell array: `ENVS=(--env A=1 --env B=2)`, then `code-police prepare "${ENVS[@]}" -- …` (in PowerShell: `$envs = @('--env', 'A=1')`, then `code-police prepare @envs -- …`). It runs in the copy with a clean environment and, on macOS, with the network blocked. `output_tail` has the last lines; `output_file` the whole output, masked: read it with `code-police show code-police-out/registros/prepare-ultimo.txt --find FAILED --find passed`.
- **No network, no real data.** Tests never touch the real database, real `.env` values or external services. Use a temporary database (a file under the test's temp dir, or the framework's test database), and mock outgoing HTTP calls (payment providers, email, APIs).
- **Dummy secrets**: set every environment variable the app requires at import, with values that do not look like real keys (`dummy-secret-for-tests`, not `sk_test_…`), so secret scanners do not flag the tests.
- **In-process first.** Test HTTP routes through the framework's test client: it calls the app directly, with no server and no open port, in milliseconds. Use a browser (Playwright) only for frontends, and only with the user's approval (it downloads browsers).
- **Follow the project's conventions**: existing test folder, naming and runner. If there are none, use the standard ones below.
- **Dev dependencies only with approval**, added as development dependencies (`requirements-dev.txt`, `[project.optional-dependencies] dev`, `devDependencies`), never to production dependencies.
- **Deterministic**: fixed data, no sleeps, no dependence on test order.
- **Never the real database**: if a test builds the app with its default configuration (e.g. to check what happens when a variable is missing), still point the database and upload folders to temporary paths; factories often default to `instance/`.
- **Use the project's import style** in new test files (e.g. `from conftest import …` if that is what existing tests do).
- **Only new files.** Never edit existing files (`conftest.py`, `pyproject.toml`, `pytest.ini`): shared fixtures go in one new helper module, and if imports fail, pass `--env PYTHONPATH={SANDBOX}` to `prepare` instead of changing the project's configuration.
- **Quiet output**: run with `--tb=line --assert=plain` when collecting evidence, so assertion introspection does not print response bodies. Pytest keeps only the last `-r` option: use one, e.g. `-rfE` (failures and errors) or `-rfEP` (also the output of passing verifications). If the project's configuration sets `filterwarnings` to errors, add `-W ignore::DeprecationWarning` only when the warning is not what the test checks.

## What to test

1. **Feature tests** (HTTP level, "end to end" of the backend): for each route or page, the normal path works (status code and key content).
2. **Security tests** for each protected route:
   - without logging in → 401 or redirect to login;
   - logged in as another user → 403 or 404, never the other user's data (IDOR);
   - admin-only actions as a normal user → 403;
   - injection payloads (`' OR 1=1 --`, `admin' --`) do not log in or change results;
   - user input is escaped in HTML (`<script>` comes back as `&lt;script&gt;`);
   - security headers and cookie flags (`HttpOnly`, `Secure`, `SameSite`) are present;
   - the app refuses to start without required secrets, if it was designed that way.
3. **Regression tests for findings**: one test per finding from the report, named after it (e.g. `test_h2_login_sql_injection`). If a security test from item 2 matches a finding, write it once, as the regression test. Before a fix it fails (the attack works); after the fix it passes.
   - **Open findings** (not fixed yet, or accepted risks): mark the test `@pytest.mark.xfail(strict=True, raises=AssertionError, reason="…")`, the reason in the user's language (e.g. "H12 abierto: sin límite de intentos"), or the runner's equivalent (`test.failing` in Jest/Vitest). The suite stays green, the problem stays visible, and when it is fixed the strict mark turns into a failure that reminds to remove it. `raises=AssertionError` keeps a broken test (import error, fixture bug) from passing for a confirmed finding: for the same reason, check preconditions (the user exists, the login worked) with `if not …: raise RuntimeError(...)`, never with `assert`.
   - **Forged sessions** (hard-coded signing key): sign the cookie with the key the attacker knows, read at test time from the code (e.g. parse the literal with `ast`), never pasted into the test file and never printed. After the fix the app uses another key, so the forged cookie must be rejected.
4. **Unit tests** for pure functions with logic: validation, permission checks, price or date calculations. Skip them if the project has no such logic, and say so.

A failing test means either a bug in the app or a wrong test. Investigate which. **Never weaken a security test so it passes**: if it shows a real vulnerability, report it as a finding and do not fix the app without approval.

## Recipes

### Flask (pytest)

```python
# tests/conftest.py only if the project has none; otherwise the same fixtures go in a new helper module
import importlib, sqlite3, sys
import pytest

@pytest.fixture
def app(tmp_path, monkeypatch):
    monkeypatch.setenv("SECRET_KEY", "test-secret")
    monkeypatch.chdir(tmp_path)              # if the app opens a relative DB path
    # create the schema and seed data in tmp_path here
    sys.modules.pop("app", None)            # re-import with the test environment
    module = importlib.import_module("app")  # or create_app(testing=True) if there is a factory
    module.app.config.update(TESTING=True)
    return module.app

@pytest.fixture
def client(app):
    return app.test_client()
```

- If the app opens a database at a fixed relative path (`sqlite3.connect("shop.db")`) and the repository has no schema, do not change the app: `monkeypatch.chdir(tmp_path)` and build the schema in the fixture from the queries in the code (or from migrations if there are any).
- If the session seems lost between requests with `SESSION_COOKIE_SECURE=True`, set `PREFERRED_URL_SCHEME="https"` in the test config.
- With the production config over HTTPS, Flask-WTF also checks the `Referer` (`WTF_CSRF_SSL_STRICT`): send the form's CSRF token and a `Referer` of the same host, or a POST gets 400 for reasons unrelated to the finding.
- If the app is not a package and imports fail, run with `--env PYTHONPATH={SANDBOX}` (do not edit the project's configuration).
- After the first run, check pytest's `rootdir:` / `configfile:` header in the output. If it picked up a config from a parent folder, tell the user.

### Django

`django.test.TestCase` with `self.client`, or `pytest-django` with the `client` fixture. The test database is created and destroyed automatically. Use `self.client.force_login(user)` to act as a user.

### FastAPI / Starlette

`from fastapi.testclient import TestClient; client = TestClient(app)`. Replace the database dependency with `app.dependency_overrides[get_db] = ...`.

### Express / Fastify / Koa (Node)

Export the app separately from `listen()` so tests can import it. Use `supertest(app)` (Express, Koa) or `app.inject()` (Fastify) with Jest or Vitest. Use an in-memory or temporary database.

### Static sites and frontends

Unit-test JavaScript logic with the project's runner (Vitest, Jest). Browser tests (Playwright) only with approval; they open local files or a server started by Code Police, never a public URL.
