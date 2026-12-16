# Review checklist

Every item has an id and a *quick check*: its result is already in `code-police brief` (quick searches and routes), so you read only around its matches. In the coverage matrix (`references/coverage.md`), each id must end up as *checked* (with the file and line you looked at), *not applicable* (with the reason), linked to a finding, or *pendiente* in fast mode when the reading budget ran out. The tags give the categories to use in the report: OWASP Top 10 (2025) and ISO/IEC 27001:2022 Annex A control.

## A01 Broken access control · ISO 8.3, 8.26

- **AC1** Every route or API that reads or changes data checks that the user is logged in **and** allowed to touch that specific record (no IDs taken from the request without an ownership check).
  *Quick check:* `surface --full`: routes with ids in the path; read one or two handlers per module and look for the ownership check (`owner`, `user_id ==`, `get_or_404` filtered by user).
- **AC2** Admin and instructor features are protected on the server, not only hidden in the UI.
  *Quick check:* `surface`: `unguarded_write` and admin/instructor paths without a role guard.
- **AC3** Pages about users (profiles, public pages, APIs) expose only what that kind of user agreed to make public; sequential ids cannot be walked to list private people.
  *Quick check:* `surface --full`: public GET routes with `user`/`profile` in the path.
- **AC4** CORS does not allow any origin together with credentials (cookies).
  *Quick check:* search `CORS|Access-Control-Allow-Origin|supports_credentials`.
- **AC5** File paths built from user input cannot escape their folder (`../`), including names inside uploaded archives.
  *Quick check:* search `send_file|send_from_directory|open\(|os.path.join|safe_join|extract`.

## A02 Security misconfiguration · ISO 8.9

- **CF1** Debug mode, stack traces and default accounts are off outside development, also when a configuration variable is missing (check the default).
  *Quick check:* search `DEBUG|debug=|default.*config|getenv\(.*CONFIG` in the configuration and app factory.
- **CF2** Security headers on web apps: Content-Security-Policy, Strict-Transport-Security, X-Content-Type-Options, frame protection.
  *Quick check:* search the header names `Content-Security-Policy|Strict-Transport-Security|X-Frame-Options|nosniff`.
- **CF3** Session and remember-me cookies are `HttpOnly`, `Secure` and `SameSite`.
  *Quick check:* search `SESSION_COOKIE|REMEMBER_COOKIE|set_cookie|httponly|samesite`.
- **CF4** Links built from the request's `Host` header (emails, certificates, redirects) cannot be pointed at another domain.
  *Quick check:* search `_external=True|request.host|request.url_root|TRUSTED_HOSTS|SERVER_NAME`.
- **CF5** Dockerfiles do not run as root without need, and do not copy secrets into images.
  *Quick check:* read the Dockerfile and `.dockerignore`.

## A03 Software supply chain failures · ISO 5.21, 8.8

- **SC1** Dependencies have no known vulnerabilities (tool output) and come from official registries.
  *Quick check:* scan output (`dependency` findings).
- **SC2** A lockfile is committed; versions are not left fully open.
  *Quick check:* look for lockfiles; compare pinned and installed versions.
- **SC3** No scripts piped from the internet into a shell during build.
  *Quick check:* search `curl .*\| *(ba)?sh|wget .*\| *sh` in Dockerfiles and scripts.

## A04 Cryptographic failures · ISO 8.24

- **CR1** Passwords hashed with bcrypt, scrypt, Argon2 or PBKDF2, never MD5/SHA1 or plain text.
  *Quick check:* search `md5|sha1|hashlib|bcrypt|scrypt|argon2|generate_password_hash`.
- **CR2** No home-made encryption; no hard-coded keys or IVs.
  *Quick check:* search `Fernet|AES|encrypt|iv=|nonce=`.
- **CR3** Tokens stored server-side (API tokens, reset tokens) are stored hashed.
  *Quick check:* search where API and reset tokens are stored (`token` columns) and whether a hash is stored.
- **CR4** Sensitive data travels over HTTPS and is not stored when not needed.
  *Quick check:* search `http://` in configuration and outgoing calls.

## A05 Injection · ISO 8.28

- **IN1** SQL/NoSQL built with parameters or an ORM, never by joining strings with user input; sort columns and table names come from a fixed list.
  *Quick check:* scan output (`raw_sql`) and `surface` routes that touch `raw_sql`; check how sort and filter values reach the query.
- **IN2** No user input in shell commands, `eval`, template rendering or dynamic imports.
  *Quick check:* search `subprocess|os.system|eval\(|exec\(|render_template_string|Template\(`.
- **IN3** Output to HTML is escaped; no `innerHTML` / `dangerouslySetInnerHTML` / `v-html` / `|safe` with untrusted data (XSS). User-supplied HTML or Markdown is sanitized with an allow-list.
  *Quick check:* `surface` → `template_risks`; then where user HTML/Markdown is cleaned (`bleach|nh3|sanitize`).
- **IN4** Server-side requests to URLs taken from users (previews, imports, webhooks) cannot reach internal addresses (SSRF), including after redirects and DNS changes. Listed here with the other input checks, but OWASP 2025 files SSRF under **A01** (CWE-918): use A01:2025 in the report.
  *Quick check:* `surface` routes that touch `outbound_http`; read the function that validates the URL.
- **IN5** Exported files (CSV, spreadsheets) neutralize cells that start with `=`, `+`, `-`, `@`.
  *Quick check:* search `csv.writer|to_csv|text/csv` and look for formula neutralisation.

## A06 Insecure design · ISO 8.25, 8.27

- **DS1** Sensitive operations (payments, password reset, deletions) have limits, confirmations and rate limiting.
  *Quick check:* `surface` routes for payments, password reset and deletions; search `limit|throttle|rate`.
- **DS2** Business limits (attempts, quotas, one-per-user rules) are enforced atomically: two simultaneous requests cannot both pass the check (race conditions).
  *Quick check:* search a count followed by an insert: `count\(|remaining|attempts` near `add\(|insert`.
- **DS3** Uploads have size and resource limits, including the decoded size of images and the expanded size of archives.
  *Quick check:* `surface` routes that touch `uploads`/`archives`; search `MAX_CONTENT_LENGTH|MAX_IMAGE|Image.open|ZipFile`.
- **DS4** Security decisions are made on the server, never trusted from the client.
  *Quick check:* `surface`: values like `price`, `role`, `is_admin`, `user_id` read from the request.

## A07 Authentication failures · ISO 5.17, 8.5

- **AU1** Login has rate limiting or lockout.
  *Quick check:* search `limiter|rate_limit|lockout|failed_login|attempts` around the login handler.
- **AU2** Logging out invalidates the session **on the server**, including remember-me / persistent-login tokens and API tokens meant to end with it; a copied cookie must stop working.
  *Quick check:* read the logout handler: does it invalidate a server-side token or session, and the remember-me cookie?
- **AU3** Sessions and remember-me tokens expire after a reasonable time; changing the password ends other sessions.
  *Quick check:* search `REMEMBER_COOKIE_DURATION|PERMANENT_SESSION_LIFETIME|expires`; password change handler.
- **AU4** Login, registration and password reset do not reveal whether an account exists (same message and similar timing for existing and unknown emails).
  *Quick check:* read the messages of login, registration and password reset for existing vs unknown emails.
- **AU5** The session id changes at login (no session fixation).
  *Quick check:* search `session.clear|regenerate|login_user` in the login handler.
- **AU6** Password reset tokens expire, are single-use and are not predictable; JWTs verify signature and algorithm.
  *Quick check:* search `reset|token|jwt.decode|algorithms=`.
- **AU7** No default, shared or seeded credentials can exist in production (seed commands refuse to run there).
  *Quick check:* read the seed / fixtures command: does it refuse to run in production?

## A08 Software or data integrity failures · ISO 8.26, 8.28

- **IT1** No deserialization of untrusted data (`pickle`, unsafe YAML loaders, Java serialization).
  *Quick check:* search `pickle|yaml.load|marshal|jsonpickle`.
- **IT2** Incoming webhooks verify signatures; outgoing ones are signed.
  *Quick check:* search `webhook|signature|hmac`.
- **IT3** Uploaded files are checked by content (not only extension) and served so the browser cannot run them as pages.
  *Quick check:* `surface` routes that touch `uploads`; check content-type checks and how files are served (`as_attachment`).

## A09 Security logging and alerting failures · ISO 8.15, 8.16

- **LG1** Logins, failures and permission errors are logged.
  *Quick check:* search `logger|logging|log\.`.
- **LG2** Logs never contain passwords, tokens or full personal data.
  *Quick check:* read the log calls found for LG1.

## A10 Mishandling of exceptional conditions · ISO 8.28

- **EX1** Errors fail closed (deny access) instead of open.
  *Quick check:* search `except` around permission checks.
- **EX2** Database writes are committed or rolled back explicitly; a missing commit can hide a vulnerability that will appear when someone "fixes" it.
  *Quick check:* search `commit\(` near writes in the routes of `read_first`.
- **EX3** Error messages shown to users do not leak internals.
  *Quick check:* search `errorhandler|traceback|str\(e\)` in responses.
- **EX4** Empty `catch`/`except` blocks do not hide security-relevant failures.
  *Quick check:* search `except: *pass|except Exception: *pass`.

## Secrets · A04 (or A07 when it is a login/session secret) · CWE-798 · ISO 5.17, 8.4

- **SE1** No API keys, passwords, tokens or private keys in code, config committed to git, or git history.
  *Quick check:* scan output (`secret` findings) and git history findings.
- **SE2** Framework signing secrets (`SECRET_KEY`, `secret_key`, JWT secrets) come from the environment, not the code: with them an attacker can forge sessions (A07, CWE-321).
  *Quick check:* search `SECRET_KEY|secret_key|JWT_SECRET` and whether it comes from the environment.
- **SE3** `.env`, keys and database dumps are not copied into Docker images (`.dockerignore`).
  *Quick check:* Dockerfile and `.dockerignore`.
- **SE4** `.env` files are in `.gitignore`; an `.env.example` without real values exists if needed.
  *Quick check:* `.gitignore` and `git ls-files`.

## Environments and test data · ISO 8.31, 8.33

- **EN1** Development, test and production use separate configuration and data.
  *Quick check:* configuration classes / settings files per environment.
- **EN2** Tests and seeds do not use real personal data.
  *Quick check:* seeds and fixtures: real-looking personal data?

## Supabase · A01 (except where noted) · ISO 8.3, 8.26

Only when the stack lists `supabase`; otherwise one line covers the section: `SB1-SB11 · no aplica · sin Supabase`. Quick checks: the brief's `Supabase` section (`code-police supabase` lists every line). The anon key ships in the frontend, so anything the `anon` role can do, anyone can do. Full mode confirms SB1, SB2, SB4, SB5 and SB6 against a local Supabase (`references/full-mode.md`, Supabase).

- **SB1** Every table in a schema the API exposes (`public`, or `[api] schemas`) has RLS enabled, and no later migration disables it.
  *Quick check:* SB1 lines; confirm no other migration enables it (dynamic `DO`/`EXECUTE`) and the table is not revoked from `anon`.
- **SB2** Policies do not let every row through: `USING (true)` / `WITH CHECK (true)`, `auth.uid() IS NOT NULL` or only `bucket_id = '…'` on writes; owner checks compare a column with `auth.uid()`. No `TO` clause means every role, `anon` included. "Any session" with sign-up open (`enable_signup`, on by default) is anyone: they create an account first. The config file sets only the local copy: a hosted project's sign-up is set in its dashboard.
  *Quick check:* SB2 lines; for SELECT, decide whether those rows are meant to be public.
- **SB3** `SECURITY DEFINER` functions fix `search_path` (`SET search_path = ''`) and qualify names (A02, CWE-426).
  *Quick check:* SB3 lines.
- **SB4** `SECURITY DEFINER` functions in exposed schemas are revoked from `anon` (Supabase grants it EXECUTE directly: `FROM public` is not enough) or check `auth.uid()` and the caller's rights themselves: anyone can call them through `/rest/v1/rpc/`.
  *Quick check:* SB4 lines; read the body for its own checks.
- **SB5** Views in exposed schemas use `security_invoker = true` (otherwise they run as their owner and skip RLS); materialized views never apply RLS and need their grants revoked.
  *Quick check:* SB5 lines.
- **SB6** Buckets holding private files are not public (SQL, `config.toml`/`config.jsonc`, `createBucket`).
  *Quick check:* SB6 lines; what the bucket stores.
- **SB7** Edge functions keep `verify_jwt` on, or verify the caller themselves: a webhook signature or `auth.getUser()` (A07, CWE-306).
  *Quick check:* SB7 line says whether the function uses the service_role key and whether a verification is visible.
- **SB8** Edge functions do not answer `Access-Control-Allow-Origin: *` when they act for the logged-in user.
  *Quick check:* SB8 lines.
- **SB9** The `service_role` key (or an `sb_secret_` key) never reaches the browser: not in frontend code, not under a public prefix (`VITE_`, `NEXT_PUBLIC_`, `EXPO_PUBLIC_`, `REACT_APP_`), not in bundler config (A04, CWE-798). Files under `supabase/functions/` are server-side.
  *Quick check:* SB9 lines; for "parece del frontend", check whether the file only runs on the server.
- **SB10** Authorization never reads `user_metadata` (`auth.jwt() -> 'user_metadata'`, `raw_user_meta_data`), in a policy or in a function a policy calls: every user can edit their own with `supabase.auth.updateUser`. Roles go in `app_metadata` or a table only the server writes (A01, CWE-639).
  *Quick check:* SB10 lines.
- **SB11** A user who may UPDATE their own row cannot change its privilege columns (`role`, `is_admin`, `plan`, `credits`…): `GRANT UPDATE (column, …)` limits the columns, or a trigger refuses the change (A01, CWE-915). Postgres reuses `USING` as `WITH CHECK` when a policy has none, so a missing `WITH CHECK` alone does not let a user hand a row to someone else.
  *Quick check:* SB11 lines; read the table's triggers before reporting.

## Clean code that affects security

- **CC1** Very long functions or duplicated validation logic (one copy gets fixed, the other does not).
  *Quick check:* only note what you saw while checking other ids.
- **CC2** Dead code that still exposes routes.
  *Quick check:* `surface --full`: routes nobody links to (only when obvious).
- **CC3** TODO/FIXME notes about security left unresolved.
  *Quick check:* search `TODO|FIXME|XXX|HACK` with `security|auth|csrf|token`.
