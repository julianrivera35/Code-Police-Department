## Fast mode

### Step 1 – Start from the brief, not from the code

Every command you run re-sends the whole conversation, so the number of steps costs more than the length of each one. Start with **one** command from the project root:

`code-police brief`

It runs everything the review starts from and prints a compact summary (full outputs stay in `code-police-out/`; the brief itself is saved as `code-police-out/brief.txt`, so a resumed session can read it with `code-police show`):

- **Proyecto**: languages, frameworks, tests, entry points.
- **Plan**: modules with size and risk, the security core files, and the estimated cost. SQL migrations are one module, `esquema de la base: … (estado vigente)`: what matters is the schema they leave, so never read old migrations one by one. In Supabase projects the Supabase section already follows them to their current state: read only the statements it points to (in full mode, `supabase test` reads the isolated database); otherwise read the last definition of each table, policy and function. **If it recommends `por módulos`**, show the user the proposed sessions (core and authentication first, then the riskiest modules) and **stop**: ask which modules to review now; review only those, and say in the report which modules were not reviewed.
- **Escaneo**: every installed scanner (Gitleaks for secrets, Semgrep for code patterns, Trivy for config/Docker/IaC, OSV-Scanner for vulnerable dependencies) and their findings, one per line. A missing tool is not an error: cover that area yourself and say in the report which tools were missing (`code-police doctor` shows how to install them). Scans never use the network: if a tool says *sin datos locales*, ask the user once whether to run `code-police update` (it downloads Semgrep's rules and OSV's vulnerability databases; nothing from the project is sent) and run it only after a yes; otherwise continue without that tool and say so in the report. Dependencies come grouped, one finding per package; a transitive one already fixed in the project's installed environment is shown as `info`. If it lists **suppression files** (`.gitleaks.toml`, `.semgrepignore`, `.trivyignore`…), report them: they can hide real problems. Open `code-police-out/findings.json` only when a finding needs its full detail. For the report's counts, `summary.tool_alerts` and `summary.merged_by_code_police` are in that file.
- **Superficie**: the routes without a session or role guard (listed), and the routes to read first: risky operations (uploads, raw SQL, outgoing requests, archives, CSV…), writes without a guard, and routes with an id in the path and no visible owner check (helpers of the same file that deny access are already followed). Next.js Server Actions are listed as POST routes; a `middleware.ts` that checks the session counts as a guard only for the API routes its `matcher` covers (check Server Actions yourself). In apps that call Supabase from their own code, also the tables, rpc functions and buckets it reaches, with the operations: their row-level security is what protects them (section Supabase). All routes, one line each, with `code-police surface --full` (read it only if you need a route that is not listed); `code-police-out/superficie.json` has them as structured data, for generating tests.
- **Supabase** (only when the stack lists Supabase): tables without RLS, open policies (and "any session" with sign-up open), `SECURITY DEFINER` functions, views, public buckets, edge functions, where the service_role key ends up, policies that trust `user_metadata`, and privilege columns users can change in their own row, read from the SQL (migrations first), `supabase/config.toml` or `config.jsonc` and the frontend, with file, line and checklist id (SB1-SB11); all of them in `code-police supabase` and `code-police-out/supabase.json`. Each line is a place to read: confirm it with `code-police show FILE:LINE` (the `CREATE POLICY`/`FUNCTION`/`VIEW` statement, a function's own `auth.uid()` checks, a later migration that fixes it). A policy problem read in the SQL is *confirmed in code*; proving it against a local Supabase is full mode (`code-police supabase start|test|stop`, only with the user's yes): offer it in the short message. With no SQL in the repository, SB1-SB5 cannot be checked: say so in the report (the user can export the schema with the Supabase CLI, `supabase db dump`, and run the review again).
- **Búsquedas rápidas**: the quick check of every checklist id, with its first matches (secrets masked), and `aviso:` lines for problems the tool can recognise on its own (images opened without a pixel limit, logout that does not invalidate the session on the server). An `aviso` still needs the few lines around it read before it becomes a finding. They replace running those searches yourself.

Two more things, only if they apply:
- The brief's `Proyecto` section lists sensitive files committed to git (`.env`, keys, databases, dumps): they are findings even if tools miss them. If a Dockerfile copies the whole project (`COPY . .`) without a `.dockerignore`, those files also end up inside the image. Gitleaks already searches the history; if it is missing, list the files ever committed with `git log --all --name-only --format=` (names only) and read a suspicious one with `code-police show FILE --rev COMMIT`. Never `git log -p`: it prints the content unmasked.
- If the brief says the project is large, see **Graphify** below.

### Graphify (large projects only)

Graphify builds a map of the code (who calls what, which files import which), so questions like "does this input reach that query?" take one command instead of several rounds of searching and reading. For code it works offline: it parses the code on this machine (tree-sitter) and uses no AI model, so building the map costs no tokens. Code Police has not measured yet how much it saves.

- **Installed**: `code-police brief` builds the map itself, code only and offline, and keeps it out of git. If `graphify-out/` already exists (the user built it with graphify's own `/graphify`, or an earlier review did), it is reused and only its code part is refreshed. If graphify's own skill is installed, do not use it during the review: it can run steps that call an AI model or log queries. If the brief says the existing map **could not be refreshed**, add one line at the end of the short message (never an extra pause): the user can refresh it with `graphify update .` (free: code only, no AI) or with their own `/graphify` (also reads documents, and spends tokens of their subscription). Ask the map before searching and reading, through `code-police graph COMMAND ARGS` (query log off, output masked): `outline FILE` to pick the lines to read, `def NAME`, `callers NAME`, `chain FROM TO` (does this input reach that call?), `importers FILE`, and `affected NAME` before a fix. Never run graphify directly: its other commands (`cluster-only`, `label`, document extraction) and its hosted MCP service can call an AI model or send content off this machine.
- **Not installed** and the project is large: offer it **once**, never as an extra stop. If the plan recommends `por módulos`, add the offer to that question; otherwise add it at the end of the short message, for the next review. In plain words, say:
  - what it is: a map of the project's code that the agent consults instead of opening files;
  - why: in large projects it saves reading, and so usage of their subscription (Code Police has not measured how much yet);
  - what it costs: a local install; building the map for code uses no tokens and sends nothing anywhere;
  - how: `uv tool install graphifyy` or `pipx install graphifyy` (two "y"; needs Python 3.11.5 to 3.14). Nothing else: `graphify install` is not needed, Code Police builds and uses the map itself. Official guide: https://docs.graphify.com/installation
  If the user declines, write it in the report; when an earlier report in `code-police-out/` records that refusal, do not offer it again.

### Step 2 – Read with a budget

Fast mode reads about **2,000 lines of code** in total (per session when reviewing by modules): the lines you open with `code-police show` or `graph`. The brief and other tool output do not count. Spend them in this order, opening windows around the relevant lines, never whole files:

1. **The security core**: configuration (secret key, cookie flags, debug, defaults), authentication (login, logout, registration, password reset, sessions, remember-me, tokens) and the permission helpers. From models, only the user, session and token parts.
2. **What the brief points at**: the reported lines of each tool finding, the `Leer primero` routes, and the matches of the quick checks that are not conclusive on their own.
3. **Defence modules** (sanitizers, SSRF filters, upload processing, CSV export): only the function that takes the decision.

Rules that keep the cost down:
- **Batch reads**: one command can show several windows: `code-police show a.py:10-40 b.py:80-95 c.py:5-30`. Prefer one call with five windows to five calls.
- **Search with `code-police grep TEXT [TEXT…] [--in PATH…]`** and read with `code-police show` (`FILE:N-M`; `FILE:N` reads from N to the end; `--find TEXT`, repeatable): hard rule 4.
- Do not re-read what the brief already shows.
- When the budget runs out, stop reading. Ids that remain unresolved are marked *pendiente* in the coverage matrix and listed in the report as "not verified in fast mode" (the full mode covers them).

### Step 3 – Confirm and complete

1. **Check each tool finding** by opening only the reported lines (and a few around them). Mark it confirmed or possible, or discard it as a false positive.
2. **Merge duplicates**: the same problem reported by several rules or tools becomes one finding.
3. **Review the code yourself, item by item**: read `references/checklist.md` and `references/coverage.md`, and fill the coverage matrix for **every** checklist id (checked with file and line, not applicable with the reason, a finding, or *pendiente* when the reading budget ran out). Each id has a **quick check**: its result is already in the brief (`Búsquedas rápidas` or `Superficie`); read only around those matches and open more code only when they are not conclusive. Do not repeat those searches by hand. Tools miss logic problems: missing access checks, IDOR, admin actions protected only in the UI, sessions that survive logout, messages that reveal which accounts exist, race conditions. If a previous report exists, re-check each of its findings in the matrix too (`references/coverage.md`, "Previous findings").
4. **Versions actually installed**: the brief already compares transitive Python dependencies with the project's `.venv`. For other ecosystems (`node_modules`), compare installed versions with the pinned ones (`npm ls --depth=0`, or the project's package manager from `code-police stack`: `pnpm ls`, `yarn list`) only when a dependency finding depends on it. Transitive dependencies not installed are *possible*.
5. **Dockerfile**: what you can read in it (runs as root, `COPY . .` without `.dockerignore`, secrets in `ENV`) is *confirmed in code*. Only what ends up inside a built image needs Docker.
6. Use the categories from `references/checklist.md` (OWASP Top 10 **2025**, CWE, ISO 27001 Annex A). Tools sometimes tag older OWASP versions or unrelated CWEs; the checklist wins.

### Step 4 – Report

Write the report to `code-police-out/` with a name in the user's language (e.g. `REPORTE.md` in Spanish, `REPORT.md` in English). If a report from an earlier run is there, rename it with its date first (e.g. `mv code-police-out/REPORTE.md code-police-out/REPORTE-anterior-2026-12-13.md`); you use only its list of findings, for the matrix. If you cannot write files, put the short message first and the full report after it in your reply.

1. **Summary** in plain language: a table of findings (id, severity, status, title); how many by severity; the coverage line from the matrix (checked / not applicable / with finding / pending); the tool alerts (`summary.tool_alerts`) and what happened to them: merged as repeats (`summary.merged_by_code_police` plus any you merged), grouped (e.g. several dependency alerts in one finding), discarded as false positives or not security (`info` severity, e.g. HEALTHCHECK); how many you found yourself; the 3 most urgent.
2. **Actions only the user can take**, if any: e.g. revoke and rotate exposed keys or passwords. Removing a secret from the code is not enough once it was committed or shipped.
3. **One section per finding**: title, severity (critical/high/medium/low, from `references/severity.md`), status, file and line, what an attacker could do, evidence (masked), categories, proposed fix. Group related findings (e.g. all vulnerable dependencies) in one section.
4. **Fix plan** ordered by priority, with the risk of each change. If the project has no tests, say so here and offer to write them first with the tests mode (`/code-police tests`): with tests, each fix can be checked by running the app's code, not only by reading it.

Then write a **short** message to the user (the report has the details): the counts, the 3 most urgent, the actions only they can take, the fix plan with one line per fix, and the path to the report. Ask which fixes to apply (all, some numbers, or only critical ones) and any question you need for a fix (e.g. the name of an owner column). **Stop here until they answer.**

### Step 5 – Fix (only after approval)

**What the approval covers.** Only the fixes the user approved. Adding a new dependency, changing how the app is deployed, or deleting data always needs its own explicit yes, even after "apply all": ask, and skip that part until they answer.

**Git.** Never commit, push, create branches or rewrite history: the user does that. The only git change you may make is to stop tracking a file (`git rm --cached FILE`) when an approved fix requires it (e.g. a committed `.env`); the file stays on disk, and you must tell the user.

1. **Before changing anything**, check what each fix could affect: callers (`code-police graph affected NAME` when graphify is installed, otherwise `code-police grep NAME`), and also configuration (new required environment variables), existing data (e.g. stored password hashes that stop working), deployment (Docker user and file permissions, HTTPS-only cookies) and major version upgrades. Run the project's existing tests, if any, in the isolated copy (`references/testing.md`, first rule).
2. **Apply the approved fixes**, each with the smallest change that closes the issue. Related fixes in the same file can be done together.
3. **Verify at the end** (not after every fix; run the tests earlier only when a change is risky, e.g. a new migration):
   - run the project's tests again in the copy, if any (`code-police sandbox`, then `prepare -- … pytest`; including the security tests written by the tests mode: they must now pass);
   - run `code-police scan --json --compare-last`: it lists the alerts closed, new and remaining since the scan of the brief (tools that did not run both times are listed apart);
   - check syntax (e.g. `python -m py_compile`, `node --check`, the project's build or linter if it is already installed) and search the code to confirm each pattern is gone.

   Fast mode does not run the app. If there are no tests, say clearly that the fixes were **not tested while running** and that behaviour should be checked before deploying.
   - never run migrations or seeds against the user's real database: give them the command and tell them to back it up first;
4. **Findings the code cannot close**: a secret that stays in git history is "fixed in the code, pending rotation by the user". Keep it in the report with that status; never mark it as resolved.
5. **Update the report**: add a "Fix results" section (in the user's language) with one line per fix (applied / partial / not applied, and how it was verified), and update each finding's status in the summary's table of findings.
6. **Final message** to the user, short:
   - what was fixed, and the scan before/after (e.g. "from 17 alerts to 2");
   - what changes for them: new environment variables, data to migrate, how to start the app now;
   - what was not done and why (e.g. needs a new dependency: ask);
   - a reminder of the actions only they can take (rotate keys, clean history);
   - that nothing was committed.
