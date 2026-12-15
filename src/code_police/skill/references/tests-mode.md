## Tests mode

Writes tests that check the app works and that its security holds, so fixes can be verified by running code. Read `references/testing.md` now, before planning: the plan must describe how tests are isolated.

### Step 1 – Understand what to test

- Run `code-police stack --json`. `test_client` tells you how to call the app in-process; `test_command` how the project runs its tests; `test_files` whether tests already exist. `code-police surface --full` lists every route with its guards: a good list of features to cover.
- From the entry points, list the features: routes, forms, APIs, pages. Note which ones need login or admin rights and what data they read or change.
- If a report from a previous review exists in `code-police-out/` (e.g. `REPORTE.md`), take its findings and their status from it; `findings.json` only has the latest tool alerts, without status. Each finding about the app's behaviour gets a regression test. Findings a test cannot check (secrets in git history, vulnerable dependency versions, Dockerfile settings) are left to `code-police scan`: say so in the plan.
- Findings the report lists as **not fixed yet** get a test marked as an expected failure (`references/testing.md`, "Open findings").
- Check `git status`: if there are uncommitted changes, say in the plan that the tests check the current working copy, not the last commit.

### Step 2 – Plan and ask

Show the user a short plan, write it to `code-police-out/PLAN-tests.md` (so an interrupted session can resume), and **stop until they approve**:

- a table with one line per feature: the feature tests and security tests you will write;
- the regression tests for known findings, if any;
- where the files go and how the tests isolate data (temporary database, dummy secrets, mocked external calls);
- development dependencies: whether the test runner is installed and whether it is declared (e.g. in `requirements-dev.txt` or `devDependencies`). Installing and declaring each need the user's approval; never add test tools to production dependencies;
- that nothing in the app's code will change.

### Step 3 – Write and run

1. Write the tests following `references/testing.md` and the project's conventions. Do not modify the app's code. If the app cannot be imported for tests without a change (e.g. it starts a server on import), explain the minimal change and ask first.
2. Run them in the isolated copy (`references/testing.md`, first rule), with the project's test runner. If dependencies are missing and the user did not approve installing them, give the exact command to run and stop.
3. For each failing test, decide whether the app or the test is wrong. Fix wrong tests. A test that fails because the app is vulnerable is a finding: mark it as an expected failure (see `references/testing.md`), list it in the summary, and do not fix the app without approval.
4. **Check that regression tests can catch the problem.** If the findings were already fixed, reintroduce each problem **in the copy only**: after `code-police sandbox`, edit the fixed lines inside the copy (`code-police paths --json` → `sandbox`) back to the vulnerable version (read it with `code-police show FILE --rev COMMIT`), and run the tests there with `prepare`. Each regression test must fail there. A test that passes on the old code does not detect its finding: rewrite it or move it to the feature/security tests. Never check out old commits or edit the user's project.

### Step 4 – Report

Short message in the user's language:

- how many tests were written, by type (feature / security / regression), and the files;
- results: passed / failed / expected failures; for each failure or expected failure caused by the app, what it means in plain words;
- if you checked them against the code before the fixes, how many failed there (shows the tests really catch the problems);
- how to run them again (the exact command);
- nothing was committed.
