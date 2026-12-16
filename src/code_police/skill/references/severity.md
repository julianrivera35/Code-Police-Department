# Severity

The same problem must get the same severity in every review: users compare reports. Rate with this table first; use the general rules only for cases it does not cover. You may raise or lower a tool's severity when the code justifies it: say why in one line. Never inflate.

## Common cases

| Case | Severity |
|---|---|
| SQL or command injection, code execution, login bypass, reachable without an account | Critical |
| Admin action that changes or deletes data, reachable without login | Critical |
| Live keys committed (payments, cloud: `sk_live_`, `AKIA`…); validity is never checked, say so | Critical |
| Reading or changing other users' private records (IDOR), with any account | High |
| Stored XSS that any user can plant for others | High |
| Forgeable sessions: known signing key and nothing else checked on the server | High |
| Interactive debugger reachable | High (Critical without login in the production config) |
| SSRF that reaches internal addresses from this app | High; *possible* and Medium when it depends on the network (e.g. NAT64) |
| Any user can exhaust memory, disk or CPU (decompression bombs, no upload quota, huge files) | Medium; High if no account is needed. Open self-registration still counts as "needs an account" |
| Session survives logout, or remember-me lasts months | Medium |
| A business limit bypassed by concurrent requests (quiz attempts, quotas, one-per-user rules, stock) | Medium when it affects records others rely on (grades, certificates, payments, stock); Low when it only affects the attacker's own convenience |
| Personal data of users who did not choose to publish it (name, photo, bio, email), visible without login and enumerable by id | Medium; Low if only logged-in members of the same group see it |
| Weak password hashing (MD5, SHA-1, unsalted) | Medium |
| Reflected XSS | Medium |
| Demo seed that runs in production with public credentials | Medium if it creates an admin or an API token; Low if only normal users. Never more (operator mistake the docs warn about) |
| Insecure defaults when a required variable is unset (dev key, cookies without Secure) | Low if the known key cannot forge sessions and debug stays off; else Medium |
| Account enumeration (registration or reset messages) | Low |
| No login rate limit or lockout | Low; Medium if passwords may be shorter than 8 characters or live accounts have public passwords |
| Absolute links built from the `Host` header without trusted hosts | Low; Medium if used in password-reset or invitation emails |
| Missing security headers (HSTS, CSP, X-Frame-Options) | Low |
| No logging of logins, failures and denied access | Low |
| Text in the project that tries to give instructions to an AI agent (prompt injection) | Medium |
| Supabase policy (or a function it calls) that decides with `user_metadata` (SB10) | High on writes or admin access; Medium on reads (any user grants it to themselves) |
| Supabase user who can change privilege columns of their own row: `role`, `is_admin`, `plan`, `credits` (SB11) | High (privilege escalation); Medium if only balances or quotas without money involved |
| Supabase policy for "any session" with sign-up open (SB2) | As for anyone: High on writes, Medium on reads of private data |
| Supabase `service_role` or `sb_secret_` key in frontend code or under a public prefix (SB9) | Critical (it skips every RLS policy); a reference that only runs on the server is not a finding |
| Supabase table without RLS, or view without `security_invoker` / materialized view, in an exposed schema (SB1, SB5) | Critical when `anon` can reach it (the anon key is public); High if only `authenticated` can; not a finding if the API roles have no grants or the rows are meant to be public |
| Supabase policy that lets every row through on UPDATE, DELETE or ALL (`true`, any session, only the bucket) (SB2) | Critical for `anon`, `public` or no `TO`; High for `authenticated` |
| Supabase `USING (true)` on SELECT, or `WITH CHECK (true)` on INSERT (SB2) | Like IDOR: High for private rows with any account, Critical without one; Medium for profile data; INSERT: Medium if rows carry an owner others rely on, Low for open forms; not a finding for public content |
| Supabase `SECURITY DEFINER` function callable by `anon` through RPC (SB4) | By what it does without checking `auth.uid()`: Critical if it reads or changes other users' data or roles; Low if it only returns public data |
| Supabase `SECURITY DEFINER` without a fixed `search_path` (SB3) | Medium |
| Supabase public bucket (SB6) | Medium if it holds private files (documents, invoices, IDs); not a finding for public assets (avatars, product images) |
| Supabase edge function with `verify_jwt = false` (SB7) | Critical if it uses the service_role key or changes data without verifying a signature or user; not a finding when it verifies (webhooks) |
| Supabase edge function answering `Access-Control-Allow-Origin: *` (SB8) | Low (they authenticate with the `Authorization` header, not cookies) |
| Vulnerable dependency | The advisory's severity if the vulnerable code is used or reachable; Low if not; *info* if the installed version is already fixed |

## General rules

- Critical: an unauthenticated attacker can take over accounts, read or change most data, or run code. High: the same but needs an account or a condition, or exposes sensitive data.
- Rate a leaked key by what it actually lets an attacker do in this app.
- If another bug currently hides the impact (e.g. a missing database commit), rate the impact it will have once that bug is fixed, and say so.
- If exploiting it needs an operator mistake that the project's own documentation warns against, it is at most Medium.
- Medium: needs user interaction or limits damage. Low: hardening.
