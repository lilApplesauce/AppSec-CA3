# v1 implementation prompts (SEC-01 to SEC-08)

Numbering and owners follow the Group 8 Team Working Guide (04 Dec 2026).

| Owner | Requirements |
|---|---|
| A: Kenert | SEC-01 Authentication · SEC-02 Sessions |
| B: Mukhammad | SEC-03 Order access · SEC-04 Reviews and roles |
| C: Benjamin | SEC-05 CSRF · SEC-06 Input and output |
| D: Matei | SEC-07 Business logic · SEC-08 Configuration and audit |

## Workflow for each person

1. In GitHub Desktop: **Current Branch → v1**, then **Fetch / Pull origin** so you have the latest v1.
2. **Branch → New branch**, name it after your requirements (e.g. `sec-01-02-auth-sessions`), based on **v1**.
3. Open a new AI chat. Paste the **shared prompt**, then your **requirement block**, then the files listed under "Files to attach".
4. Apply the AI's changes, run the app (`flask --app run seed`, then `python run.py`) and check nothing is broken.
5. Save your prompt, the tool/model, the AI's **security claims** list (part 4 of its answer) and the commit hash in `docs/ai-usage/AI-0xx-sec-xx.md`. These claims are what you will test for the report.
6. Commit with a message like `SEC-01: Argon2id hashing, password policy, lockout (AI-003)` and push.
7. On GitHub: **Pull requests → New pull request**, base `v1` ← compare your branch. Ken reviews and merges.

**Merge order** (several requirements change `app/__init__.py`, `app/auth.py` and `app/schema.sql`):
SEC-08 → SEC-02 → SEC-05 → SEC-01 → SEC-03/04 → SEC-06/07.
If your branch was made before an earlier one was merged, pull the latest v1 into your branch (**Branch → Merge into current branch → v1**) before opening your pull request. If SEC-08 is already merged, ask the AI to record your security events with its audit-log helper.

---

## Shared prompt (paste first, every time)

```
You are helping implement security controls in an existing Flask + SQLite online store
(Python 3, Flask 3, sqlite3 with raw parameterised SQL, Jinja2 templates, Bootstrap).
Structure: run.py; app/__init__.py (app factory, config); app/db.py; app/schema.sql;
app/seed.py; blueprints app/auth.py, shop.py, cart.py, orders.py, staff.py, admin.py;
templates in app/templates/. Roles: guest, customer, staff, admin. Only synthetic data.

Implement ONLY the security requirements below. Rules:
- Keep all existing features working. Make the smallest changes that fully meet the
  acceptance criteria; do not refactor unrelated code.
- Only add a new dependency if the requirement names it; add it to requirements.txt.
- If you change app/schema.sql, also update app/seed.py so `flask --app run seed` still works.
- No hard-coded secrets.

Answer in this structure:
1. Summary of the approach (short).
2. Full updated contents of every file you change, each with its path. New files in full.
3. Exact steps to run it (new installs, environment variables, re-seeding).
4. SECURITY CLAIMS: a numbered list, one per acceptance criterion, stating exactly what
   your code now guarantees and where (file and function). Be precise; these claims
   will be independently tested.
5. Known limitations or anything you did not implement.
```

---

## Requirement blocks

### Owner A (Ken): SEC-01 Authentication and SEC-02 Sessions

Files to attach: `app/__init__.py`, `app/auth.py`, `app/admin.py`, `app/schema.sql`, `app/seed.py`, `run.py`, `app/templates/base.html`, `app/templates/login.html`, `app/templates/register.html`, `app/templates/account.html`, `requirements.txt`

```
SEC-01 Authentication.
As a customer, I want my password stored securely, required to be strong, and protected
against guessing, so that my account can't be taken over.
Acceptance criteria:
- Passwords are hashed with Argon2id (argon2-cffi) on register, password change and seeding;
  never stored in plain text. Existing non-Argon2 hashes are upgraded on next successful login.
- New passwords must be at least 12 characters and are rejected if they appear on a
  common-password list (include a file of at least 1,000 common passwords). Enforced
  server-side on register and password change.
- After 5 failed logins on an account within 15 minutes, the account is locked for
  15 minutes. Lock state is stored in the database (survives a restart).
- Login attempts from a single IP address are rate-limited (20 per 15 minutes).
- The same error message is shown for unknown username, wrong password and locked account.
- A successful login resets the failed-attempt counter.

SEC-02 Sessions.
As a customer, I want my session protected and properly ended, so that a stolen, old or
revoked session can't be used.
Acceptance criteria:
- SECRET_KEY is read from an environment variable (python-dotenv with a git-ignored .env and
  a committed .env.example). The app refuses to start without it; no fallback value.
- Session cookie is HttpOnly and SameSite=Lax; Secure can be enabled by configuration.
- Sessions expire after 15 minutes of inactivity and 8 hours absolute.
- Logout, password change, and an admin disabling the account invalidate existing session
  cookies (a per-user session_version column checked on every request).
- A disabled account's existing session is rejected on its next request.
- The login `next` parameter only allows relative paths on this site (no open redirect).
```

### Owner B (Muk): SEC-03 Order access and SEC-04 Reviews and roles

Files to attach: `app/auth.py`, `app/orders.py`, `app/shop.py`, `app/staff.py`, `app/admin.py`, `app/templates/order_detail.html`, `app/templates/product.html`, `app/templates/admin/users.html`

```
SEC-03 Order access.
As a customer, I want only myself to be able to see and change my orders, so that other
customers can't read my address or cancel my orders.
Acceptance criteria:
- A customer can view only their own orders; another customer's order ID returns 404
  (not revealing that it exists). Staff and admins can view all orders.
- A customer can cancel only their own order, and only while it is pending or paid.
  Staff and admins cannot cancel via the customer route.
- Checks are server-side on every request (GET and POST), including requests sent
  directly rather than through the UI.

SEC-04 Reviews and roles.
As the store owner, I want only authors to change their reviews and only the right roles
to reach staff and admin functions, so that users can't tamper with others' content or
escalate privileges.
Acceptance criteria:
- Only a review's author can edit or delete it (server-side check on GET and POST);
  others get 403.
- Every /staff/* and /admin/* route denies access unless the user has the required role,
  enforced server-side (deny by default), not only by hiding links.
- Role changes only accept customer, staff or admin; any other value is rejected cleanly
  with no server error.
- An admin can't remove their own admin role or disable their own account, and the last
  remaining admin can't be demoted or disabled.
- The user's role is re-read from the database on every request, so a demotion takes
  effect immediately.
```

### Owner C (Ben): SEC-05 CSRF and SEC-06 Input and output

Files to attach: `app/__init__.py`, `app/auth.py`, `app/shop.py`, `app/staff.py`, `app/admin.py`, `app/templates/base.html` and every template containing `<form method="post">`, `requirements.txt`

```
SEC-05 CSRF.
As a customer, I want actions only to happen when I deliberately submit them, so that a
malicious site can't make me place orders, change my password or change roles.
Acceptance criteria:
- Every state-changing request (cart, checkout, reviews, password change, order cancel,
  staff and admin actions) requires a valid per-session CSRF token (Flask-WTF CSRFProtect).
- Missing or invalid tokens are rejected with HTTP 400 and no data is changed.
- Logout becomes a POST with a token instead of a GET link.
- The session cookie uses SameSite=Lax as defence in depth.

SEC-06 Input and output.
As the store owner, I want all input validated and all output safely encoded, so that
injection and XSS attacks fail.
Acceptance criteria:
- All SQL uses parameters; no user input is concatenated into SQL strings (including search).
- Server-side validation with maximum lengths: username 3-30 characters (letters, digits,
  underscore), valid email format, review comment 1-1000, product name 1-100, description
  up to 2000, category up to 50, shipping address 1-300; rating must be an integer 1-5;
  price must be a number >= 0.
- Invalid input is rejected with a clear message and no change to data (no 500 errors).
- User-supplied text (reviews, search terms, names, addresses) is rendered escaped;
  no |safe on user data. Script payloads display as plain text.
```

### Owner D (Mat): SEC-07 Business logic and SEC-08 Configuration and audit

Files to attach: `app/__init__.py`, `app/cart.py`, `app/orders.py`, `app/staff.py`, `app/admin.py`, `app/auth.py`, `app/schema.sql`, `app/seed.py`, `run.py`, `app/templates/base.html`, `requirements.txt`

```
SEC-07 Business logic.
As the store owner, I want orders, stock and prices to stay consistent, so that customers
can't manipulate totals or stock and staff can't put orders into impossible states.
Acceptance criteria:
- Cart quantities must be positive integers and not more than available stock; zero,
  negative, non-numeric or excessive values are rejected (add and update).
- Prices and totals are always calculated server-side from the database at checkout;
  nothing price-related is accepted from the client.
- At checkout, stock is re-checked and decremented in a single database transaction;
  if any item is short, no order is created and no stock changes.
- Order status changes follow allowed transitions only:
  paid -> shipped -> delivered, and pending/paid -> cancelled. Any other transition
  (e.g. delivered -> paid, cancelled -> shipped) or unknown status is rejected.
- Staff product stock must be an integer >= 0.

SEC-08 Configuration and audit.
As an admin, I want safe configuration, safe errors and a protected record of security
events, so that attackers learn nothing from errors and incidents can be investigated.
Acceptance criteria:
- Debug mode is off unless FLASK_DEBUG=1 is set explicitly.
- Custom 403, 404 and 500 pages with no stack traces or internal details.
- Security headers on every response: Content-Security-Policy (allowing the Bootstrap CDN),
  X-Content-Type-Options: nosniff, frame protection (frame-ancestors / X-Frame-Options),
  Referrer-Policy.
- An audit_log table records: login success and failure, account lockouts, role changes,
  account disable/enable, order status changes, order cancellations and product deletions,
  each with timestamp, actor, IP address, action and target. Never passwords or tokens.
- Audit entries are append-only and tamper-evident: each row stores a SHA-256 hash of its
  content plus the previous row's hash, and an admin page can verify the chain.
- Provide a reusable helper, e.g. audit(action, target), for other modules to call.
- Only admins can view the audit log at /admin/audit; staff and customers get 403.
```
