# SEC-01 and SEC-02 verification plan (Owner: Ken)

Version under test: `sec-01-02-auth-sessions` (later `v1`). Claims under test: the SECURITY CLAIMS list in `docs/ai-usage/AI-002-sec-01-02.md`.

Before every test: `flask --app run seed` (clean state), then `python run.py`. Use Burp Suite's built-in browser so every request is captured.
Save evidence as you go in `docs/evidence/SEC-01-02/` with the test ID in the file name (e.g. `T-01-03_locked_response.png`).

Tests marked **(adversarial)** were designed from code review to try to break a claim. Their outcome is unknown: record whatever actually happens.

---

## SEC-01 Authentication

| ID | Claim | Type | Method | Expected result | Evidence |
|---|---|---|---|---|---|
| T-01-01 | Passwords stored as Argon2id | Positive | Open `instance/store.db` in DB Browser for SQLite (or `sqlite3 instance/store.db "select username, substr(password_hash,1,30) from users"`). Register a new user and check again. Repeat on v0 for comparison. | v1: every hash starts `$argon2id$`, no plaintext. v0: hashes start `scrypt:`. | Screenshot of both query results; code excerpt `passwords.hash_password` |
| T-01-02 | Policy enforced server-side | Negative | In Burp, intercept a register request and change `password` to `Short1!` (bypasses the HTML `minlength`). Repeat with common passwords: `password1234`, `qwertyuiop123`, `Password1234`. Then try passwords that are common but may not be on the list, e.g. `iloveyou2026!`, `Liverpool1234`, `Summer2026!!`. | Short and listed passwords rejected, no user row created. Record which "common-looking" passwords are accepted. | Burp request/response pairs; DB query showing no new row |
| T-01-03 | Lockout after 5 failures, same message, survives restart | Negative | Burp Repeater: send 5 logins for `alice` with a wrong password, then 1 with the correct password. Send 1 login for an unknown user. Compare the locked, wrong-password and unknown-user responses in Burp Comparer. Stop and restart the app, try the correct password again. | 6th attempt rejected even with the correct password. All three responses identical. Still locked after restart. | Repeater screenshots; Comparer screenshot; DB `locked_until` value |
| T-01-04 | Lock expires, success resets counter | Positive | After T-01-03, wait 15 minutes and log in with the correct password. Separately: 4 wrong attempts, then a correct one, then 4 wrong again. | Login succeeds after 15 minutes. Account not locked after the second set of 4. | Screenshots with timestamps |
| T-01-05 | IP rate limit (20 per 15 min) | Negative | Burp Intruder (or Repeater): send 21 login attempts with different unknown usernames. | Attempts 1–20 return 200; attempt 21 returns 429 and is not processed. | Intruder results table showing status codes |
| T-01-06 | Lockout cannot be raced **(adversarial)** | Negative | The lock check and the failure count are separate steps. Send 30 wrong-password logins for `bob` **at the same time** (Burp Repeater: add 30 tabs to a group, "Send group in parallel"; or a Python script with threads). Count how many got the normal failure response rather than being blocked, and how many rows reached `failed_logins` / `login_attempts`. | Claim says at most 5 failures are evaluated before lock and at most 20 per IP. Record the actual numbers. More than 5 / 20 = **Failed**. | Screenshot of results; DB counts; explanation |
| T-01-07 | Password guessing via the password-change form **(adversarial)** | Negative | Log in as `alice`. On `/auth/account`, send 10 requests with wrong `current_password` values. | Decide and record whether these attempts count towards the lockout. If unlimited, a stolen session can brute-force the current password and then change it: report as a gap against the lockout requirement. | Repeater screenshots; DB `failed_logins` count |
| T-01-08 | Seed accounts vs policy **(observation)** | Negative | Check the seeded admin/staff passwords (`Admin123!`) against the 12-character policy. | Privileged accounts do not meet the app's own policy. Report as a limitation or fix in v2. | README / seed.py excerpt |

## SEC-02 Sessions

| ID | Claim | Type | Method | Expected result | Evidence |
|---|---|---|---|---|---|
| T-02-01 | No secret key, no start | Negative | Remove `SECRET_KEY` from `.env` and run `python run.py`. Then set `SECRET_KEY=a` and run again. | Missing key: app refuses to start with RuntimeError. Weak key `a`: record whether it is accepted (strength is not checked). | Terminal screenshots |
| T-02-02 | Forged session cookie (v0 vs v1) | Negative | `pip install flask-unsign`. Forge an admin cookie with the old v0 key: `flask-unsign --sign --cookie "{'user_id': 1}" --secret "dev-secret-key"`. In Burp Repeater, request `/admin/users` with `Cookie: session=<forged>`. Run against **v0**, then **v1**. | v0: admin page returned (critical). v1: not authenticated, redirect to login. | Both Repeater responses side by side. Strong demo test. |
| T-02-03 | Cookie flags | Positive | Log in and inspect the `Set-Cookie` header in Burp (or browser DevTools → Application → Cookies). | `HttpOnly` and `SameSite=Lax` present. `Secure` absent on http (expected); present when `SESSION_COOKIE_SECURE=true`. | Header screenshot |
| T-02-04 | Stolen cookie dies on logout | Negative | Log in as `alice`. Copy the `session` cookie from Burp. Positive control: replay `/auth/account` in Repeater with it → 200. Click Log out in the browser. Replay again. | Before logout: 200. After logout: 302 to login. | Both Repeater responses |
| T-02-05 | Password change revokes other sessions | Negative | Log in as `alice` in a normal window and a private window. Change the password in the normal window. Refresh the private window. Replay an old copied cookie in Repeater. | Private window logged out; old cookie rejected; changing browser stays logged in. | Screenshots |
| T-02-06 | Admin disable kills active session | Negative | Log in as `bob` (window 1) and `admin` (window 2). Admin disables bob. Refresh window 1. Re-enable bob; replay bob's old cookie. | Bob logged out immediately; old cookie still rejected after re-enable. | Screenshots |
| T-02-07 | Idle timeout 15 min | Negative | Log in, copy the cookie, wait 16 minutes without using the site, replay `/auth/account` in Repeater. | Redirect to login with "session has expired". | Repeater response with timestamps |
| T-02-08 | No open redirect | Negative / positive | Visit `/auth/login?next=` with each value, then log in: `/orders/` (positive), `https://evil.test`, `//evil.test`, `/\evil.test`, `%2F%2Fevil.test`, `javascript:alert(1)`. | `/orders/` followed; every other value redirects to `/`. | Location headers from Burp |

## Automated support (not enough on its own)

- AI-written unit tests: put `test_sec01_sec02.py` in `tests/`, then `pip install pytest` and `python -m pytest tests -q`. The AI says it ran these against a stand-in for argon2, so running them yourself on the real library is the first real execution. Screenshot the result.
- Semgrep on v0 vs v1 (`semgrep --config auto app/`): note any auth or session findings and whether they are real.

## Known limitations to discuss (from the AI's own list and the code review)

- Lockout lets anyone lock a known account for 15 minutes (denial of service).
- IP limit uses `remote_addr`; behind a proxy all users would share one IP.
- Logout is a GET request (CSRF logout), and it signs the user out on every device. Logout CSRF is covered by SEC-05.
- Registration says "username or email already registered", which reveals which usernames exist, even though login does not.
- The common-password list was generated by the AI, not taken from a citable source. Consider replacing it with SecLists `10k-most-common.txt` (MIT licence).
