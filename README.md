# TU Store: CA3 Application Security project

A small online store built with Flask and SQLite for the DFCS H4013 Application Security CA3 project.

| Branch | Contents |
|---|---|
| `v0` | AI-developed baseline: functional app before dedicated security hardening |
| `v1` | AI-secured: after prompting AI to implement the documented security requirements |
| `v2` | Verified/remediated: after independent testing, fixes and regression testing |

Only synthetic data is used. Run locally only.

## Run it

```bash
python -m venv venv
# Windows: venv\Scripts\activate    macOS/Linux: source venv/bin/activate
pip install -r requirements.txt
cp .env.example .env      # Windows: copy .env.example .env
# put a random value in .env:  SECRET_KEY=<output of: python -c "import secrets; print(secrets.token_hex(32))">
flask --app run seed      # resets the database and loads synthetic demo data
python run.py             # http://127.0.0.1:5000
```

Run `flask --app run seed` again at any time to reset to a clean state before a test.
The app refuses to start if `SECRET_KEY` is not set. Set `SESSION_COOKIE_SECURE=true` in `.env` when serving over HTTPS.

## Demo accounts (synthetic)

Seeded passwords are stored as Argon2id hashes. They predate the 12-character policy, which applies to registration and password changes.

| Username | Password | Role |
|---|---|---|
| admin | Admin123! | admin |
| staff1 | Staff123! | staff |
| alice | Alice123! | customer (owns order #1) |
| bob | Bob123! | customer (owns order #2) |

## Roles and features

| Role | Can do |
|---|---|
| Guest | Browse and search products, read reviews, use the cart |
| Customer | Register, log in, check out (simulated payment), view and cancel orders, write/edit/delete reviews, change password |
| Staff | Everything a customer can, plus create/edit/delete products and update order status |
| Admin | Everything staff can, plus view users, change roles, enable/disable accounts |

## Structure

```
run.py                 entry point
app/__init__.py        app factory and config
app/db.py              SQLite connection, init-db and seed commands
app/schema.sql         database schema
app/seed.py            synthetic demo data
app/auth.py            register, login, logout, account, role checks
app/shop.py            products, search, reviews
app/cart.py            session cart and checkout
app/orders.py          customer orders
app/staff.py           product and order management
app/admin.py           user management
app/templates/         Jinja templates
docs/ai-usage/         AI usage record
docs/evidence/         verification evidence
```
