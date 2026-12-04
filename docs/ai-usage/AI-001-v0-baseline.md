# AI-001: v0 baseline application

| Field | Detail |
|---|---|
| Tool / model | Claude (Opus 5.5), claude.ai |
| Date | 03 Dec 2026 |
| Used by | [name] |
| Phase / version | v0: AI-developed baseline |
| Purpose | Generate the functional online store application (features only, no dedicated security hardening) |
| Affected code / commits | All application files in the initial v0 commit: [commit hash] |

## Prompt (representative)

Context given to the AI: the assessment brief, plus the agreed scope below. The request was
"yes lets do it" in reply to the AI's offer to generate the v0 code from that scope.

> Online store in Python Flask + SQLite + Jinja templates with Bootstrap.
> Roles: guest (browse), customer (buy, view own orders, write reviews), staff (manage products and
> order status), admin (manage users and roles).
> CRUD: products (staff), orders (customer places and cancels, staff updates status),
> reviews (customer creates, edits, deletes their own), users (admin views, changes role, disables),
> session-based cart.
> No real payments: checkout marks the order as paid. Synthetic data only.
> Features only. No dedicated security requirements at this stage (v0 baseline).

## Output (summary)

Flask application with an app factory, SQLite schema, seed command with synthetic users and
products, blueprints for auth, shop, cart, orders, staff and admin, and Jinja/Bootstrap templates.
The AI reported running a functional smoke test of every main flow (27 checks) in its own
environment. This is an AI claim and is not evidence until reproduced by the group.

## Independently checked by the group

- [ ] App installs and runs on our machines (`pip install -r requirements.txt`, `flask --app run seed`, `python run.py`)
- [ ] Each role's features work as listed in the README
- [ ] Code reviewed by: [names]
- [ ] Notes: [anything that differed from the AI's description]
