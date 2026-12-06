from flask import Blueprint, flash, g, redirect, render_template, request, url_for
from .auth import role_required
from .audit import audit, verify_chain
from .db import get_db

bp = Blueprint("admin", __name__, url_prefix="/admin")

ROLES = ["customer", "staff", "admin"]


@bp.route("/users")
@role_required("admin")
def users():
    rows = get_db().execute("SELECT * FROM users ORDER BY id").fetchall()
    return render_template("admin/users.html", users=rows, roles=ROLES)


@bp.route("/users/<int:user_id>/role", methods=("POST",))
@role_required("admin")
def set_role(user_id):
    role = request.form.get("role")
    db = get_db()
    changed = db.execute("UPDATE users SET role = ? WHERE id = ? AND role <> ?", (role, user_id, role))
    if changed.rowcount:
        audit("role_changed", user_id)
    db.commit()
    flash("Role updated.")
    return redirect(url_for("admin.users"))


@bp.route("/users/<int:user_id>/toggle", methods=("POST",))
@role_required("admin")
def toggle_active(user_id):
    db = get_db()
    changed = db.execute("UPDATE users SET is_active = 1 - is_active WHERE id = ?", (user_id,))
    if changed.rowcount:
        active = db.execute("SELECT is_active FROM users WHERE id = ?", (user_id,)).fetchone()["is_active"]
        audit("account_enabled" if active else "account_disabled", user_id)
    db.commit()
    flash("Account status changed.")
    return redirect(url_for("admin.users"))


@bp.route("/audit")
@role_required("admin")
def audit_log():
    rows = get_db().execute("SELECT * FROM audit_log ORDER BY id").fetchall()
    return render_template("admin/audit.html", rows=reversed(rows), chain_ok=verify_chain(rows))
