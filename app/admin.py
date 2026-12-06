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
    #sec-04: Reject invalid roles.
    if role not in ROLES:
        flash("Invalid role selected.")
        return redirect(url_for("admin.users"))

    #sec-04: Prevent administrator self-demotion.
    if user_id == g.user["id"] and role != "admin":
        flash("You cannot remove your own administrator privileges.")
        return redirect(url_for("admin.users"))

    #sec-04: Protect the last active administrator.
    target = db.execute(
        "SELECT * FROM users WHERE id = ?", (user_id,)
    ).fetchone()

    if target is None:
        flash("User not found.")
        return redirect(url_for("admin.users"))

    if target["role"] == "admin" and target["is_active"] and role != "admin":
        count = db.execute(
            "SELECT COUNT(*) FROM users WHERE role = 'admin' AND is_active = 1"
        ).fetchone()[0]

        if count <= 1:
            flash("Cannot remove the last active administrator.")
            return redirect(url_for("admin.users"))

    #sec-08: record the change in the audit log.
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
    #sec-04: Prevent administrators disabling their own accounts.
    if user_id == g.user["id"]:
        flash("You cannot disable your own account.")
        return redirect(url_for("admin.users"))

    target = db.execute(
        "SELECT * FROM users WHERE id = ?", (user_id,)
    ).fetchone()

    if target is None:
        flash("User not found.")
        return redirect(url_for("admin.users"))

    #sec-04: Protect the last active administrator.
    if target["role"] == "admin" and target["is_active"]:
        count = db.execute(
            "SELECT COUNT(*) FROM users WHERE role = 'admin' AND is_active = 1"
        ).fetchone()[0]

        if count <= 1:
            flash("Cannot disable the last active administrator.")
            return redirect(url_for("admin.users"))

    # SEC-02: bumping session_version revokes every existing session of this user.
    changed = db.execute(
        "UPDATE users SET is_active = 1 - is_active, session_version = session_version + 1 WHERE id = ?",
        (user_id,),
    )
    #sec-08: record the change in the audit log.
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